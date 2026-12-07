"""One worker thread per drive: sample -> erase (fallback chain) -> verify -> certificate."""
import hashlib
import secrets
import threading
import time
import uuid

from . import methods, verify
from . import plan as P
from .runner import SafetyError
from .util import iso

STANDARDS = ["NIST SP 800-88 Rev. 2 (2025)", "IEEE 2883-2022"]
CONTROLLER_SENTENCE = "Verification reads through the drive controller; physical media was not observed."


class DriveJob(threading.Thread):
    def __init__(self, ctx, drive):
        super().__init__(daemon=True)
        self.ctx, self.d = ctx, drive
        self.status, self.frac = "waiting", None
        self.result, self.reason, self.technique = None, "", drive.plan.technique
        self.cert_id = str(uuid.uuid4())
        self.cert_rel, self.cert_error = None, None
        self.assurance, self.job, self.completed = {}, None, None
        self.started = time.time()

    def set_status(self, text, frac=None):
        self.status, self.frac = text, frac

    def journal_event(self, ev, data=None):
        self.ctx.journal_drive(self.d, event=ev, data=data)
        if ev == "ata_password_set":
            self.ctx.store.mark_password(self.d.key, True)
        elif ev == "ata_password_cleared":
            self.ctx.store.mark_password(self.d.key, False)

    def run(self):
        try:
            self._run()
        except SafetyError as e:
            self.result, self.reason = P.FAIL, f"Safety stop: {e}"
        except Exception as e:
            self.ctx.log(f"{self.d.name}: internal error {type(e).__name__}: {e}")
            self.result, self.reason = P.FAIL, f"Internal error: {type(e).__name__}: {e}"
        self.status = "writing certificate"
        if self.result != "DRY-RUN":
            try:
                d = self.d
                self.cert_rel = self.ctx.store.issue(cert_record(self.ctx, self), "cert", self.ctx.cert_folder,
                                                     f"{d.name} {d.model} {d.serial} - {self.result}")
            except Exception as e:
                self.cert_error = str(e)
                self.ctx.log(f"{self.d.name}: CERTIFICATE NOT WRITTEN: {e}")
        self.ctx.journal_drive(self.d, state="done", result=self.result, cert=self.cert_rel)
        self.status = "done"
        self.frac = 1.0

    def _run(self):
        ctx, d, pl = self.ctx, self.d, self.d.plan
        job = self.job = methods.Job(ctx.runner, ctx.log, d, self.journal_event, self.set_status)
        ctx.journal_drive(d, state="started", cert_id=self.cert_id)
        if pl.blocked:
            self.result, self.reason = P.FAIL, pl.blocked
            return
        for a in pl.pre:
            self.set_status(a.desc)
            if not methods.run_action(job, a):
                self.result, self.reason = P.FAIL, f"{a.desc} did not succeed"
                return
        pct = max(alt.sample_pct for alt in pl.alternatives)
        seed = secrets.randbits(63)
        samples = []
        ctx.journal_drive(d, state="sampling")
        for node, size, _ in d.namespaces:
            self.set_status(f"Sampling {node} before erase")
            samples.append(verify.before(ctx.runner, d, node, size, pct, seed,
                                         lambda f: self.set_status("Sampling before erase", f)))
        for alt in pl.alternatives:
            ctx.journal_drive(d, state="erasing", technique=alt.technique)
            self.technique = alt.technique
            if methods.run_alternative(job, alt):
                self.completed = alt
                break
        if self.completed is None:
            self.result = P.FAIL
            self.reason = "No erase method completed; see attempts. Try the BIOS wipe, PSID, or destruction."
            return
        if ctx.runner.dry_run:
            self.result, self.reason = "DRY-RUN", "dry run: nothing was written"
            return
        ctx.journal_drive(d, state="verifying")
        results = self._verify(samples)
        firmware = self.completed.actions[0].kind != "overwrite"
        passed = all(r["passed"] for r in results)
        if not passed and firmware and all(r["passed"] or r.get("low_coverage_only") for r in results):
            self.set_status("Low read-back coverage: overwriting and re-reading")
            if methods.run_alternative(job, P.overwrite(d)):
                results = self._verify(samples)
                passed = all(r["passed"] for r in results)
        fails = [f"{r['node']}: {f}" for r in results for f in r.get("failures", [])]
        self.assurance = {
            "method": "before/after sample comparison with planted markers"
                      + ("; plus full read-back by nwipe" if not firmware else ""),
            "sample_pct": pct, "sample_seed": seed,
            "coverage_pct": min((r.get("coverage_pct", 0) for r in results), default=0),
            "observed_pattern": verify.observed_pattern(results),
            "read_errors": sum(r.get("read_errors", 0) for r in results),
            "media_verification": "used" if job.flags.get("emvs") else "not available",
            "result": "pass" if passed else "fail", "failures": fails, "per_namespace": results,
            "validation": "accepted" if passed else "rejected",
            "statement": "" if job.flags.get("emvs") else CONTROLLER_SENTENCE,
        }
        if passed:
            self.result = self.completed.level
            if self.result == P.CLEAR:
                self.reason = pl.reason if self.completed is pl.alternatives[0] else \
                    f"Purge methods did not complete; used {self.completed.technique}. {pl.reason}".strip()
        else:
            self.result = P.FAIL
            self.reason = "Verification failed after " + self.completed.technique + ": " + "; ".join(fails[:3])
            if firmware:
                self.reason += ". The drive's firmware erase can't be trusted; don't reuse this drive."

    def _verify(self, samples):
        out = []
        for s in samples:
            self.set_status(f"Verifying {s.node}")
            out.append(verify.after(self.ctx.runner, s, lambda f: self.set_status("Verifying", f)))
        if self.job.media_verification_state:
            methods.nvme_exit_media_verification(self.job)
        return out


def crypto_used(job):
    return any("crypto" in (a.get("technique") or "").lower() and a["result"] == "ok" for a in job.attempts) \
        if job else False


def cert_record(ctx, j):
    d, job = j.d, j.job
    caps = d.caps or {}
    hpa = (caps.get("ata") or {}).get("hpa")
    sed = caps.get("sed") or {}
    rec = {
        "schema": "wipekey.cert/1",
        "certificate": {
            "cert_id": j.cert_id, "supersedes": ctx.supersedes.get(d.key), "issued_utc": iso(),
            "time_source": ctx.time_source, "raw_rtc": ctx.raw_rtc, "wipekey_build_id": ctx.build_id,
            "tool_versions": ctx.tool_versions, "config_sha256": ctx.config_sha256,
            "models_sha256": ctx.models_sha256, "session_id": ctx.session_id,
        },
        "org": ctx.org_block(),
        "host": ctx.host,
        "drive": {
            "manufacturer": d.vendor, "model": d.model, "serial": d.serial, "firmware": d.firmware,
            "wwn": d.wwn, "interface": d.kind, "transport": d.transport,
            "media_type": "HDD" if d.rotational else "SSD/flash",
            "capacity_bytes": d.size, "namespaces": [[n, s] for n, s, _ in d.namespaces],
            "sed_type": ", ".join(sed.get("ssc", [])) if sed.get("sed") else
                        "unknown" if sed.get("sed") is None and "error" in sed else "none",
            "bitlocker_detected": caps.get("bitlocker_detected"),
            "hidden_area": hpa, "boot_partitions": "not sanitized if present (no user data expected)"
            if d.kind in ("nvme", "mmc") else "n/a",
            "model_qualified": ctx.approved.is_approved(d.model, d.firmware),
            "capabilities": caps,
        },
        "policy": {"target": P.PURGE, "achieved": j.result, "reason": j.reason, "standard_refs": STANDARDS,
                   "verification_policy": "Mandatory verification by before/after sample comparison "
                                          "(first+last 1 GiB, random chunks, planted markers); overwrite "
                                          "jobs also read back every sector."},
        "operation": {"technique": j.completed.technique if j.completed else j.technique,
                      "planned": d.plan.to_dict(), "attempts": job.attempts if job else [],
                      "flags": job.flags if job else {},
                      "full_readback": bool(j.completed and j.completed.actions[0].kind == "overwrite")},
        "assurance": j.assurance,
        "disposition_note": ctx.disposition,
        "integrity": {"session_log_sha256": hashlib.sha256("\n".join(ctx.log.lines).encode()).hexdigest()},
    }
    if crypto_used(job):
        rec["crypto_erase"] = {
            "note": "Fields per NIST SP 800-88 Rev. 2 section 3.2.5; values not reported by the drive are "
                    "vendor-asserted or unknown.",
            "encryption_algorithm": "vendor-asserted", "key_strength": "unknown",
            "key_generation": "vendor-asserted", "all_key_copies_sanitized": "vendor-asserted",
            "data_always_encrypted": "vendor-asserted", "key_wrapping": "unknown",
            "fips_140_status": "unknown", "media_encrypt_reported": sed.get("media_encrypt"),
        }
    return rec


def incomplete_record(ctx, journal, key, entry):
    ident = entry.get("identity", {})
    return {
        "schema": "wipekey.cert/1",
        "certificate": {"cert_id": str(uuid.uuid4()), "supersedes": None,
                        "interrupted_job_cert_id": entry.get("cert_id"), "issued_utc": iso(),
                        "time_source": ctx.time_source, "raw_rtc": ctx.raw_rtc, "wipekey_build_id": ctx.build_id,
                        "tool_versions": ctx.tool_versions, "session_id": journal.get("session_id"),
                        "config_sha256": ctx.config_sha256, "models_sha256": ctx.models_sha256},
        "org": dict(ctx.org_block(), operator=journal.get("operator")),
        "host": journal.get("host", {}),
        "drive": {"model": ident.get("model"), "serial": ident.get("serial"), "firmware": ident.get("firmware"),
                  "wwn": ident.get("wwn"), "capacity_bytes": ident.get("size"), "interface": entry.get("kind")},
        "policy": {"target": P.PURGE, "achieved": P.INCOMPLETE, "standard_refs": STANDARDS,
                   "reason": f"Job was interrupted while '{entry.get('state')}' ({entry.get('technique')}). "
                             "Data may remain. Run WipeKey on this computer again."},
        "operation": {"technique": entry.get("technique"), "attempts": [], "journal_events": entry.get("events", [])},
        "assurance": {"result": "not verified"},
        "disposition_note": None,
        "integrity": {},
    }
