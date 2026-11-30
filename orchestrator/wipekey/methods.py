"""Execute plan actions. Every destructive command goes through runner.destructive()."""
import os
import re
import threading
import time

from . import caps as capsmod
from .runner import SafetyError
from .util import iso, rd

ATA_PASSWORD = "WipeKey"
OSC = ["--confirm", "this-will-erase-data", "--noBanner"]
POLL = 5
MAX_WAIT = 72 * 3600


class Job:
    def __init__(self, runner, log, drive, journal_event, set_status):
        self.runner, self.log, self.drive = runner, log, drive
        self.journal_event = journal_event
        self.set_status = set_status
        self.attempts = []
        self.flags = {}
        self.media_verification_state = False

    def attempt(self, action, results, ok, note="", **extra):
        a = {"action": action.kind, "technique": action.desc, "result": "ok" if ok else "failed",
             "note": note, "commands": [r.record() for r in results if r is not None], **extra}
        if results:
            a["start"], a["end"] = results[0].start, results[-1].end
        self.attempts.append(a)
        self.log(f"{self.drive.name}: {action.desc}: {'ok' if ok else 'FAILED'} {note}")
        return ok


# ---- NVMe ---------------------------------------------------------------------
def _wait_nvme(job, what):
    d, r = job.drive, job.runner
    start, misses, log = time.time(), 0, None
    while time.time() - start < MAX_WAIT:
        log = capsmod.sanitize_log(r, d.ctrl)
        if log is None:
            misses += 1
            if misses > 12:
                return False, None
        elif log["state"] == 2:
            job.set_status(f"{what}: {100 * log['sprog'] / 65535:.0f}% (drive-reported)", log["sprog"] / 65535)
        else:
            return log["state"] in (1, 4, 5), log
        time.sleep(POLL)
    return False, log


def nvme_wait_sanitize(job, a):
    ok, log = _wait_nvme(job, "Finishing earlier sanitize")
    return job.attempt(a, [], ok, f"sanitize log: {log}", sanitize_log=log)


def nvme_sanitize(job, a):
    d = job.drive
    cmd = ["nvme", "sanitize", d.ctrl, f"--sanact={a.params['sanact']}"]
    if a.params.get("emvs"):
        cmd.append("--emvs")
    res = job.runner.destructive(d, cmd, timeout=600)
    if res.dry:
        return job.attempt(a, [res], True, "dry run")
    if not res.ok:
        return job.attempt(a, [res], False, "drive rejected the command")
    ok, log = _wait_nvme(job, a.desc)
    if log and log["state"] == 5:
        job.media_verification_state = True
    job.flags.update({"ause": False, "no_dealloc": False, "emvs": bool(a.params.get("emvs"))})
    return job.attempt(a, [res], ok, f"sanitize status: {log['state_text'] if log else 'unreadable'}",
                       sanitize_log=log)


def nvme_exit_media_verification(job):
    res = job.runner.destructive(job.drive, ["nvme", "sanitize", job.drive.ctrl, "--sanact=5"], timeout=120)
    job.media_verification_state = False
    return res


def nvme_format(job, a):
    d = job.drive
    ses = a.params["ses"]
    if a.params["nsid"] == "all":
        lbafs = set((a.params.get("lbafs") or {}).values())
        if len(lbafs) != 1 or None in lbafs:
            return job.attempt(a, [], False, f"namespaces use different LBA formats {lbafs}; not formatting")
        cmd = ["nvme", "format", d.ctrl, "--namespace-id=0xffffffff", f"--lbaf={lbafs.pop()}",
               f"--ses={ses}", "--force", "--timeout=21600000"]
    else:
        if a.params.get("lbaf") is None:
            return job.attempt(a, [], False, "unknown current LBA format")
        cmd = ["nvme", "format", a.params["node"], f"--lbaf={a.params['lbaf']}", f"--ses={ses}",
               "--force", "--timeout=21600000"]
    job.set_status(a.desc + " (drive-internal)")
    res = job.runner.destructive(d, cmd, timeout=None)
    if not res.dry:
        time.sleep(2)
        job.runner.run(["nvme", "ns-rescan", d.ctrl])
        time.sleep(2)
    return job.attempt(a, [res], res.ok, "" if res.ok else "format failed")


# ---- ATA ----------------------------------------------------------------------
def _ata_status(job):
    r = job.runner.run(["hdparm", "--sanitize-status", job.drive.node], timeout=30)
    return capsmod.parse_sanitize_status(r.text), r


def ata_wait_sanitize(job, a):
    start = time.time()
    while time.time() - start < MAX_WAIT:
        st, r = _ata_status(job)
        if not st["in_progress"]:
            return job.attempt(a, [r], not st["failed"], st["raw"][-200:])
        job.set_status("Finishing earlier sanitize (drive-internal)")
        time.sleep(30)
    return job.attempt(a, [], False, "timed out")


def ata_sanitize(job, a):
    d = job.drive
    mode = {"crypto": "cryptoerase", "block": "blockerase", "overwrite": "overwrite"}[a.params["mode"]]
    cmd = ["openSeaChest_Erase", "-d", d.node, "--sanitize", mode, "--poll"]
    if a.params.get("restore_max"):
        cmd.append("--eraseRestoreMaxPrep")
    job.set_status(a.desc + " (drive-internal, can't be stopped)")
    res = job.runner.destructive(d, cmd + OSC, timeout=None)
    if res.dry:
        return job.attempt(a, [res], True, "dry run")
    st, r2 = _ata_status(job)
    ok = res.ok and not st["failed"] and not st["in_progress"]
    return job.attempt(a, [res, r2], ok, st["raw"][-200:], sanitize_status=st)


def _security_state(job):
    r = job.runner.run(["hdparm", "-I", job.drive.node], timeout=60)
    return capsmod.parse_hdparm_i(r.text), r


def _security_disable(job, results):
    d = job.drive
    for op in ("--security-unlock", "--security-disable"):
        results.append(job.runner.destructive(
            d, ["hdparm", "--user-master", "u", op, ATA_PASSWORD, d.node], timeout=60))


def ata_secure_erase(job, a):
    d = job.drive
    results = []
    job.journal_event("ata_password_set", {"password": "WipeKey default", "identity": d.key})
    cmd = ["openSeaChest_Erase", "-d", d.node, "--ataSecureErase",
           "enhanced" if a.params["enhanced"] else "normal", "--ataSecPassword", ATA_PASSWORD]
    if a.params.get("restore_max"):
        cmd.append("--eraseRestoreMaxPrep")
    job.set_status(a.desc + (f" (drive estimate {a.params['minutes']} min)" if a.params.get("minutes") else ""))
    res = job.runner.destructive(d, cmd + OSC, timeout=None)
    results.append(res)
    if res.dry:
        return job.attempt(a, results, True, "dry run")
    st, r2 = _security_state(job)
    results.append(r2)
    if st.get("security_enabled") or st.get("security_locked"):
        _security_disable(job, results)
        st, r3 = _security_state(job)
        results.append(r3)
    cleared = not st.get("security_enabled") and not st.get("security_locked")
    if cleared:
        job.journal_event("ata_password_cleared", {"identity": d.key})
    note = "" if cleared else "DRIVE STILL HAS A PASSWORD SET: 'WipeKey' (user)"
    return job.attempt(a, results, res.ok and cleared, note)


def ata_unlock(job, a):
    results = []
    _security_disable(job, results)
    st, r = _security_state(job)
    results.append(r)
    ok = not st.get("security_locked") and not st.get("security_enabled")
    if ok:
        job.journal_event("ata_password_cleared", {"identity": job.drive.key})
    return job.attempt(a, results, ok)


# ---- SAS ----------------------------------------------------------------------
def sas_sanitize(job, a):
    d = job.drive
    cmd = ["sg_sanitize", "--" + a.params["mode"], "--quick"]
    if a.params["mode"] == "overwrite":
        cmd.append("--zero")
    job.set_status(a.desc + " (drive-internal)")
    res = job.runner.destructive(d, cmd + [d.node], timeout=None)
    return job.attempt(a, [res], res.ok)


# ---- TCG ------------------------------------------------------------------------
def psid_revert(job, a):
    d = job.drive
    node = d.ctrl or d.node
    psid = (d.psid or "").replace("-", "").replace(" ", "").upper()
    res = job.runner.destructive(d, ["sedutil-cli", "--yesIreallywanttoERASEALLmydatausingthePSID", psid, node],
                                 timeout=600, secrets=(psid,))
    if res.dry:
        return job.attempt(a, [res], True, "dry run")
    time.sleep(2)
    after = capsmod.sed(job.runner, d)
    ok = res.ok and not after.get("locked")
    return job.attempt(a, [res], ok, "" if ok else "PSID revert refused (wrong PSID, or Block SID set in BIOS?)",
                       sed_after=after)


# ---- eMMC -----------------------------------------------------------------------
def mmc_discard(job, a):
    res = job.runner.destructive(job.drive, ["blkdiscard", "-f", job.drive.node], timeout=None)
    job.attempt(a, [res], res.ok, "" if res.ok else "discard not supported; continuing to Sanitize")
    return True


def mmc_sanitize(job, a):
    res = job.runner.destructive(job.drive, ["mmc", "sanitize", job.drive.node], timeout=None)
    return job.attempt(a, [res], res.ok)


# ---- Overwrite (nwipe) --------------------------------------------------------------
def _stat_sectors(name):
    f = rd(f"/sys/class/block/{name}/stat").split()
    return (int(f[2]) + int(f[6])) if len(f) > 6 else 0


def overwrite(job, a):
    node = a.params["node"]
    name = os.path.basename(node)
    size = int(rd(f"/sys/class/block/{name}/size", "0") or 0)
    logf = f"/tmp/nwipe-{name}-{int(time.time())}.log"
    cmd = ["nwipe", "--autonuke", "--nogui", "--nowait", "--nosignals", "--method=random",
           "--verify=last", "--rounds=1", "--noblank", "--PDFreportpath=noPDF", f"--logfile={logf}", node]
    done = threading.Event()
    base = _stat_sectors(name)

    def watch():
        t0 = time.time()
        while not done.wait(3):
            moved = _stat_sectors(name) - base
            frac = min(1.0, moved / max(1, 2 * size))
            el = time.time() - t0
            eta = el / frac - el if frac > 0.01 else 0
            job.set_status(f"Overwrite+verify {name}: {100 * frac:.1f}%"
                           + (f", about {eta / 3600:.1f} h left" if eta else ""), frac)

    th = threading.Thread(target=watch, daemon=True)
    th.start()
    try:
        res = job.runner.destructive(job.drive, cmd, timeout=None)
    finally:
        done.set()
    if res.dry:
        return job.attempt(a, [res], True, "dry run")
    log = rd(logf)
    # Drive Status table row, e.g. "       sda | Erased | 1202 MB/s | ..." (other tables hold numbers)
    found = re.findall(r"^\s*" + re.escape(name) + r"\s*\|\s*([A-Za-z]+)\s*\|", log, re.M)
    status = found[-1] if found else "unknown"
    ok = res.ok and status == "Erased"
    return job.attempt(a, [res], ok, f"nwipe status: {status}", nwipe_log_tail=log[-3000:],
                       passes=1, pattern="PRNG", verify="full read-back (nwipe --verify=last)")


DISPATCH = {
    "nvme_wait_sanitize": nvme_wait_sanitize, "nvme_sanitize": nvme_sanitize, "nvme_format": nvme_format,
    "ata_wait_sanitize": ata_wait_sanitize, "ata_sanitize": ata_sanitize,
    "ata_secure_erase": ata_secure_erase, "ata_unlock": ata_unlock,
    "sas_sanitize": sas_sanitize, "psid_revert": psid_revert,
    "mmc_discard": mmc_discard, "mmc_sanitize": mmc_sanitize, "overwrite": overwrite,
}


def run_action(job, a):
    try:
        return DISPATCH[a.kind](job, a)
    except SafetyError as e:
        job.attempt(a, [], False, f"SAFETY STOP: {e}")
        raise
    except Exception as e:
        return job.attempt(a, [], False, f"error: {type(e).__name__}: {e}")


def run_alternative(job, alt):
    """Run the actions in order. For sanitize sequences (crypto then block), a later step failing after an
    earlier one succeeded re-runs the successful step once, so the drive doesn't stay in a failed state."""
    last_ok = None
    for a in alt.actions:
        if run_action(job, a):
            last_ok = a
            continue
        if last_ok is not None and a.kind in ("nvme_sanitize", "ata_sanitize"):
            if run_action(job, last_ok):
                return True
        return False
    return True


def stamp():
    return iso()
