"""CERTS partition: mount, signing key, certificates, host records, CSV, journal. One writer (a lock)."""
import csv
import datetime
import hashlib
import io
import json
import os
import threading
import uuid

from .util import iso, fsync_dir, rd

MOUNT = "/certs"
CSV_FIELDS = ["issued_utc", "cert_id", "result", "reason", "asset_tag", "host_make", "host_model",
              "host_serial", "drive_model", "drive_serial", "capacity_bytes", "interface", "technique",
              "coverage_pct", "operator", "disposition_note", "supersedes", "record_sha256"]


class StoreError(Exception):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signed_payload(record):
    r = json.loads(json.dumps(record))
    integ = r.get("integrity", {})
    integ.pop("record_sha256", None)
    integ.pop("signature", None)
    return canonical(r)


def csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


class Store:
    def __init__(self, runner, log, node):
        self.runner, self.log, self.node = runner, log, node
        self.lock = threading.Lock()
        self.mounted = False
        self.pubkey_raw = None
        self.utc_offset_hours = 0.0

    # ---- mount -------------------------------------------------------------
    def mount(self):
        os.makedirs(MOUNT, exist_ok=True)
        if os.path.ismount(MOUNT):
            self.mounted = True
            return
        self.runner.run(["fsck.vfat", "-a", "-w", self.node], timeout=300)
        # FAT stores local time; Windows/macOS show it as-is, so write the operator's local time.
        opts = "rw,nosuid,nodev,noexec,noatime,utf8,shortname=mixed"
        opts += f",time_offset={int(round(self.utc_offset_hours * 60))}"
        r = self.runner.run(["mount", "-t", "vfat", "-o", opts, self.node, MOUNT])
        if not r.ok:
            raise StoreError(f"could not mount CERTS: {r.text.strip()}")
        self.mounted = True
        for sub in ("wipekey", "keys", "config", "journal", "reports", "hosts"):
            os.makedirs(self.p(sub), exist_ok=True)

    def unmount(self):
        os.sync()
        if os.path.ismount(MOUNT):
            r = self.runner.run(["umount", MOUNT])
            if not r.ok:
                return False
        self.mounted = False
        return True

    def set_utc_offset(self, hours):
        """Use the configured time zone for file times and folder names; remounts if it changed."""
        try:
            hours = float(hours or 0)
        except (TypeError, ValueError):
            hours = 0.0
        if hours == self.utc_offset_hours:
            return
        self.utc_offset_hours = hours
        if self.mounted and self.unmount():
            self.mount()

    def local_day(self, issued_utc):
        """Folder name (YYYY-MM-DD) for a record, in the operator's local date. Records stay in UTC."""
        try:
            t = datetime.datetime.strptime(issued_utc, "%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            return (issued_utc or "unknown")[:10]
        return (t + datetime.timedelta(hours=self.utc_offset_hours)).strftime("%Y-%m-%d")

    def p(self, *parts):
        return os.path.join(MOUNT, *parts)

    def free_bytes(self):
        st = os.statvfs(MOUNT)
        return st.f_bavail * st.f_frsize

    # ---- small atomic files ----------------------------------------------------
    def write_atomic(self, rel, data):
        path = self.p(rel)
        tmp = path + ".tmp"
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        fsync_dir(os.path.dirname(path))

    def write_excl(self, rel, data):
        path = self.p(rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(os.path.dirname(path))

    def read_json(self, rel, default=None):
        try:
            with open(self.p(rel), "rb") as f:
                return json.loads(f.read().decode("utf-8"))
        except (OSError, ValueError):
            return default

    def state(self):
        return self.read_json("wipekey/state.json", {}) or {}

    def save_state(self, st):
        self.write_atomic("wipekey/state.json", json.dumps(st, indent=1, sort_keys=True).encode())

    # ---- key ---------------------------------------------------------------
    KEY = "keys/signing.key"

    def has_key(self):
        return os.path.exists(self.p(self.KEY))

    def create_key(self):
        r = self.runner.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", self.p(self.KEY)])
        if not r.ok:
            raise StoreError("could not create signing key: " + r.text[-300:])
        os.sync()
        if not self.load_key():
            raise StoreError("created signing key can't be read back")

    def load_key(self):
        r = self.runner.run(["openssl", "pkey", "-in", self.p(self.KEY), "-pubout", "-outform", "DER"], binary=True)
        if not r.ok or len(r.out) < 32:
            return False
        self.pubkey_raw = r.out[-32:]
        pem = self.runner.run(["openssl", "pkey", "-in", self.p(self.KEY), "-pubout"])
        if pem.ok and not os.path.exists(self.p("keys/signing.pub.pem")):
            self.write_atomic("keys/signing.pub.pem", pem.out.encode())
        return True

    @property
    def fingerprint(self):
        return hashlib.sha256(self.pubkey_raw).hexdigest() if self.pubkey_raw else None

    def sign(self, data):
        tmp = f"/tmp/wk-sign-{uuid.uuid4().hex}"
        with open(tmp, "wb") as f:
            f.write(data)
        try:
            r = self.runner.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.p(self.KEY),
                                 "-in", tmp], binary=True)
        finally:
            os.unlink(tmp)
        if not r.ok or len(r.out) != 64:
            raise StoreError("signing failed: " + r.err.decode("utf-8", "replace")[-300:])
        return r.out.hex()

    # ---- stick identity -----------------------------------------------------
    def read_id(self):
        return self.read_json("wipekey/ID")

    def write_id(self, ventoy_uuid):
        self.write_atomic("wipekey/ID", json.dumps({"ventoy_uuid": ventoy_uuid, "key_fingerprint": self.fingerprint,
                                                    "created_utc": iso()}, indent=1).encode())

    # ---- records ---------------------------------------------------------------
    def _seal(self, record, st):
        integ = record.setdefault("integrity", {})
        integ["prev_record_sha256"] = st.get("last_record_sha256")
        integ["key_fingerprint"] = self.fingerprint
        integ["signature_alg"] = "Ed25519"
        payload = signed_payload(record)
        integ["record_sha256"] = hashlib.sha256(payload).hexdigest()
        integ["signature"] = self.sign(payload)
        return integ["record_sha256"]

    def issue(self, record, kind="cert"):
        """Sign, chain and write a record. kind: cert -> reports/<date>/<id>.json; host -> hosts/<id>.json."""
        from . import pdf
        with self.lock:
            st = self.state()
            digest = self._seal(record, st)
            data = json.dumps(record, indent=1, sort_keys=True, ensure_ascii=False).encode("utf-8")
            if kind == "cert":
                day = self.local_day(record["certificate"]["issued_utc"])
                rel = f"reports/{day}/{record['certificate']['cert_id']}"
            else:
                rel = f"hosts/{record['host_record_id']}"
            last_err = None
            for _ in range(3):
                try:
                    self.write_excl(rel + ".json", data)
                    break
                except FileExistsError:
                    raise
                except OSError as e:
                    last_err = e
            else:
                raise StoreError(f"could not write {rel}.json: {last_err}")
            try:
                self.write_excl(rel + ".pdf", pdf.render(record, kind))
            except Exception as e:
                self.log(f"PDF for {rel} failed: {e}")
            if kind == "cert":
                self._csv(record)
            st["last_record_sha256"] = digest
            st["last_issued_utc"] = record.get("certificate", {}).get("issued_utc") or record.get("issued_utc")
            st["records_issued"] = st.get("records_issued", 0) + 1
            self.save_state(st)
            self.log(f"issued {kind} {rel} sha256={digest}")
            return rel

    def _csv(self, rec):
        c, h, d, pol, a = (rec["certificate"], rec["host"], rec["drive"], rec["policy"], rec.get("assurance", {}))
        row = {"issued_utc": c["issued_utc"], "cert_id": c["cert_id"], "result": pol["achieved"],
               "reason": pol.get("reason", ""), "asset_tag": h.get("asset_tag"), "host_make": h.get("make"),
               "host_model": h.get("model"), "host_serial": h.get("serial"), "drive_model": d.get("model"),
               "drive_serial": d.get("serial"), "capacity_bytes": d.get("capacity_bytes"),
               "interface": d.get("interface"), "technique": rec["operation"].get("technique"),
               "coverage_pct": a.get("coverage_pct"), "operator": rec["org"].get("operator"),
               "disposition_note": rec.get("disposition_note"), "supersedes": c.get("supersedes"),
               "record_sha256": rec["integrity"]["record_sha256"]}
        path = self.p("log.csv")
        new = not os.path.exists(path)
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=CSV_FIELDS, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
        if new:
            w.writeheader()
        w.writerow({k: csv_safe(v) for k, v in row.items()})
        with open(path, "a", encoding="utf-8", newline="") as f:
            f.write(buf.getvalue())
            f.flush()
            os.fsync(f.fileno())

    # ---- journal ------------------------------------------------------------------
    def journal_write(self, j):
        with self.lock:
            self.write_atomic(f"journal/{j['session_id']}.json",
                              json.dumps(j, indent=1, sort_keys=True, default=str).encode())

    def open_journals(self):
        out = []
        try:
            names = sorted(os.listdir(self.p("journal")))
        except OSError:
            return out
        for n in names:
            if n.endswith(".json"):
                j = self.read_json(f"journal/{n}")
                if j and not j.get("closed"):
                    out.append(j)
        return out

    def our_password_ids(self):
        return set((self.state().get("ata_password_set") or {}).keys())

    def mark_password(self, identity, is_set):
        with self.lock:
            st = self.state()
            pw = st.setdefault("ata_password_set", {})
            if is_set:
                pw[identity] = iso()
            else:
                pw.pop(identity, None)
            self.save_state(st)


def build_id():
    return rd("/etc/wipekey/build-id") or "unknown"


def tool_versions():
    return {"wipekey": rd("/etc/wipekey/version"), "build_id": build_id(), "nwipe": "0.43.1",
            "nvme-cli": "2.15", "openSeaChest": "25.05.3", "sedutil": "1.20.0", "hdparm": "9.65",
            "kernel": rd("/proc/sys/kernel/osrelease")}
