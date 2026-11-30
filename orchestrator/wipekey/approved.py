"""approved_models.json is only trusted if signed with the off-stick admin key baked into the image."""
import hashlib
import json
import os

ADMIN_PUB = "/etc/wipekey/admin.pub.pem"


class Approved:
    def __init__(self, entries=None, sha256=None, status="none"):
        self.entries = entries or []
        self.sha256 = sha256
        self.status = status

    def is_approved(self, model, firmware):
        for e in self.entries:
            if e.get("model", "").strip().lower() == (model or "").strip().lower():
                fws = e.get("firmware", "*")
                if fws == "*" or firmware in fws:
                    return True
        return False


def load(runner, path, sig_path):
    if not os.path.exists(path):
        return Approved(status="no list")
    with open(path, "rb") as f:
        data = f.read()
    digest = hashlib.sha256(data).hexdigest()
    if not os.path.exists(ADMIN_PUB) or not os.path.exists(sig_path):
        return Approved(sha256=digest, status="ignored: unsigned or no admin key in this build")
    r = runner.run(["openssl", "pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", ADMIN_PUB,
                    "-in", path, "-sigfile", sig_path])
    if not r.ok:
        return Approved(sha256=digest, status="ignored: signature does not verify")
    try:
        entries = json.loads(data.decode("utf-8")).get("models", [])
    except ValueError:
        return Approved(sha256=digest, status="ignored: not valid JSON")
    return Approved(entries, digest, "verified")
