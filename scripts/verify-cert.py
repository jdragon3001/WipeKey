#!/usr/bin/env python3
"""Verify WipeKey certificates and the per-stick hash chain. Standard library only (runs on any PC with Python 3).

    python3 verify-cert.py E:\\                 # a CERTS drive (uses keys/signing.pub.pem on it)
    python3 verify-cert.py CERTS/ --pubkey trusted.pem   # check against a key from the key registry

Exit code 0 = every record verified and the chain is unbroken.
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import sys

# ---- Ed25519 verification (RFC 8032), pure Python ----
P = 2 ** 255 - 19
Q = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
I = pow(2, (P - 1) // 4, P)


def _xrecover(y, sign):
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * I % P
    if (x * x - xx) % P:
        return None
    if x == 0 and sign:
        return None
    if x & 1 != sign:
        x = P - x
    return x


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    A = (y1 - x1) * (y2 - x2) % P
    B = (y1 + x1) * (y2 + x2) % P
    C = t1 * 2 * D * t2 % P
    Dd = z1 * 2 * z2 % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def _mul(s, pt):
    r = (0, 1, 1, 0)
    while s:
        if s & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        s >>= 1
    return r


def _enc(pt):
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    x, y = x * zi % P, y * zi % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _dec(s):
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= P:
        return None
    x = _xrecover(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


_By = 4 * pow(5, P - 2, P) % P
_B = (_xrecover(_By, 0), _By, 1, _xrecover(_By, 0) * _By % P)


def ed25519_verify(pub, msg, sig):
    if len(sig) != 64 or len(pub) != 32:
        return False
    A, R = _dec(pub), _dec(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= Q:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % Q
    return _enc(_mul(S, _B)) == _enc(_add(R, _mul(h, A)))


# ---- WipeKey records ----
def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def payload(rec):
    r = json.loads(json.dumps(rec))
    r.get("integrity", {}).pop("record_sha256", None)
    r.get("integrity", {}).pop("signature", None)
    return canonical(r)


def load_pub(path):
    with open(path) as f:
        der = base64.b64decode("".join(l for l in f if not l.startswith("-----")))
    return der[-32:]


def check(root, pubkey_path=None):
    pub = load_pub(pubkey_path or os.path.join(root, "keys", "signing.pub.pem"))
    fp = hashlib.sha256(pub).hexdigest()
    files = sorted(glob.glob(os.path.join(root, "reports", "*", "*.json"))
                   + glob.glob(os.path.join(root, "hosts", "*.json")))
    recs, bad = {}, 0
    for f in files:
        if os.path.basename(f).startswith("inventory-"):
            continue
        with open(f, encoding="utf-8") as fh:
            rec = json.load(fh)
        integ = rec.get("integrity", {})
        body = payload(rec)
        problems = []
        if hashlib.sha256(body).hexdigest() != integ.get("record_sha256"):
            problems.append("content changed (hash mismatch)")
        if integ.get("key_fingerprint") != fp:
            problems.append("signed by a different key")
        try:
            sig = bytes.fromhex(integ.get("signature", ""))
        except ValueError:
            sig = b""
        if not ed25519_verify(pub, body, sig):
            problems.append("signature invalid")
        name = os.path.relpath(f, root)
        res = (rec.get("policy") or {}).get("achieved") or rec.get("host_result")
        if problems:
            bad += 1
            print(f"BAD   {name}: {'; '.join(problems)}")
        else:
            print(f"ok    {name}  {res}")
        recs[integ.get("record_sha256")] = integ.get("prev_record_sha256")
    # chain: exactly one record starts the chain; every prev must exist; no forks
    starts = [h for h, prev in recs.items() if prev is None]
    missing = [h for h, prev in recs.items() if prev is not None and prev not in recs]
    children = {}
    for h, prev in recs.items():
        children.setdefault(prev, []).append(h)
    forks = {k: v for k, v in children.items() if len(v) > 1}
    if len(starts) > 1:
        print(f"CHAIN {len(starts)} records claim to be the first record")
    for h in missing:
        print(f"CHAIN record {h[:16]} points to a missing record (deleted?)")
    for k, v in forks.items():
        print(f"CHAIN fork after {str(k)[:16]}: {len(v)} records")
    chain_ok = len(starts) <= 1 and not missing and not forks
    print(f"\n{len(recs)} records, {bad} bad, chain {'intact' if chain_ok else 'BROKEN'}; key {fp}")
    return bad == 0 and chain_ok


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("certs", help="path to the CERTS drive or a copy of it")
    ap.add_argument("--pubkey", help="trusted public key PEM (from the key registry)")
    a = ap.parse_args()
    sys.exit(0 if check(a.certs, a.pubkey) else 1)
