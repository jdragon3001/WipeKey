"""Read what each drive supports. Read-only commands only."""
import re
import struct


# ---- NVMe (raw binary structures, independent of nvme-cli's JSON layout) ----
def parse_id_ctrl(b):
    if len(b) < 4096:
        raise ValueError(f"id-ctrl returned {len(b)} bytes")
    sanicap = struct.unpack_from("<I", b, 328)[0]
    oacs = struct.unpack_from("<H", b, 256)[0]
    fna = b[524]
    return {
        "vid": struct.unpack_from("<H", b, 0)[0],
        "sn": b[4:24].decode("ascii", "replace").strip(),
        "mn": b[24:64].decode("ascii", "replace").strip(),
        "fr": b[64:72].decode("ascii", "replace").strip(),
        "oacs": oacs,
        "format_supported": bool(oacs & 0x2),
        "security_send_recv": bool(oacs & 0x1),
        "fna": fna,
        "format_all_ns": bool(fna & 0x1),
        "secure_erase_all_ns": bool(fna & 0x2),
        "format_crypto": bool(fna & 0x4),
        "sanicap": sanicap,
        "sanitize_crypto": bool(sanicap & 0x1),
        "sanitize_block": bool(sanicap & 0x2),
        "sanitize_overwrite": bool(sanicap & 0x4),
        "media_verification": bool(sanicap & 0x8),
        "no_dealloc_inhibited": bool(sanicap & (1 << 29)),
        "nodmmas": (sanicap >> 30) & 0x3,
        "tnvmcap": int.from_bytes(b[280:296], "little"),
        "unvmcap": int.from_bytes(b[296:312], "little"),
        "nn": struct.unpack_from("<I", b, 516)[0],
    }


def parse_id_ns(b):
    if len(b) < 4096:
        raise ValueError(f"id-ns returned {len(b)} bytes")
    flbas = b[26]
    return {
        "nsze": struct.unpack_from("<Q", b, 0)[0],
        "nlbaf": b[25],
        "flbas": flbas,
        "lbaf": (flbas & 0xF) | (((flbas >> 5) & 0x3) << 4),
        "dlfeat": b[33],
        "dlfeat_reads_zero": (b[33] & 0x7) == 1,
    }


SSTAT = {0: "never sanitized", 1: "completed", 2: "in progress", 3: "failed",
         4: "completed (no deallocate)", 5: "in media verification state"}


def parse_sanitize_log(b):
    if len(b) < 20:
        raise ValueError(f"sanitize-log returned {len(b)} bytes")
    sprog, sstat = struct.unpack_from("<HH", b, 0)
    scdw10, eto, etbe, etce = struct.unpack_from("<IIII", b, 4)
    st = sstat & 0x7
    return {"sprog": sprog, "sstat": sstat, "state": st, "state_text": SSTAT.get(st, f"unknown {st}"),
            "global_data_erased": bool(sstat & 0x100), "scdw10": scdw10,
            "eto": eto, "etbe": etbe, "etce": etce}


def nvme(runner, d):
    caps = {}
    r = runner.run(["nvme", "id-ctrl", d.ctrl, "-b"], binary=True)
    if not r.ok:
        return {"error": "nvme id-ctrl failed: " + r.err.decode("utf-8", "replace")[-200:]}
    caps.update(parse_id_ctrl(r.out))
    caps["namespaces"] = {}
    for node, _, _ in d.namespaces:
        r = runner.run(["nvme", "id-ns", node, "-b"], binary=True)
        if r.ok:
            try:
                caps["namespaces"][node] = parse_id_ns(r.out)
            except ValueError as e:
                caps["namespaces"][node] = {"error": str(e)}
    caps["sanitize_log"] = sanitize_log(runner, d.ctrl)
    if caps["security_send_recv"]:
        r = runner.run(["nvme", "security-recv", d.ctrl, "-p", "0xef", "-s", "0", "-t", "16", "-x", "16"])
        caps["ata_security"] = parse_nvme_ata_security(r.text) if r.ok else None
    return caps


def parse_nvme_ata_security(text):
    """Security status from SECURITY RECEIVE, protocol 0xEF (ATA Device Server Password Security, SAT).
    A BIOS can freeze it at boot; a frozen Samsung NVMe then refuses Format with Invalid Opcode."""
    m = re.search(r"^\s*0000:((?:\s+[0-9a-fA-F]{2}){10,16})", text, re.M)
    if not m:
        return None
    b = [int(x, 16) for x in m.group(1).split()]
    if (b[0] << 8 | b[1]) != 0x0E:
        return None
    s = b[9]
    if not s & 0x01:
        return {"supported": False, "frozen": False}
    return {"supported": True, "enabled": bool(s & 0x02), "locked": bool(s & 0x04),
            "frozen": bool(s & 0x08), "count_expired": bool(s & 0x10), "enhanced_erase": bool(s & 0x20),
            "status_byte": f"{s:#04x}"}


def sanitize_log(runner, ctrl):
    r = runner.run(["nvme", "sanitize-log", ctrl, "-b"], binary=True)
    if not r.ok:
        return None
    try:
        return parse_sanitize_log(r.out)
    except ValueError:
        return None


# ---- ATA (hdparm -I text) ----
def parse_hdparm_i(text):
    def has(pat):
        return re.search(pat, text, re.M) is not None
    sec = ""
    m = re.search(r"^Security:\s*\n((?:[ \t].*\n?)*)", text, re.M)
    if m:
        sec = m.group(1)
    c = {
        "model": _grab(r"Model Number:\s*(.+)", text),
        "serial": _grab(r"Serial Number:\s*(.+)", text),
        "firmware": _grab(r"Firmware Revision:\s*(.+)", text),
        "wwn": _grab(r"Logical Unit WWN Device Identifier:\s*(\w+)", text),
        "ssd": "Solid State Device" in text,
        "sanitize": has(r"^\s*\*\s+SANITIZE feature set"),
        "sanitize_crypto": has(r"^\s*\*\s+CRYPTO_SCRAMBLE_EXT"),
        "sanitize_overwrite": has(r"^\s*\*\s+OVERWRITE_EXT"),
        "sanitize_block": has(r"^\s*\*\s+BLOCK_ERASE_EXT"),
        "security_supported": bool(sec) and re.search(r"^\s+supported\s*$", sec, re.M) is not None
        and re.search(r"not\s+supported", sec) is None,
        "security_enabled": bool(sec) and re.search(r"not\s+enabled", sec) is None,
        "security_locked": bool(sec) and re.search(r"not\s+locked", sec) is None,
        "security_frozen": bool(sec) and re.search(r"not\s+frozen", sec) is None,
        "security_count_expired": bool(sec) and re.search(r"not\s+expired", sec) is None,
        "enhanced_erase": re.search(r"^\s+supported: enhanced erase", sec, re.M) is not None,
        "se_minutes": _int(_grab(r"(\d+)min for SECURITY ERASE UNIT", sec)),
        "ese_minutes": _int(_grab(r"(\d+)min for ENHANCED SECURITY ERASE UNIT", sec)),
        "trim": has(r"Data Set Management TRIM supported"),
    }
    if not sec:
        for k in ("security_supported", "security_enabled", "security_locked", "security_frozen"):
            c[k] = False
    return c


def parse_hdparm_n(text):
    m = re.search(r"max sectors\s*=\s*(\d+)/(\d+),\s*HPA is (\w+)", text)
    if not m:
        return None
    return {"current_max": int(m.group(1)), "native_max": int(m.group(2)),
            "hpa_enabled": m.group(3) == "enabled"}


def parse_sanitize_status(text):
    t = text.lower()
    return {"in_progress": "in progress" in t, "frozen": "frozen" in t and "not frozen" not in t,
            "last_ok": "without error" in t, "failed": "failed" in t or "with error" in t and "without error" not in t,
            "raw": text.strip()[-500:]}


def ata(runner, d):
    r = runner.run(["hdparm", "-I", d.node], timeout=60)
    if not r.ok and "Model Number" not in r.text:
        return {"error": "hdparm -I failed: " + r.text[-200:]}
    c = parse_hdparm_i(r.text)
    n = runner.run(["hdparm", "-N", d.node], timeout=30)
    c["hpa"] = parse_hdparm_n(n.text)
    if c["sanitize"]:
        s = runner.run(["hdparm", "--sanitize-status", d.node], timeout=30)
        c["sanitize_status"] = parse_sanitize_status(s.text)
    return c


# ---- SAS ----
def sas(runner, d):
    c = {}
    for name, sa in (("sanitize_overwrite", 1), ("sanitize_block", 2), ("sanitize_crypto", 3)):
        r = runner.run(["sg_opcodes", "--opcode=0x48," + str(sa), d.node], timeout=30)
        t = r.text.lower()
        if not r.ok or "not supported" in t:
            c[name] = False if r.ok else None
        else:
            c[name] = "supported" in t
    return c


# ---- TCG SED ----
def parse_sedutil_query(text):
    if "Locking function" not in text:
        return {"sed": False}
    def yn(key):
        m = re.search(key + r"\s*=\s*([YN])", text)
        return m and m.group(1) == "Y"
    ssc = [s for s in ("Opal 2.0", "Opal 1.0", "Opalite", "Pyrite", "Ruby", "Enterprise") if s in text]
    return {"sed": True, "ssc": ssc, "locked": bool(yn("Locked")),
            "locking_enabled": bool(yn("LockingEnabled")), "locking_supported": bool(yn("LockingSupported")),
            "media_encrypt": bool(yn("MediaEncrypt")), "block_sid": "Block SID" in text}


def sed(runner, d):
    node = d.ctrl or d.node
    r = runner.run(["sedutil-cli", "--query", node], timeout=60)
    s = parse_sedutil_query(r.text)
    if not s["sed"] and (r.rc < 0 or r.rc >= 128):
        return {"sed": None, "error": f"sedutil-cli --query crashed (exit {r.rc}); encryption type unknown"}
    return s


# ---- eMMC ----
def emmc(runner, d):
    r = runner.run(["mmc", "extcsd", "read", d.node], timeout=30)
    m = re.search(r"SEC_FEATURE_SUPPORT\]:\s*0x([0-9a-fA-F]+)", r.text)
    v = int(m.group(1), 16) if m else 0
    return {"sanitize": bool(v & 0x40), "secure_erase": bool(v & 0x01), "trim": bool(v & 0x10),
            "extcsd_ok": r.ok}


def bitlocker(runner, d):
    for p in d.partitions:
        r = runner.run(["blkid", "-p", "-o", "value", "-s", "TYPE", p], timeout=30)
        if r.out.strip().lower() == "bitlocker":
            return True
    return False


def gather(runner, d):
    c = {}
    try:
        if d.kind == "nvme":
            c["nvme"] = nvme(runner, d)
        elif d.kind == "ata":
            c["ata"] = ata(runner, d)
        elif d.kind == "sas":
            c["sas"] = sas(runner, d)
        elif d.kind == "mmc":
            c["mmc"] = emmc(runner, d)
        if d.kind in ("nvme", "ata", "sas", "scsi"):
            c["sed"] = sed(runner, d)
        c["bitlocker_detected"] = bitlocker(runner, d)
    except Exception as e:  # a capability read must never crash the inventory
        c["error"] = f"{type(e).__name__}: {e}"
    d.caps = c
    return c


def _grab(pat, text):
    m = re.search(pat, text)
    return m.group(1).strip() if m else ""


def _int(s):
    try:
        return int(s)
    except (TypeError, ValueError):
        return None
