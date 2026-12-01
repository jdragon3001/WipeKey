"""Identify the WipeKey/Ventoy stick we booted from. No positive ID -> no arming."""
import re
import struct

from .util import rdb

VTOY_ACPI = "/sys/firmware/acpi/tables/VTOY"


class StickError(Exception):
    pass


class Stick:
    def __init__(self, drive, uuid, certs_node, acpi, iso_path, warnings):
        self.drive, self.uuid, self.certs_node = drive, uuid, certs_node
        self.acpi, self.iso_path, self.warnings = acpi, iso_path, warnings


def blkid(runner, node):
    r = runner.run(["blkid", "-p", "-o", "export", node], timeout=30)
    out = {}
    for line in r.text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def mbr_info(node):
    try:
        m = rdb(node, 512)
    except OSError:
        return None
    if len(m) < 512 or m[510:512] != b"\x55\xaa":
        return {"uuid": None, "parts": []}
    parts = []
    for i in range(4):
        e = m[446 + 16 * i: 462 + 16 * i]
        ptype = e[4]
        start, count = struct.unpack("<II", e[8:16])
        if ptype:
            parts.append((ptype, start, count))
    return {"uuid": m[0x180:0x190], "parts": parts}


def ventoy_layout(info):
    if not info or not info["parts"]:
        return False
    p = info["parts"]
    return len(p) >= 2 and p[0][1] == 2048 and p[1][2] == 65536


def read_acpi():
    try:
        return rdb(VTOY_ACPI)
    except OSError:
        return None


def acpi_iso_path(table):
    m = re.search(rb"(/[\x20-\x7e]{1,380}?\.(iso|ISO|img|IMG))\x00", table or b"")
    return m.group(1).decode() if m else None


def find(runner, drives, log):
    """Mark every Ventoy/CERTS disk never_target; return the one stick we booted from."""
    table = read_acpi()
    warnings = []
    candidates = []
    for d in drives:
        info = mbr_info(d.node)
        labels = {}
        for p in d.partitions:
            b = blkid(runner, p)
            if b.get("LABEL"):
                labels[b["LABEL"].upper()] = (p, b)
        is_ventoy = ventoy_layout(info) or "VTOYEFI" in labels
        certs = labels.get("CERTS")
        if is_ventoy or certs:
            d.never_target = "Ventoy/WipeKey stick"
        if is_ventoy and certs and certs[1].get("TYPE") == "vfat":
            candidates.append((d, info["uuid"] if info else None, certs[0]))
    if table:
        matched = [c for c in candidates if c[1] and c[1] in table]
    else:
        warnings.append("Ventoy boot table not found (VTOY_PARAM_NO_ACPI not 0?); "
                        "using layout checks only.")
        matched = candidates
    if not matched:
        raise StickError("Could not find the WipeKey stick (Ventoy disk with a CERTS partition"
                         + (" matching the boot table" if table else "") + ").")
    if len(matched) > 1:
        raise StickError("More than one WipeKey stick is plugged in: "
                         + ", ".join(c[0].label() for c in matched) + ". Unplug all but one.")
    d, uuid, certs = matched[0]
    if d.transport != "usb":
        raise StickError(f"The WipeKey stick {d.label()} is not on USB ({d.transport}); refusing.")
    d.is_stick = True
    iso = acpi_iso_path(table)
    if iso and not iso.upper().startswith("/WIPE/"):
        warnings.append(f"WipeKey was booted from {iso}, not the /WIPE folder.")
    log(f"stick: {d.label()} uuid={uuid.hex() if uuid else None} certs={certs} acpi={bool(table)}")
    return Stick(d, uuid.hex() if uuid else "", certs, bool(table), iso, warnings)


USB_HCD_CLASSES = {"0x0c0300": "UHCI", "0x0c0310": "OHCI", "0x0c0320": "EHCI", "0x0c0330": "xHCI",
                   "0x0c0340": "USB4"}
DMESG_PAT = re.compile(r"xhci|ehci|usb|uas|scsi|\bsd[a-z]\b|dmar|iommu|thunderbolt", re.I)


def usb_diagnosis(runner, sysfs="/sys"):
    """Lines describing what the kernel sees on USB, for the no-stick screen (one photo = enough to debug)."""
    import glob
    import os
    out = []
    for dev in sorted(glob.glob(f"{sysfs}/bus/pci/devices/*")):
        kind = USB_HCD_CLASSES.get(_rd(f"{dev}/class"))
        if not kind:
            continue
        drv = os.path.basename(os.path.realpath(f"{dev}/driver")) if os.path.exists(f"{dev}/driver") else "NO DRIVER"
        out.append(f"controller {os.path.basename(dev)} {kind} "
                   f"[{_rd(f'{dev}/vendor')[2:]}:{_rd(f'{dev}/device')[2:]}] driver={drv}")
    if not out:
        out.append("no USB controllers found on PCI")
    devs = []
    for dev in sorted(glob.glob(f"{sysfs}/bus/usb/devices/*")):
        name = os.path.basename(dev)
        if ":" in name or name.startswith("usb"):
            continue
        storage = any(_rd(f"{i}/bInterfaceClass") == "08" for i in glob.glob(f"{dev}/{name}:*"))
        devs.append(f"usb {name} {_rd(f'{dev}/idVendor')}:{_rd(f'{dev}/idProduct')} "
                    f"{_rd(f'{dev}/product')[:30]}" + ("  <- STORAGE" if storage else ""))
    out += devs or ["no USB devices attached (other than root hubs)"]
    usb_disks = [n for n in sorted(os.listdir(f"{sysfs}/block")) if "/usb" in os.path.realpath(f"{sysfs}/block/{n}")] \
        if os.path.isdir(f"{sysfs}/block") else []
    out.append("USB disks: " + (", ".join(usb_disks) or "none"))
    r = runner.run(["dmesg"], timeout=10)
    lines = [l for l in r.text.splitlines() if DMESG_PAT.search(l) and "registered new" not in l]
    out += ["dmesg: " + l[:110] for l in lines[-12:]]
    return out


def _rd(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""
