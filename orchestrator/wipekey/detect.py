"""Find block devices and decide internal vs external from sysfs ancestry (never the removable flag)."""
import os
import re

from .util import rd, is_placeholder

SKIP = re.compile(r"^(loop|ram|zram|sr|dm-|md|nbd|fd|zd|mtdblock|ubiblock|pmem)")
SYS_BLOCK = "/sys/block"


def by_id_map():
    out = {}
    base = "/dev/disk/by-id"
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return out
    for n in names:
        p = os.path.join(base, n)
        out.setdefault(os.path.realpath(p), []).append(p)
    return out


def mounted_majmin():
    found = {}
    for line in rd("/proc/self/mountinfo").splitlines():
        f = line.split()
        if len(f) > 4:
            found.setdefault(f[2], []).append(f[4])
    return found


def ancestry(syspath):
    """(external, reason) from the device's position in the sysfs tree."""
    parts = syspath.split("/")
    if any(p.startswith("usb") for p in parts):
        return True, "USB"
    if any(p.startswith("thunderbolt") or re.match(r"^domain\d+$", p) for p in parts):
        return True, "Thunderbolt"
    cur = syspath
    while cur.startswith("/sys/devices/") and cur != "/sys/devices":
        # PCI devices behind external-facing (Thunderbolt/USB4) ports are marked "removable".
        if os.path.exists(os.path.join(cur, "vendor")) and rd(os.path.join(cur, "removable")) == "removable":
            return True, "Thunderbolt/USB4 PCIe"
        cur = os.path.dirname(cur)
    return False, ""


def udev_props(name):
    props = {}
    majmin = rd(f"{SYS_BLOCK}/{name}/dev")
    if majmin:
        for line in rd(f"/run/udev/data/b{majmin}").splitlines():
            if line.startswith("E:") and "=" in line:
                k, v = line[2:].split("=", 1)
                props[k] = v
    return props


class Drive:
    def __init__(self, name):
        self.name = name                # sda, nvme0, mmcblk0, vda
        self.node = "/dev/" + name      # primary block node
        self.ctrl = None                # /dev/nvme0 for NVMe
        self.sys = ""
        self.kind = "unknown"           # nvme, ata, sas, scsi, mmc, virtio, usb
        self.transport = "unknown"
        self.external = False
        self.external_reason = ""
        self.never_target = ""
        self.model = self.serial = self.firmware = self.wwn = self.vendor = ""
        self.size = 0
        self.rotational = None
        self.majmin = ""
        self.by_id = []
        self.holders = []
        self.partitions = []
        self.mounted = []
        self.namespaces = []            # [(node, size_bytes, majmin)]
        self.mmc_type = ""
        self.caps = {}
        self.plan = None
        self.psid = None
        self.is_stick = False

    # identity --------------------------------------------------------------
    @property
    def strong_id(self):
        w = (self.wwn or "").strip()
        if w and not set(w.replace("0", "").replace("x", "").replace(".", "")) <= {""}:
            return w
        return ""

    @property
    def key(self):
        if self.strong_id:
            return "id:" + self.strong_id
        serial = self.serial if not is_placeholder(self.serial) else "?"
        path = next((p for p in self.by_id if "by-path" in p), "")
        return f"msc:{self.model}|{serial}|{self.size}|{self.sys}|{path}"

    def identity(self):
        return {"model": self.model, "serial": self.serial, "firmware": self.firmware,
                "wwn": self.wwn, "size": self.size, "majmin": self.majmin,
                "namespaces": [(n, s) for n, s, _ in self.namespaces]}

    def allowed_nodes(self):
        s = {self.node}
        if self.ctrl:
            s.add(self.ctrl)
        for n, _, _ in self.namespaces:
            s.add(n)
        return s

    def target_nodes(self):
        return [n for n, _, _ in self.namespaces] or [self.node]

    def recheck(self):
        fresh = probe(self.name)
        if fresh is None:
            return "device disappeared"
        a, b = self.identity(), fresh.identity()
        for k in ("model", "serial", "wwn", "size", "majmin", "namespaces"):
            if a[k] != b[k]:
                return f"{k} changed ({a[k]!r} -> {b[k]!r})"
        return None

    @property
    def is_target_candidate(self):
        return not self.external and not self.never_target

    def label(self):
        return f"{self.name} {self.model} {self.serial}".strip()


def _partitions(name, syspath):
    parts = []
    try:
        for e in sorted(os.listdir(syspath)):
            if e.startswith(name) and os.path.exists(os.path.join(syspath, e, "partition")):
                parts.append(e)
    except OSError:
        pass
    return parts


def _holders(syspath, parts):
    h = []
    for p in [syspath] + [os.path.join(syspath, x) for x in parts]:
        try:
            h += os.listdir(os.path.join(p, "holders"))
        except OSError:
            pass
    return h


def _nvme_namespaces(ctrl):
    out = []
    try:
        names = sorted(os.listdir(SYS_BLOCK))
    except OSError:
        return out
    m = re.match(r"nvme(\d+)$", ctrl)
    for n in names:
        mm = re.match(r"^nvme(\d+)n(\d+)$", n)
        if not mm:
            continue
        dev = os.path.realpath(f"{SYS_BLOCK}/{n}/device")
        owner = os.path.basename(dev)
        if owner == ctrl or (not owner.startswith("nvme") and mm.group(1) == m.group(1)) \
                or (owner.startswith("nvme-subsys") and mm.group(1) == m.group(1)):
            out.append(n)
    return out


def probe(name, byid=None, mounts=None):
    """Build a Drive for a /sys/block name (or an NVMe controller name like nvme0)."""
    byid = by_id_map() if byid is None else byid
    mounts = mounted_majmin() if mounts is None else mounts
    d = Drive(name)
    if re.match(r"^nvme\d+$", name):
        csys = os.path.realpath(f"/sys/class/nvme/{name}")
        if not os.path.isdir(csys):
            return None
        nss = _nvme_namespaces(name)
        d.ctrl = "/dev/" + name
        d.kind = d.transport = "nvme"
        d.sys = csys
        d.model = rd(f"{csys}/model")
        d.serial = rd(f"{csys}/serial")
        d.firmware = rd(f"{csys}/firmware_rev")
        d.external, d.external_reason = ancestry(csys)
        d.rotational = False
        for ns in nss:
            size = int(rd(f"{SYS_BLOCK}/{ns}/size", "0") or 0) * 512
            mm = rd(f"{SYS_BLOCK}/{ns}/dev")
            d.namespaces.append(("/dev/" + ns, size, mm))
            parts = _partitions(ns, os.path.realpath(f"{SYS_BLOCK}/{ns}"))
            d.partitions += ["/dev/" + p for p in parts]
            d.holders += _holders(os.path.realpath(f"{SYS_BLOCK}/{ns}"), parts)
            for p in [ns] + parts:
                pm = rd(f"/sys/class/block/{p}/dev")
                if pm in mounts:
                    d.mounted += mounts[pm]
            d.by_id += byid.get("/dev/" + ns, [])
        if nss:
            d.node = "/dev/" + nss[0]
            d.majmin = d.namespaces[0][2]
            d.wwn = rd(f"{SYS_BLOCK}/{nss[0]}/wwid")
        d.size = sum(s for _, s, _ in d.namespaces)
        return d

    syspath = os.path.realpath(f"{SYS_BLOCK}/{name}")
    if not os.path.isdir(syspath):
        return None
    d.sys = syspath
    d.size = int(rd(f"{syspath}/size", "0") or 0) * 512
    d.majmin = rd(f"{syspath}/dev")
    d.rotational = rd(f"{syspath}/queue/rotational") == "1"
    d.external, d.external_reason = ancestry(syspath)
    props = udev_props(name)
    dev = f"{syspath}/device"
    if name.startswith("mmcblk"):
        d.kind = d.transport = "mmc"
        d.mmc_type = rd(f"{dev}/type")
        d.model = rd(f"{dev}/name")
        d.serial = rd(f"{dev}/serial")
        d.firmware = rd(f"{dev}/fwrev")
        d.rotational = False
        if d.mmc_type == "SD":
            d.external, d.external_reason = True, "SD card"
    elif name.startswith("vd"):
        d.kind = d.transport = "virtio"
        d.model = "Virtio Block Device"
        d.serial = rd(f"{syspath}/serial")
    else:
        d.vendor = rd(f"{dev}/vendor")
        d.model = props.get("ID_MODEL", "").replace("_", " ").strip() or rd(f"{dev}/model")
        d.serial = props.get("ID_SERIAL_SHORT", "")
        d.firmware = rd(f"{dev}/rev") or props.get("ID_REVISION", "")
        d.wwn = props.get("ID_WWN_WITH_EXTENSION", "") or props.get("ID_WWN", "")
        if d.external and d.external_reason == "USB":
            d.kind = d.transport = "usb"
        elif "/ata" in syspath:
            d.kind, d.transport = "ata", "sata"
        elif os.path.exists(f"{dev}/sas_address") or "/end_device-" in syspath:
            d.kind = d.transport = "sas"
        else:
            d.kind = d.transport = "scsi"
    d.namespaces = [(d.node, d.size, d.majmin)]
    parts = _partitions(name, syspath)
    d.partitions = ["/dev/" + p for p in parts]
    d.holders = _holders(syspath, parts)
    for p in [name] + parts:
        pm = rd(f"/sys/class/block/{p}/dev")
        if pm in mounts:
            d.mounted += mounts[pm]
    d.by_id = byid.get(d.node, [])
    return d


def detect():
    byid = by_id_map()
    mounts = mounted_majmin()
    drives, ctrls = [], set()
    try:
        names = sorted(os.listdir(SYS_BLOCK))
    except OSError:
        return drives
    for name in names:
        if SKIP.match(name) or re.match(r"^mmcblk\d+(boot\d+|rpmb)$", name):
            continue
        if re.match(r"^nvme\d+c\d+n\d+$", name):
            continue
        mm = re.match(r"^nvme(\d+)n\d+$", name)
        if mm:
            owner = os.path.basename(os.path.realpath(f"{SYS_BLOCK}/{name}/device"))
            ctrl = owner if re.match(r"^nvme\d+$", owner) else "nvme" + mm.group(1)
            if ctrl in ctrls:
                continue
            ctrls.add(ctrl)
            d = probe(ctrl, byid, mounts)
        else:
            if rd(f"{SYS_BLOCK}/{name}/size", "0") == "0":
                continue
            d = probe(name, byid, mounts)
        if d:
            drives.append(d)
    return drives
