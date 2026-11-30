import datetime
import os

PLACEHOLDER_SERIALS = {
    "to be filled by o.e.m.", "default string", "system serial number", "0",
    "123456789", "not specified", "none", "n/a", "na", "serial", "chassis serial number",
}


def rd(path, default=""):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "replace").strip()
    except OSError:
        return default


def rdb(path, n=None, offset=0):
    with open(path, "rb") as f:
        if offset:
            f.seek(offset)
        return f.read() if n is None else f.read(n)


def utcnow():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt=None):
    return (dt or utcnow()).strftime("%Y-%m-%dT%H:%M:%SZ")


def human(n):
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if n < 1000 or unit == "PB":
            return f"{n:.0f} {unit}" if unit in ("B", "KB") else f"{n:.1f} {unit}"
        n /= 1000
    return str(n)


def is_placeholder(s):
    s = (s or "").strip()
    return not s or s.lower() in PLACEHOLDER_SERIALS or len(set(s)) == 1


def cmdline():
    return rd("/proc/cmdline").split()


def flag(name):
    return any(a == name or a.startswith(name + "=") for a in cmdline())


def flag_value(name):
    for a in cmdline():
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def dmi():
    keys = ["sys_vendor", "product_name", "product_version", "product_serial", "product_uuid",
            "board_vendor", "board_name", "board_serial", "chassis_serial", "chassis_asset_tag",
            "bios_vendor", "bios_version", "bios_date"]
    return {k: rd(f"/sys/class/dmi/id/{k}") for k in keys}
