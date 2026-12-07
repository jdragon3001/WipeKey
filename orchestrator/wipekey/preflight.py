"""Pre-flight checks (HANDOFF §9). Returns (blocks, warnings) as lists of plain-English strings."""
import glob
import os
import re

from .util import rd


def pci_devices():
    out = []
    for p in glob.glob("/sys/bus/pci/devices/*"):
        out.append({"addr": os.path.basename(p), "class": rd(p + "/class"), "vendor": rd(p + "/vendor"),
                    "device": rd(p + "/device"), "driver": os.path.basename(os.path.realpath(p + "/driver"))
                    if os.path.exists(p + "/driver") else ""})
    return out


def power():
    """(on_ac, has_battery, battery_pct or None)"""
    on_ac, has_batt, pcts = None, False, []
    for p in glob.glob("/sys/class/power_supply/*"):
        t = rd(p + "/type")
        if t == "Battery" and rd(p + "/present", "1") == "1":
            has_batt = True
            c = rd(p + "/capacity")
            if c.isdigit():
                pcts.append(int(c))
        elif t in ("Mains", "USB", "USB_PD", "USB_C"):
            if rd(p + "/online") == "1":
                on_ac = True
            elif on_ac is None:
                on_ac = False
    return on_ac, has_batt, (min(pcts) if pcts else None)


BATTERY_LOW_PCT = 20


def battery_check(targets, pw=None):
    """None when on mains (or no battery). Otherwise {"pct", "override", "message"}.

    A power cut mid-erase is recoverable (sanitize restarts, our ATA password is journaled), so battery is
    allowed. Overwrites can run for hours and a low battery may not last a firmware erase, so those two cases
    need the operator to type an override."""
    on_ac, has_batt, pct = pw or power()
    if not has_batt or on_ac is not False:
        return None
    slow = [d.name for d in targets
            if d.plan and d.plan.alternatives and d.plan.alternatives[0].actions
            and d.plan.alternatives[0].actions[0].kind == "overwrite"]
    low = pct is not None and pct < BATTERY_LOW_PCT
    level = f"{pct}%" if pct is not None else "unknown level"
    if low:
        msg = f"On battery at {level}. Plug in the charger; the battery may die mid-erase."
    elif slow:
        msg = (f"On battery ({level}) and {', '.join(slow)} will be overwritten, which can take hours. "
               "Plug in the charger.")
    else:
        return {"pct": pct, "override": False,
                "message": f"On battery ({level}). Firmware erases are quick; plugging in is still safer."}
    return {"pct": pct, "override": True, "message": msg + " (To go ahead anyway you'll type ON BATTERY.)"}


def check_platform(dmi, runner):
    blocks, warns = [], []
    vendor = dmi.get("sys_vendor", "")
    if vendor.lower().startswith("apple"):
        blocks.append("This is an Apple computer. Use macOS 'Erase All Content and Settings' instead.")
    if "google" in vendor.lower() or "chromebook" in dmi.get("product_name", "").lower():
        blocks.append("This looks like a Chromebook. Use the Chromebook's own reset (powerwash).")
    pci = pci_devices()
    dmesg = runner.run(["dmesg"], timeout=30).text
    intel_raid = [d for d in pci if d["class"].startswith("0x0104") and d["vendor"] == "0x8086"]
    if re.search(r"remapped NVMe|Found \d+ remapped", dmesg):
        blocks.append("Intel RST 'RAID On' mode is hiding NVMe drives. In the BIOS set SATA/storage mode to "
                      "AHCI (turn off Optane first), then boot WipeKey again. Change it back afterwards.")
    elif intel_raid:
        warns.append("Storage controller is in Intel RAID mode. If a drive is missing from the list, switch the "
                     "BIOS to AHCI mode.")
    hw_raid = [d for d in pci if d["class"].startswith("0x0104") and d["vendor"] != "0x8086"]
    if hw_raid:
        warns.append("A hardware RAID controller is present. Drives behind it can't be erased directly; set it "
                     "to HBA/IT mode or move the drives.")
    return blocks, warns


def check_drives(drives):
    blocks = []
    for d in drives:
        if d.holders:
            blocks.append(f"{d.label()} is part of an active RAID/LVM set ({', '.join(d.holders)}).")
        if d.mounted:
            blocks.append(f"{d.label()} has mounted filesystems.")
    return blocks


def can_suspend():
    """Only deep sleep (S3) cuts drive power; the light s2idle sleep leaves the freeze in place."""
    ms = rd("/sys/power/mem_sleep")
    return "deep" in ms if ms else "mem" in rd("/sys/power/state")


def select_deep_sleep():
    """Make 'mem' mean deep sleep: many laptops default to s2idle, which does not unfreeze drives."""
    if "deep" in rd("/sys/power/mem_sleep"):
        with open("/sys/power/mem_sleep", "w") as f:
            f.write("deep")


def freeze_reason(d):
    """Why the drive counts as frozen, for the log; empty if it isn't."""
    a = d.caps.get("ata") or {}
    ns = (d.caps.get("nvme") or {}).get("ata_security") or {}
    why = []
    if a.get("security_frozen"):
        why.append("ATA security frozen")
    if (a.get("sanitize_status") or {}).get("frozen"):
        why.append("ATA sanitize frozen")
    if ns.get("frozen"):
        why.append(f"NVMe security status {ns.get('status_byte')}")
    return ", ".join(why)


def frozen_drives(drives):
    return [d for d in drives if freeze_reason(d)]
