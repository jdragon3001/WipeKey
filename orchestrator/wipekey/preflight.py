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
    """(on_ac, has_battery)"""
    on_ac, has_batt = None, False
    for p in glob.glob("/sys/class/power_supply/*"):
        t = rd(p + "/type")
        if t == "Battery" and rd(p + "/present", "1") == "1":
            has_batt = True
        elif t in ("Mains", "USB", "USB_PD", "USB_C"):
            if rd(p + "/online") == "1":
                on_ac = True
            elif on_ac is None:
                on_ac = False
    return on_ac, has_batt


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
    on_ac, has_batt = power()
    if has_batt and on_ac is False:
        blocks.append("Laptop is on battery. Plug in the charger: an erase must not lose power.")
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
    return "deep" in rd("/sys/power/mem_sleep") or "mem" in rd("/sys/power/state")


def frozen_drives(drives):
    out = []
    for d in drives:
        a = d.caps.get("ata") or {}
        ss = a.get("sanitize_status") or {}
        if a.get("security_frozen") or ss.get("frozen"):
            out.append(d)
    return out
