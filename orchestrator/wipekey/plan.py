"""Method decision table (HANDOFF §6). A plan is an ordered list of alternatives; each alternative is a
list of actions run in sequence. The executor uses the first alternative that completes."""

PURGE, CLEAR, FAIL, INCOMPLETE = "PURGE", "CLEAR", "FAIL", "INCOMPLETE"
RANK = {FAIL: 0, INCOMPLETE: 0, CLEAR: 1, PURGE: 2}


def weakest(results):
    return min(results, key=lambda r: RANK.get(r, 0)) if results else None


class Action:
    def __init__(self, kind, desc, **params):
        self.kind, self.desc, self.params = kind, desc, params

    def to_dict(self):
        return {"kind": self.kind, "desc": self.desc, **self.params}


class Alternative:
    def __init__(self, level, technique, actions, sample_pct):
        self.level, self.technique, self.actions, self.sample_pct = level, technique, actions, sample_pct

    def to_dict(self):
        return {"level": self.level, "technique": self.technique, "sample_pct": self.sample_pct,
                "actions": [a.to_dict() for a in self.actions]}


class Plan:
    def __init__(self):
        self.pre = []            # actions that must succeed first (PSID revert, unlock, wait)
        self.alternatives = []
        self.blocked = ""        # reason the drive will FAIL before anything runs
        self.reason = ""         # why the expected level is below PURGE
        self.notes = []

    @property
    def expected(self):
        if self.blocked or not self.alternatives:
            return FAIL
        return self.alternatives[0].level

    @property
    def technique(self):
        return self.alternatives[0].technique if self.alternatives else "-"

    def to_dict(self):
        return {"expected": self.expected, "technique": self.technique, "blocked": self.blocked,
                "reason": self.reason, "notes": self.notes, "pre": [a.to_dict() for a in self.pre],
                "alternatives": [a.to_dict() for a in self.alternatives]}


FIRMWARE_SAMPLE = 10.0
OVERWRITE_SAMPLE = 1.0


def overwrite(d, why_clear=None):
    return Alternative(CLEAR, "Overwrite with random data (1 pass) + full read-back verify",
                       [Action("overwrite", f"nwipe PRNG overwrite of {n}", node=n) for n in d.target_nodes()],
                       OVERWRITE_SAMPLE)


def _sanitize_groups(c, prefer_overwrite=False):
    """Ordered sanitize sequences from the crypto/block/overwrite support bits."""
    cr, bl, ow = c.get("sanitize_crypto"), c.get("sanitize_block"), c.get("sanitize_overwrite")
    groups = []
    if prefer_overwrite and ow:
        groups.append(["overwrite"])
        if cr:
            groups.append(["crypto"])
        return groups
    if cr and bl:
        groups.append(["crypto", "block"])
    if bl:
        groups.append(["block"])
    if cr:
        groups.append(["crypto"])
    if ow:
        groups.append(["overwrite"])
    return groups


NAMES = {"crypto": "crypto erase", "block": "block erase", "overwrite": "overwrite"}


def plan_nvme(d, p):
    c = d.caps.get("nvme") or {}
    if "error" in c:
        p.notes.append(c["error"])
        p.alternatives.append(overwrite(d))
        p.reason = "Could not read NVMe capabilities"
        return
    log = c.get("sanitize_log") or {}
    if log.get("state") == 2:
        p.pre.append(Action("nvme_wait_sanitize", "wait for the sanitize already in progress"))
    for g in _sanitize_groups(c):
        acts = []
        for i, step in enumerate(g):
            last = i == len(g) - 1
            emvs = last and c.get("media_verification")
            acts.append(Action("nvme_sanitize", f"NVMe Sanitize {NAMES[step]}" + (" + media verification" if emvs else ""),
                               sanact={"block": 2, "overwrite": 3, "crypto": 4}[step], emvs=bool(emvs)))
        p.alternatives.append(Alternative(PURGE, "NVMe Sanitize " + " then ".join(NAMES[s] for s in g),
                                          acts, FIRMWARE_SAMPLE))
    if c.get("format_supported"):
        ses = 2 if c.get("format_crypto") else 1
        if c.get("format_all_ns") or c.get("secure_erase_all_ns"):
            acts = [Action("nvme_format", "NVMe Format (all namespaces)", ses=ses, nsid="all",
                           node=d.ctrl, lbafs={n: v.get("lbaf") for n, v in c.get("namespaces", {}).items()})]
        else:
            acts = [Action("nvme_format", f"NVMe Format {n}", ses=ses, nsid="one", node=n,
                           lbaf=v.get("lbaf")) for n, v in c.get("namespaces", {}).items()]
        if acts:
            p.alternatives.append(Alternative(
                CLEAR, f"NVMe Format with {'crypto' if ses == 2 else 'user data'} erase", acts, FIRMWARE_SAMPLE))
    p.alternatives.append(overwrite(d))
    if p.expected != PURGE:
        p.reason = "Drive does not support NVMe Sanitize"
    if c.get("tnvmcap") and c.get("unvmcap"):
        p.notes.append("Unallocated NVM capacity present: only Sanitize reaches it.")
    if (c.get("ata_security") or {}).get("frozen"):
        p.notes.append("BIOS froze the drive's security; Format is refused until a deep sleep/wake unfreezes it.")


def plan_ata(d, p, approved, our_password_ids):
    c = d.caps.get("ata") or {}
    if "error" in c:
        p.notes.append(c["error"])
        p.alternatives.append(overwrite(d))
        p.reason = "Could not read ATA capabilities"
        return
    ssd = c.get("ssd") or d.rotational is False
    if c.get("security_locked"):
        if d.key in our_password_ids:
            p.pre.append(Action("ata_unlock", "unlock with WipeKey's own password (left by an interrupted erase)"))
        else:
            p.blocked = ("Drive is password-locked (ATA security). Use the BIOS to remove the password, "
                         "the vendor's BIOS wipe, or destroy the drive.")
            return
    hpa = c.get("hpa") or {}
    restore = bool(hpa.get("hpa_enabled") or (hpa.get("native_max") and hpa.get("current_max") != hpa.get("native_max")))
    ss = c.get("sanitize_status") or {}
    if ss.get("in_progress"):
        p.pre.append(Action("ata_wait_sanitize", "wait for the sanitize already in progress"))
    sanitize_frozen = ss.get("frozen")
    if c.get("sanitize") and not sanitize_frozen:
        for g in _sanitize_groups(c, prefer_overwrite=not ssd):
            acts = [Action("ata_sanitize", f"ATA Sanitize {NAMES[s]}", mode=s, restore_max=restore and i == 0)
                    for i, s in enumerate(g)]
            p.alternatives.append(Alternative(PURGE, "ATA Sanitize " + " then ".join(NAMES[s] for s in g),
                                              acts, FIRMWARE_SAMPLE))
    se_ok = c.get("security_supported") and not c.get("security_frozen") and d.transport == "sata"
    if se_ok and c.get("enhanced_erase"):
        qualified = (not ssd) or approved.is_approved(d.model, d.firmware)
        lvl = PURGE if qualified else CLEAR
        p.alternatives.append(Alternative(lvl, "ATA Enhanced Security Erase",
                                          [Action("ata_secure_erase", "ATA Enhanced Security Erase",
                                                  enhanced=True, restore_max=restore,
                                                  minutes=c.get("ese_minutes"))], FIRMWARE_SAMPLE))
    if se_ok:
        p.alternatives.append(Alternative(CLEAR, "ATA Security Erase",
                                          [Action("ata_secure_erase", "ATA Security Erase", enhanced=False,
                                                  restore_max=restore, minutes=c.get("se_minutes"))],
                                          FIRMWARE_SAMPLE))
    p.alternatives.append(overwrite(d))
    if p.alternatives[0].level != PURGE:
        why = []
        if not c.get("sanitize"):
            why.append("no ATA Sanitize")
        elif sanitize_frozen:
            why.append("Sanitize is frozen by the BIOS")
        if c.get("security_frozen"):
            why.append("Security Erase frozen by the BIOS")
        elif ssd and c.get("enhanced_erase"):
            why.append("Enhanced Security Erase on this SSD model is not qualified")
        p.reason = "; ".join(why) or "No Purge method available"
    if restore:
        p.notes.append(f"Hidden area (HPA/DCO) present: {hpa}. Will restore full capacity first.")
    elif hpa.get("native_max") and hpa.get("current_max") != hpa.get("native_max"):
        p.notes.append("Capacity limited (HPA); overwrite can only reach the visible area.")


def plan_sas(d, p):
    c = d.caps.get("sas") or {}
    for mode in ("crypto", "block", "overwrite"):
        if c.get("sanitize_" + mode) is not False:
            p.alternatives.append(Alternative(PURGE, f"SCSI Sanitize {NAMES[mode]}",
                                              [Action("sas_sanitize", f"SCSI Sanitize {NAMES[mode]}", mode=mode)],
                                              FIRMWARE_SAMPLE))
    p.alternatives.append(overwrite(d))
    if p.alternatives[0].level != PURGE:
        p.reason = "Drive does not support SCSI Sanitize"


def plan_mmc(d, p):
    c = d.caps.get("mmc") or {}
    if c.get("sanitize"):
        p.alternatives.append(Alternative(CLEAR, "eMMC full discard + Sanitize",
                                          [Action("mmc_discard", "discard all blocks"),
                                           Action("mmc_sanitize", "eMMC Sanitize")], FIRMWARE_SAMPLE))
    p.alternatives.append(overwrite(d))
    p.reason = "eMMC is Clear at best"


def make(d, approved, our_password_ids=()):
    p = Plan()
    if d.holders:
        p.blocked = f"Drive is in use by {', '.join(d.holders)} (RAID/LVM member is active)."
    elif d.mounted:
        p.blocked = f"Drive has mounted filesystems ({', '.join(d.mounted)})."
    else:
        sed = d.caps.get("sed") or {}
        if sed.get("sed") and sed.get("locked"):
            if d.psid:
                p.pre.append(Action("psid_revert", "TCG PSID revert (factory reset of the encryption)"))
            else:
                p.blocked = "Self-encrypting drive is locked; enter the PSID from the drive label to continue."
        if not p.blocked:
            if d.kind == "nvme":
                plan_nvme(d, p)
            elif d.kind == "ata":
                plan_ata(d, p, approved, set(our_password_ids))
            elif d.kind == "sas":
                plan_sas(d, p)
            elif d.kind == "mmc":
                plan_mmc(d, p)
            else:
                p.alternatives.append(overwrite(d))
                p.reason = f"{d.transport} device: overwrite only"
        if sed.get("sed") and "Pyrite" in sed.get("ssc", []):
            p.notes.append("Pyrite SSC: TCG revert is not sanitization; interface commands are used.")
    d.plan = p
    return p
