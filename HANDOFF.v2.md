# HANDOFF v2: WipeKey — NIST 800-88 wipe tool on a Ventoy multi-boot USB

> For Claude Code. Read the whole file before writing code. v1 is kept in `HANDOFF.v1.md`.
> v2 folds in research done 2026-11-29 (sources in §17). Items marked **[TEST]** are unverified
> and must be proven on hardware before the code relies on them.

## 1. What we are building

One entry on a **Ventoy** multi-boot USB stick (alongside Windows installers, Vanilla OS, diagnostic
ISOs). Boot it on any x86-64 desktop/laptop and it:

1. Finds every internal storage device (HDD, SATA SSD, NVMe, SAS, eMMC, UFS, Optane, SEDs).
2. Sanitizes each with the **strongest technique that drive actually supports** — NIST SP 800-88
   Rev. 2 **Purge** — and falls back to **Clear** only when Purge is impossible, saying why.
3. Verifies the result by reading the media back.
4. Writes a **signed per-drive certificate** (PDF + JSON) to a `CERTS` partition on the same stick,
   stating exactly what was done, with which command, to which standard, and the achieved level.
5. **Never touches the stick itself.**

### Hard truths the code must respect

1. **Purge on flash needs the drive's own firmware** (Sanitize, Enhanced Security Erase, TCG revert).
   Host overwrites can't reach over-provisioned or spare blocks, so they are **Clear at most** on any
   flash media (NIST r2 §3.1.1, IEEE 2883).
2. **Drives lie.** Wei et al. (FAST '11) found firmware erase bugs that left all data intact; Meijer &
   van Gastel (IEEE S&P 2019) found SEDs whose encryption keys were not really protected. A success status alone proves nothing → we always
   verify, and we never rely on crypto erase alone when a physical erase is also available (§6).
3. If a drive can't be verifiably Purged, the certificate says **CLEAR** and states the reason. If it
   can't even be Cleared (locked, failed verify, unreadable), it says **FAIL — DESTROY**. Honest
   labels beat green screens.
4. **This stick lives next to Windows installers.** Booting the wrong Ventoy entry by accident
   destroys someone's machine. Accident prevention (§3.4) is a first-class requirement, not polish.

## 2. Standards the tool claims (and how to cite them)

| Cite | Status (Nov 2026) | Role |
|---|---|---|
| **NIST SP 800-88 Rev. 2** (2025-09-26) | Current. Rev. 1 **withdrawn** 2025-09-26 — never cite it. FAQ dated 2026-07-16. | Defines Clear / Purge / Destroy, CE rules (§3.2), verification vs validation (§4.5), certificate (§4.6, App. C). No per-media tables any more. |
| **IEEE 2883-2022** | Current (revision P2883 in progress, not published) | Per-interface technique → Clear/Purge. NIST defers to it. |
| **IEEE 2883.1-2025** | Published 2025-06-19 | Recommended practice for using 2883 methods. Cited by NIST r2 §4.3.6. |
| **ISO/IEC 27040:2024** | Current | International framework; source of CE preconditions. Cite for non-US buyers. |
| DoD 5220.22-M | **Obsolete** | Never cite as a standard. |

Key consequences from NIST r2 / FAQ:
- **One overwrite pass is sufficient for Clear** (FAQ Q6). v1's "2 random passes" is dropped → 1 pass
  PRNG + full read-back verify. Halves HDD time.
- NIST r2 says elaborate post-sanitize sampling is *not required* unless policy requires it; IEEE 2883
  recommends full verification ("just because the device SAID it sanitized doesn't mean it DID").
  **Our policy requires it** (§7). The certificate records the policy so the choice is visible.
- Pulverize/shred are not acceptable Destroy for anything but low-sensitivity data (FAQ Q10/11).
  The "DESTROY" recommendation text must say "disintegrate / incinerate / certified shredding vendor".

## 3. Platform & stick layout

### 3.1 Stick layout (Ventoy)

```
USB stick (Ventoy 1.1.18+, MBR, Secure Boot support ON, reserve ~1 GiB at end)
├─ Part1  exFAT  "Ventoy"   ISOs: Windows, Vanilla OS, diagnostics, …
│    ├─ WIPE/wipekey-<version>.iso          ← version MUST stay in filename
│    ├─ etc/shredos/shredos_exclude_disc    ← ShredOS boot-disc sentinel (see 3.3)
│    └─ ventoy/ventoy.json                  ← menupwd / alias / tip for WIPE entry
├─ Part2  FAT    VTOYEFI (32 MiB, Ventoy's ESP)
└─ Part3  FAT32  "CERTS"    (created by us in Ventoy's reserved space)
     ├─ wipekey/ID                          ← our sentinel: stick UUID + public key fingerprint
     ├─ config/wipekey.json, approved_models.json, logo.png, signing.key (0600)
     └─ reports/YYYY-MM-DD/<host-serial>/<drive-serial>.{json,pdf}, log.csv, session.log
```

Why a separate CERTS partition: it is never device-mapped by Ventoy, has a label we control, and
keeps reports apart from the ISO store. **[TEST]** Ventoy upgrades preserve Part3.

### 3.2 Base image

- **ShredOS** `v2025.11_32_x86-64_0.43.1` (2026-10-11): Buildroot 2025.11, **kernel 6.18**, nwipe 0.43.1,
  hdparm 9.65, smartctl 7.5, sg3_utils 1.48, nvme-cli 2.15, openSeaChest 25.05.3. The whole rootfs is
  built into the bzImage, so after boot it never touches the ISO → Ventoy ISO mapping is irrelevant.
- ShredOS is a full Buildroot fork (not BR2_EXTERNAL). Approach: **pin a ShredOS tag as a git submodule
  and put all our work in a `BR2_EXTERNAL` tree** (packages, overlay, kernel config fragment,
  post-build script). Rebasing onto new ShredOS tags = bump the submodule. Record in DECISIONS.md.
- Add / change:
  - packages: **sedutil (DTA upstream)**, **mmc-utils**, **ufs-utils** [TEST], python3 (stdlib),
    openssl CLI (signing), util-linux (blkdiscard, rtcwake, lsblk -J), **openSeaChest bump to 26.03.2**,
    **nvme-cli pinned to one version** (decide 2.15 vs 3.3 in M0; see §5 note).
  - kernel fragment: `CONFIG_BLK_SED_OPAL=y`, `CONFIG_VMD=y`, `CONFIG_SCSI_UFSHCD=y`,
    `CONFIG_SCSI_UFSHCD_PCI=y`, `CONFIG_MMC_BLOCK=y`, confirm `EXFAT_FS`/`VFAT` (already =y).
  - kernel cmdline (baked into **both** isolinux and grub configs so it works in Ventoy normal *and*
    grub2 mode): `libata.allow_tpm=1 shredos_exclude_boot_disc=yes` + our launcher flag. Keep a
    `nomodeset` entry.
  - Replace `/usr/bin/nwipe_launcher` via overlay with our launcher → `wipekey` (Python). nwipe is
    called by us as the overwrite engine only.
- **Disable autonuke in every build that goes on a multi-boot stick.** Hard-coded, not config.

### 3.3 Never wipe the stick (rewritten — stock ShredOS is not safe enough)

Research found ShredOS's stock disc-finder (`find_shredos_boot_disc.sh` / `archive_log.sh`):
- mounts **every** FAT/exFAT/NTFS partition read-write while searching (including target drives),
- falls back to "first mountable FAT partition" if no match → could write logs to the *customer* disk,
- only excludes the stick from wiping if the sentinel or cmdline flag is present.

Our `detect.py` replaces that logic:
1. Identify the stick by **all** of: Ventoy MBR signature (16-byte Ventoy GUID at 0x180, 32 MiB FAT
   Part2) **and** a `CERTS` partition containing `wipekey/ID`. Read these with raw reads; never mount
   a target to look.
2. Resolve the stick to its **whole parent disk** via sysfs (`/sys/class/block/<part>/..`), not by
   stripping digits from names (breaks on `nvme0n1p1`, `mmcblk0p1`). Record its `by-id` path + serial.
3. Exclude that disk and anything stacked on it. Also exclude loop/ram/zram/sr/dm.
4. **If the stick cannot be positively identified → refuse to arm.** No fallback guessing.
5. Mount **only** CERTS, read-write. Never mount target filesystems read-write (read-only mount is
   allowed only for the optional "what's on this disk" preview).
6. Removable USB disks other than the stick are excluded unless the operator explicitly adds them.

### 3.4 Accident prevention

- `ventoy.json`: `menu_alias` → `!!! WIPEKEY — ERASES ALL INTERNAL DRIVES !!!`, red `menu_tip`,
  `menupwd` on `/WIPE/*` (Ventoy calls it misoperation prevention, which is exactly our use), never the
  default image, no timeout pointing at it, `VTOY_SECONDARY_BOOT_MENU` on.
- In-app: start screen shows host make/model/serial and every drive's model/serial/size/partition
  summary **before** anything destructive. Confirmation = type `WIPE` **plus** the last 4 chars of the
  host serial (forces the operator to look at the machine).
- Inventory-only mode is the default action; wiping is a deliberate second step.

### 3.5 Secure Boot

- Ventoy 1.1.14+ ships a shim dual-signed with the Microsoft 2011 **and** 2023 UEFI CAs (the 2011 CA
  expired 2026-06-27; already-signed binaries keep booting). Enroll Ventoy's MOK key once per machine;
  with default policy, unsigned kernels (ours) then boot.
- Secured-core / vPro machines (Lenovo 2022+, Dell vPro Latitude, Surface) ship with the **3rd-party
  UEFI CA disabled** → operator enables "Allow Microsoft 3rd Party UEFI CA" or turns Secure Boot off.
  OPERATOR_GUIDE.md gets a per-vendor table.
- Keep Ventoy current (old shims were SBAT-revoked in 2024). No own shim signing in v1.

## 4. Repo layout

```
wipekey/
  HANDOFF.md  HANDOFF.v1.md
  docs/DECISIONS.md  docs/OPERATOR_GUIDE.md  docs/STICK_SETUP.md
  external/                    # BR2_EXTERNAL tree
    Config.in  external.mk  external.desc
    package/{sedutil,mmc-utils,ufs-utils,wipekey}/
    board/wipekey/{overlay/,kernel.fragment,post-build.sh,grub.cfg,isolinux.cfg}
    configs/wipekey_defconfig
  shredos/                     # git submodule, pinned tag
  orchestrator/wipekey/
    main.py          # TUI flow
    runner.py        # ALL subprocess calls; logged; dry-run; armed gate
    detect.py        # enumerate devices, identify + exclude stick (3.3), platform checks (§9)
    identify.py      # model/serial/fw/interface/SMART/SED type/namespaces
    capabilities.py  # parse tool output → Capability (never guess)
    plan.py          # decision table §5 → ordered list of Steps
    methods/         # nvme_sanitize, nvme_format, ata_sanitize, ata_secure_erase, scsi_sanitize,
                     #   scsi_format, tcg_revert, emmc, ufs, overwrite (nwipe)
    preflight.py     # unfreeze, HPA/DCO/AMAC restore, pending-sanitize check, power/AC check
    verify.py        # §7
    report.py        # JSON canonical record, PDF writer, CSV, signature, hash chain
    certs_store.py   # mount CERTS, atomic writes, fsync
    config.py
  orchestrator/tests/{fixtures/,test_*.py}
  qualify/                     # model qualification tool (§8)
  config/{wipekey.json,approved_models.json}
  scripts/{build.sh,make-stick.sh,qemu-test.sh,verify-cert.py}
```

Python 3 stdlib only on the image. Every external command goes through `runner.py`.

## 5. Backends (what does the work)

| Interface | Primary | Fallback / cross-check | Notes |
|---|---|---|---|
| SATA/ATA Sanitize, Security Erase | **openSeaChest_Erase / _Sanitize** | hdparm 9.65 | openSeaChest handles the Security Erase password sequence itself, restores max LBA first (`--eraseRestoreMaxPrep`), and knows ~210 USB-bridge quirks. Erase output is text only (no `--json` yet) → parse exit code + text, cross-check state with `hdparm -I`. |
| SAS/SCSI Sanitize, FORMAT UNIT | **openSeaChest** | `sg_sanitize`, `sg_format` | |
| NVMe Sanitize / Format / id-ctrl | **nvme-cli, `-o json` only** | openSeaChest_NVMe | nvme-cli 3.0 (2026-09-07) renamed `sanitize-log` → `nvme log sanitize` (old name is a deprecated alias), made option parsing strict (3.2), fixed 64-bit JSON ints (3.3), and moved to plugin modules. Pin one version; wrap behind an adapter; fixture both. |
| TCG Opal/Enterprise PSID revert, Block SID | **sedutil-cli** (DTA upstream) | `nvme sed revert --psid` (needs `BLK_SED_OPAL`) | Open-source openSeaChest builds have **TCG disabled** → can't do PSID. go-tcg-storage is the alternative if sedutil fails on NVMe (known issue #468). |
| eMMC | **mmc-utils** | overwrite | |
| UFS | **ufs-utils** [TEST] | overwrite → Clear | Rare on x86 (Surface Go 4, some Alder Lake-N tablets). |
| Overwrite + verify | **nwipe 0.43** (`--method=prng --verify=last`, or `random` + our own verify) | `dd`-style writer in Python | Use nwipe's engine; **don't** use its PDF as the certificate (no signature; prints "N/A" for firmware methods). Keep its PDF/log as a supplementary file. nwipe 0.43's own Sanitize can't run unattended and lacks Security Erase — not used. |

## 6. Method decision table (strongest first)

Rules for every row: re-confirm the capability bit right before issuing; verify flags against the
installed tool's `--help` in M0 and capture into fixtures; never claim a level higher than the table.

| Media | Try in order | Level if success + verify passes |
|---|---|---|
| **NVMe** | 1. Sanitize **Block Erase** (sanact=2) · 2. Sanitize **Crypto Erase** (4) · 3. Sanitize **Overwrite** (3) | **Purge** |
| | If both crypto and block are supported: crypto **then** block (defense in depth vs. weak SED firmware; block erase is quick) | Purge |
| | 4. Format NVM SES=2 or SES=1 (all namespaces) | **Clear** (Seagate/IEEE: Format SES=2 is Clear unless vendor documents otherwise) |
| | 5. Overwrite every namespace + `blkdiscard` | Clear |
| **SATA SSD** | 1. ATA Sanitize Block Erase · 2. Crypto Scramble · (both → crypto then block) | Purge |
| | 3. Enhanced Security Erase | Purge **only if** model+fw is in `approved_models.json`; otherwise Clear |
| | 4. Normal Security Erase / overwrite | Clear |
| **SATA HDD** | 1. ATA Sanitize Overwrite · 2. Enhanced Security Erase · 3. Host overwrite 1 pass | Purge / Purge / **Clear** |
| | (Sanitize Crypto on SED HDDs also valid → Purge) | |
| **SAS** | SCSI Sanitize crypto → block → overwrite; FORMAT UNIT with Security Initialize | Purge |
| | Plain FORMAT UNIT / Write Same / host overwrite | Clear |
| **Opal / Opalite / Ruby / Enterprise SED** (when no Sanitize, or drive is Opal-locked) | TCG RevertSP/Revert with **PSID** (operator enters from label) | Purge (CE) — then also run Sanitize/overwrite if the drive allows, and verify |
| **Pyrite SED** | TCG revert is **not** sanitization → use the interface's own commands | — |
| **eMMC** | Overwrite user area → `mmc sanitize` (or erase+sanitize); boot0/1 optional | **Clear** (Dell/IEEE) |
| **UFS** | UFS Purge (fPurgeEnable) | Purge [TEST]; else overwrite → Clear |
| **USB-bridged / SD / anything else** | 1-pass overwrite + verify | Clear (tell operator: connect directly for Purge) |
| TRIM / UNMAP / Deallocate alone | never counts as sanitization | — |

Rules:
- **Pending/failed sanitize at boot**: read the sanitize log (`nvme sanitize-log` / `hdparm --sanitize-status`)
  before planning. A sanitize in progress resumes after power cycle; drive in *sanitize failed* state must
  be re-sanitized (or AUSE exit). Report it — never start blind.
- **No-Deallocate**: don't set it by default (many drives ignore it; record SSTAT either way).
- **Security Erase password safety**: on any failure path, `--security-disable` the temp password;
  log it; never leave a locked drive. Never run Security Erase through a USB bridge (bridge reset
  mid-erase can leave the drive password-locked).
- **Multi-namespace NVMe / unallocated capacity** (compare `tnvmcap` vs. namespace sizes, list
  inactive namespaces): Sanitize covers everything; Format is per-namespace → prefer Sanitize, and if
  only Format exists, format with NSID=all and label Clear.
- **Crypto erase alone** (no physical method available): allowed as Purge per NIST r2 §3.2, but the
  certificate records the §3.2.5 caveats (key handling is vendor-asserted, not observed) and
  verification must show no structure (§7).
- **Approved list wins** for Enhanced Security Erase on SSDs and for anything marked `clear_only`.
- Fallback chain: if a Purge step errors, try the next Purge step; only then Clear. Each attempt is in
  the certificate (`attempts[]`), so "why wasn't this Purged?" is answered on paper.

### 6.1 Org policy: Purge required (`config.required_level = "PURGE"`)

The nonprofit requires Purge for every device. So:
- A drive that ends at **Clear** gets a certificate that says **`CLEAR — PURGE NOT ACHIEVED`**, with
  disposition forced to `destroy` and the reason. It must not be reused or donated. The banner on
  screen says the same in large type.
- The planning screen shows *before arming* which drives are headed for Clear-only, so the operator
  can try the fixes first (BIOS wipe path §10, PSID, AHCI switch, direct connection instead of a USB
  enclosure).
- `log.csv` gets a `needs_destruction` column so the destroy pile is easy to pull.
- Procurement note for OPERATOR_GUIDE: when buying replacement SSDs, prefer models that list
  **NVMe Sanitize** (or ATA Sanitize) support. Every qualified model in `approved_models.json`
  becomes the buy list.

### 6.2 BitLocker crypto-erase path (Purge for drives without firmware Sanitize) [VERIFY]

Our own installed SSDs usually run BitLocker (software XTS-AES, key sealed in the TPM). NIST r2 §3.2
allows crypto erase as Purge when (a) everything was encrypted from first use, (b) every copy of the
key is destroyed, (c) keys weren't escrowed outside managed control. For a BitLocker drive that
means: overwrite the drive (destroys the on-disk wrapped key copies) **+** clear the TPM (destroys the
sealing key) **+** the recovery key is deleted wherever it was saved (Microsoft account, Entra/AD,
printout, USB).

- `detect.py` reads each partition header *raw* (no mount) for the BitLocker signature `-FVE-FS-`
  and records `bitlocker_detected` per volume, plus whether non-BitLocker partitions hold data
  (EFI/recovery partitions are expected).
- Eligible only when: every data partition is BitLocker, the drive has no Purge firmware method, and
  the operator confirms on screen: BitLocker was on from first setup, TPM is cleared (or will be in
  BIOS before the machine leaves), recovery key deleted. Each confirmation is recorded as
  `operator-attested` on the certificate.
- Technique label: `"Cryptographic erase via BitLocker key destruction + 1-pass overwrite"`, level
  Purge, with the §3.2.5 CE fields (XTS-AES-128/256, key sealed in TPM, attested items).
- Any condition missing → it stays Clear → destroy (6.1).
- **[VERIFY before M4]**: confirm this reading of NIST r2 §3.2 (esp. escrow and the "no prior
  plaintext" rule, since Windows device encryption starts during setup and used-space-only mode is
  the default). Confirm whether TPM clear can be triggered from Linux (`tpm2_clear` usually needs
  lockout auth / platform hierarchy, so expect "clear TPM in BIOS" as an operator step).
- Install-side procedure for OPERATOR_GUIDE: BitLocker on at every install, full-disk (not used-space
  only) where practical, recovery keys stored in one org-controlled place so they can be deleted
  at retirement.

## 7. Verification

Policy (recorded on the certificate as `verification_policy`):

| Technique | Default verify | Pass condition |
|---|---|---|
| Host overwrite (Clear) | **Full read-back** (nwipe `--verify=last` or ours) | Every sector matches written pattern / final zero pass |
| Block erase | Sample: first+last 1 GiB + ≥10 % random 1 MiB chunks; `config.verify=full` available | All 0x00 or all 0xFF (vendor-defined: accept either, record which) |
| Crypto erase | Same sample | High entropy, no structure; **no** partition table/FS signatures |
| Any method | Signature scan | `wipefs -n`/`blkid -p` find nothing; no GPT/MBR magic at LBA 0/1/last; no qualification marker hits |

- Also re-read the device's own sanitize status and SMART after; record both raw.
- Read errors after crypto/block erase can be normal (ECC invalidated; NVMe TP4152 addresses this).
  Record them; >X % unreadable without a successful sanitize log → FAIL.
- **Any failed verification after a firmware erase → FAIL — DESTROY, untrusted firmware.**
- Also verify HPA/DCO/AMAC state after (native max == current max).

## 8. Model qualification tool (`qualify/`)

Unchanged from v1 in method (100 % marker fill + 20 % extra random rewrites → firmware erase → full
read for markers → `approved_models.json`), plus:
- Run it on every model in the fleet and every distinct firmware rev, **especially** cheap DRAMless
  SSDs (no public known-bad-firmware list exists — this tool *is* our list).
- Also qualify crypto erase (does data reappear?) and block erase.
- Caveat printed in tool + docs: it catches broken firmware but can't see hidden NAND; only chip-off
  reading proves Purge.

## 9. Pre-flight checks the tool must detect and message (priority order)

1. **Hidden drives — Intel RST "RAID On" / AHCI-remapped NVMe**: dmesg `Found N remapped NVMe devices`,
   or Intel PCI class 0104 with no nvme devices → "BIOS: SATA Operation → AHCI (disable Optane first)".
   Dell ships RAID On by default.
2. **Pending / failed sanitize** (§6).
3. **Opal-locked SED or Block SID active** (Level 0 Discovery feature 0x0402) → prompt for PSID; if
   Block SID: "disable 'Block SID' / 'TCG Opal reset' in BIOS and cold-boot". No PSID label → FAIL —
   DESTROY.
4. **ATA password-locked** (enabled+locked): try master erase only if master revision code shows
   factory default; else FAIL — DESTROY (or BIOS wipe path §10).
5. **Security frozen**: try ATA **Sanitize** first (separate freeze lock; usually not set). Else, if
   `/sys/power/mem_sleep` lists `deep`, `rtcwake -m mem -s 5` once, re-check. S0ix-only laptops:
   suspend probably won't help [TEST] → desktop: hot-plug the SATA cable; laptop: BIOS wipe path or
   Clear.
6. **HPA / DCO / AMAC** hiding capacity: restore native max on **direct-attached SATA only** (never via
   bridges), note that a power cycle may be needed, record before/after.
7. **Capability says no Purge method** → plan Clear, say so on screen before arming.
8. **Multi-namespace / unallocated NVMe capacity** → force Sanitize path.
9. **Verify failure** → FAIL — DESTROY.
10. **USB bridge / SD / USB-attached** → Clear only, "connect directly".
11. **Enumerate every component**: Optane H10/H20 = two NVMe controllers (wipe both); Optane cache
    modules; eMMC boot0/boot1 (opt-in wipe via `force_ro`; never touch `bootpart enable` or RPMB).
12. **Hardware RAID / MegaRAID / PERC**: drives not visible → "set controller to HBA/IT mode or use
    controller erase".
13. **Long-job risks**: on battery (`/sys/class/power_supply`) → require AC; inhibit lid/sleep; SMR
    drives (slow random I/O — use sequential overwrite); ETA > 24 h warning (20 TB ≈ 22 h/pass + verify);
    NVMe temperature throttling (watch smart-log).
14. **Unsupported platform**: Apple DMI → "use macOS Erase All Content and Settings"; ARM (won't boot
    anyway — document); Chromebook (needs dev mode + RW_LEGACY firmware).

## 10. BIOS built-in wipe path (fallback for frozen / Block-SID / locked internal drives)

Dell Data Wipe, HP Secure Erase, Lenovo ThinkShield Secure Wipe (and ASUS/MSI equivalents) run before
the BIOS freezes the drive. When pre-flight hits #3/#4/#5 and can't resolve it:
1. Tell the operator the exact BIOS menu path for that vendor (table in OPERATOR_GUIDE).
2. After the BIOS wipe, boot WipeKey again → **"verify & certify" mode**: no erase, full verification,
   certificate records `technique: "Vendor BIOS <name> (operator-attested)"`, `performed_by: firmware`,
   level = what the verify supports. Purge is claimed only if the BIOS documents a Purge-level command
   **and** verification passes; otherwise Clear.

## 11. Certificate

Written per drive to `CERTS:/reports/YYYY-MM-DD/<host-serial>/`:
`<drive-serial>.json` (canonical, signed), `<drive-serial>.pdf` (human), row in `log.csv`, and the raw
`session.log`. Fsync + atomic rename. Also optionally upload (ShredOS `shredos_output` FTP/TFTP in v1).

**Top of the PDF, large type**: `PURGE` / `CLEAR` / `FAIL — DESTROY`, the standard line
"NIST SP 800-88 Rev. 2 · IEEE 2883-2022", the technique in plain English
("NVMe Sanitize — Block Erase, verified by sampled read-back"), and a one-line **reason** when the
level is below Purge ("Drive offers no Purge-level command (no Sanitize, no SED); overwrite only").

Fields (NIST r2 §4.6 + App. C + IEEE/ISO practice):
- **Certificate**: `cert_id` (UUID), `issued_utc`, `time_source` (RTC/NTP — RTCs are often wrong;
  record it), `wipekey_version`, `image_sha256`, `tool_versions{}`.
- **People / org**: `org_name, org_address, org_contact, operator_name, operator_title, location`,
  one operator signature line on the PDF (no second-person sign-off — owner decision).
- **Host**: `host_make, host_model, host_serial, host_uuid` (DMI), `asset_tag`.
- **Drive**: `manufacturer, model, serial, firmware, wwn/eui64/nguid, interface, transport
  (direct/usb-bridge/raid), media_type (HDD/SMR/SSD/eMMC/UFS/hybrid), capacity_bytes,
  native_max_lba, user_max_lba, hpa_dco_amac_before/after, sed_type (none/Opal/Opalite/Pyrite/
  Enterprise/Ruby), namespaces[], smart_before/after (raw), operational|damaged`.
- **Policy**: `target_level: PURGE`, `achieved_level`, `reason_if_lower`, `standard_refs[]`,
  `verification_policy`, `data_categorization` (optional).
- **Operation**: `attempts[]` — each `{technique, command_line, start_utc, end_utc, exit_code,
  device_status_raw (sanitize log/SSTAT/hdparm), result}`; `passes, pattern` for overwrite.
- **Crypto-erase extras** (NIST r2 §3.2.5, when CE used): key level, algorithm (if reported),
  areas not encrypted (unknown → say so), "key handling vendor-asserted".
- **Assurance**: `verification_method, coverage_pct, bytes_read, result, read_errors`,
  `validation: accept|reject` (decided by the operator, using the tool's verify result).
- **Disposition**: `internal_reuse | external_reuse | recycle | manufacturer | destroy`, notes.
- **Integrity**: `record_sha256` over canonical JSON, `signature` (Ed25519 via `openssl pkeyutl`,
  key on CERTS), `key_fingerprint`, `prev_record_sha256` (hash chain across `log.csv` = deletion or
  edit shows), `session_log_sha256`.
  Honest limit, written in DECISIONS.md: the signature proves the record hasn't changed since it was
  issued by a stick holding that key; it doesn't stop someone with the stick forging one. Keep the
  public key + `scripts/verify-cert.py` off-stick.
- PDF writer: our own minimal pure-Python PDF (text, boxes, one PNG logo). nwipe's PDF is attached
  as a supplementary file for overwrite runs.

## 12. Operator UX

- Text UI (curses), readable at 1024×768, big status words, works with `nomodeset`.
- Flow: boot → platform + stick check → pre-flight findings (§9) → drive table (model, serial, size,
  interface, planned technique, **expected level**, reason) → operator/asset entry → confirm
  (`WIPE` + host serial tail) → progress per drive with ETA → result banner per drive → certificates
  written (path shown) → power off (configurable).
- PSID entry screen (32 chars, uppercase, no dashes, validated; masked in logs).
- **Manual-entry screen** (M4): record devices wiped elsewhere (Mac EACS, phone factory reset, BIOS
  wipe) in the same CSV, clearly marked `attested, not verified by WipeKey`.

## 13. Safety rules (non-negotiable)

- Stick identification per §3.3; no positive ID → can't arm.
- `--dry-run` prints the full plan + every command; default ON in dev builds.
- All destructive commands go through one `runner.destructive()` that refuses unless `armed=True` was
  set after confirmation **and** the target is not the stick (checked again at call time by serial).
- Never claim PURGE unless: Purge-level command completed per the device's own status **and**
  verification passed **and** (for SSD Enhanced Security Erase) the model is approved.
- Logs are never deleted; written as the job runs so a crash still leaves evidence.
- No autonuke on multi-boot builds.

## 14. Testing

- **Unit**: capability parsing from captured fixtures (`hdparm -I`, `openSeaChest --showEraseSupport`,
  `nvme id-ctrl -o json` for 2.x **and** 3.x, `sedutil-cli --scan`, `mmc extcsd read`, lsblk JSON),
  plan selection for every row of §6, every pre-flight in §9, report schema, signature round-trip.
- **Stick-safety tests**: fixtures with Ventoy stick + targets with confusingly similar names
  (`nvme0n1`, `mmcblk0`, a second Ventoy stick, a customer disk with an exFAT partition containing
  ShredOS-named files) → assert the right disk is protected and nothing is mounted rw.
- **Mock end-to-end**: runner replays fixtures; assert technique, attempts[], labels.
- **QEMU** (`scripts/qemu-test.sh`): boot **through a real Ventoy image** with an emulated SATA disk +
  emulated NVMe (QEMU NVMe supports Format and some Sanitize — check version) → detection, stick
  exclusion, overwrite path, CERTS writing, BIOS and UEFI.
- **Hardware matrix before release**: SATA HDD, SMR HDD, SATA SSD (name brand), NVMe (name brand),
  **each cheap SSD model**, Opal SSD (PSID), Pyrite drive, eMMC laptop, a Dell with RAID On, a laptop
  that freezes drives (S3 and S0ix-only), a VMD laptop, an Optane H10, a Secured-core laptop (3rd-party
  CA off), a drive in a USB enclosure. Seed known files → wipe → PhotoRec/TestDisk recover zero files.
- **[TEST] list from research** (resolve in M0–M3): S0ix unfreeze; NVMe sanitize through Linux VMD;
  ufs-utils Purge on PCI UFS; RTL9210/JMS583 sanitize passthrough; sedutil PSID on NVMe (#468);
  whether Block SID blocks PSID revert; Ventoy upgrade keeps Part3; ShredOS ISO in Ventoy normal vs
  grub2 mode on BIOS boards.

## 15. Milestones

0. **M0 Boot spike (new)**: build ShredOS from pinned tag + empty BR2_EXTERNAL; boot it from a Ventoy
   1.1.18 stick (BIOS + UEFI + Secure Boot via MOK) on 3 machines; launcher mounts CERTS by label and
   writes a test file; stick fingerprinting works. Pin nvme-cli version. *Accept*: works on 3 machines,
   nothing mounted rw except CERTS.
1. **M1 Read-only inventory**: detection, identification, capabilities, pre-flight findings, planned
   technique + expected level, JSON inventory to CERTS. No destructive code paths compiled in.
   *Accept*: correct on 5 real machines incl. one RAID-On Dell and one NVMe+SATA desktop.
2. **M2 Clear path + certificates**: nwipe overwrite, full verify, signed JSON/PDF/CSV, hash chain,
   `verify-cert.py`. *Accept*: PhotoRec recovers nothing from test HDD; certificate complete and verifies.
3. **M3 Firmware Purge**: NVMe/SATA/SAS sanitize, Security Erase, unfreeze, HPA/DCO/AMAC, pending
   sanitize handling, fallbacks, attempts[]. *Accept*: hardware matrix passes; failure paths never
   leave a locked drive.
4. **M4**: TCG PSID revert + Block SID, eMMC, UFS, qualification tool + approved list, BIOS-wipe
   verify-&-certify mode, manual-entry screen.
5. **M5 Release**: `make-stick.sh` (Ventoy install w/ reserve, CERTS partition, ventoy.json, keygen),
   SHA-256, OPERATOR_GUIDE (incl. Secure Boot + BIOS per-vendor tables), pilot side-by-side vs Parted
   Magic on one batch.

## 16. Out of scope (v1)

- Apple T2 / Apple Silicon (can't boot; use Erase All Content and Settings → manual entry).
- Windows-on-ARM (Snapdragon X): x86 image can't boot; ARM64 Linux support is per-model. Use Windows
  "Reset this PC → clean drive" or vendor BIOS wipe → manual entry.
- Phones/tablets; Chromebooks unless in dev mode with legacy firmware.
- Own Secure Boot shim signing; PXE; fleet dashboard; ADISA certification of the tool (worth doing later
  for credibility).

## 17. Licensing

ShredOS/nwipe/sedutil/hdparm are GPL; openSeaChest is MPL-2.0; Ventoy is GPL-3. If the image leaves the
org, publish source + modifications. Don't use or reverse-engineer commercial wipe-stick software. No leaked
controller "MPTools".

## 18. Open questions (owner to answer)

1. ~~Who is this for?~~ **Answered:** the nonprofit's refurb fleet. Single-operator certificates, no
   second-person sign-off. Org name/address/logo come from `CERTS:/config/wipekey.json`.
2. ~~Ventoy stick: keep or fresh?~~ **Answered:** fresh Ventoy install is fine → `make-stick.sh` owns
   the whole layout (§3.1).
3. ~~Which cheap SSD models?~~ **Answered:** unknown, wide variety. Consequence: the approved list
   starts empty and grows as models are seen. Every run appends model+firmware+what worked to
   `CERTS:/config/seen_models.json`; unqualified SSDs get Purge only via Sanitize commands that pass
   verification, never via Enhanced Security Erase alone (that stays Clear until qualified).
4. ~~Where else should certificates go?~~ **Answered:** stick only for now; server upload later
   (keep `shredos_output` hook, not built in v1).
5. ~~Data policy?~~ **Answered:** Purge required for everything → §6.1 (Clear = destroy).
6. ~~Are SSDs installed by you?~~ **Answered:** yes; BitLocker usually on, not always → §6.2 path +
   install procedure.
7. **Still open:** where are BitLocker recovery keys saved today (Microsoft account, AD/Entra,
   printed)? Decides whether §6.2's "recovery key deleted" confirmation is realistic.
8. **Still open:** who physically destroys the Clear-only drives (in-house drill/shred, or a
   certified vendor)? NIST r2 says shred/pulverize only suits low-sensitivity data → recommend a
   certified destruction vendor, and record their certificate number in the manual-entry screen.

## References

- NIST SP 800-88 Rev. 2 — https://csrc.nist.gov/pubs/sp/800/88/r2/final · FAQ (2026-07-16) —
  https://csrc.nist.gov/files/pubs/sp/800/88/r2/final/docs/sp800-88r2-faq.pdf
- IEEE 2883-2022 — https://standards.ieee.org/ieee/2883/10277/ · P2883 revision —
  https://standards.ieee.org/ieee/2883/11786/ · IEEE 2883.1-2025 — https://standards.ieee.org/ieee/2883.1/11015/
- SNIA IEEE 2883 overview (Hatfield) — https://www.snia.org/sites/default/files/Security-Summit/2022/SNIA-SSS22-Hatfield-IEEE-2883-Standard.pdf
- openSeaChest sanitizing wiki (technique → level per 2883) — https://github.com/Seagate/openSeaChest/wiki/Sanitizing-Storage-Devices
- Dell Data Wipe levels — https://www.dell.com/support/kbdoc/en-us/000186133
- ShredOS — https://github.com/PartialVolume/shredos.x86_64 · nwipe — https://github.com/martijnvanbrummelen/nwipe
- nvme-cli NEWS (3.x changes) — https://github.com/linux-nvme/nvme-cli/blob/master/NEWS.md
- sedutil — https://github.com/Drive-Trust-Alliance/sedutil · PSID revert — https://github.com/sedutil/sedutil/wiki/PSID-Revert
- Ventoy disk layout / reserve space — https://www.ventoy.net/en/doc_disk_layout.html · Secure Boot —
  https://www.ventoy.net/en/doc_secure.html · password plugin — https://www.ventoy.net/en/plugin_password.html ·
  menu alias/tip — https://www.ventoy.net/en/plugin_menualias.html · Linux remount — https://www.ventoy.net/en/doc_linux_remount.html
- Microsoft 2011 CA expiry — https://support.microsoft.com/help/5062710 · Debian CA changes — https://wiki.debian.org/SecureBoot/CAChanges
- Arch wiki SSD memory cell clearing — https://wiki.archlinux.org/title/Solid_state_drive/Memory_cell_clearing
- Wei et al. FAST '11 — https://static.usenix.org/event/fast11/tech/full_papers/Wei.pdf
- Meijer & van Gastel, Self-encrypting deception (S&P 2019) — https://www.ieee-security.org/TC/SP2019/papers/310.pdf
