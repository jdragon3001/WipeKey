# HANDOFF v3: WipeKey — NIST 800-88 wipe tool on a Ventoy multi-boot USB

> For Claude Code. Read the whole file before writing code. History: `HANDOFF.v1.md` (original),
> `HANDOFF.v2.md` (after research). v3 = v2 + an adversarial audit (standards, safety, build) on
> 2026-11-29; §20 lists what changed and why.
> **[TEST]** = unverified, must be proven on hardware or a built image before code relies on it.
> **[VERIFY]** = unverified claim about a document/spec; check before printing it on a certificate.

## 1. What we are building

One entry on a **Ventoy** multi-boot USB stick (alongside Windows installers, Vanilla OS, diagnostic
ISOs) for a nonprofit that refurbishes and donates computers. Boot it on an x86-64 desktop/laptop and it:

1. Finds every **internal** storage device (§3.3 defines internal) and makes the operator confirm the
   count matches what they physically see.
2. Sanitizes each with the strongest technique the drive supports, aiming for NIST SP 800-88 Rev. 2
   **Purge**, falls back to **Clear**, and reports which one it got (§6.1). What happens to the
   machine afterwards is the org's decision, not the tool's.
3. Verifies by comparing the media before vs. after (§7).
4. Writes a signed per-drive certificate plus a per-host summary to a `CERTS` partition on the stick.
5. **Never touches the stick or any external device.**

### Hard truths the code must respect

1. **Purge on flash needs the drive's own firmware** (Sanitize, Enhanced Security Erase, TCG revert).
   Host-side writes, and host-side encryption such as BitLocker, can't reach spare/over-provisioned
   NAND → **Clear at most** (NIST r2 §3.1.1, §3.2.2).
2. **Drives lie, and host read-back can't fully catch it.** Firmware that just drops its mapping table
   reads back as zeros, identical to a real erase (Wei et al. FAST '11). So: verify everything, use
   NVMe Media Verification when the drive offers it, and state the residual risk on the certificate.
3. Every drive ends with exactly one result: **PURGE**, **CLEAR**, or **FAIL** (not verifiably
   sanitized). An interrupted job shows **INCOMPLETE** until re-run. Never a result the evidence
   doesn't support.
4. **This stick lives next to Windows installers**, and staff collect certificates on ordinary PCs.
   Accident prevention (§3.4) and protecting the stick's contents (§11.4) are core requirements.

## 2. Standards the tool claims

| Cite | Status (Nov 2026) | Role |
|---|---|---|
| **NIST SP 800-88 Rev. 2** (2025-09-26) | Current. Rev. 1 **withdrawn** 2025-09-26, never cite. FAQ 2026-07-16. | Clear/Purge/Destroy (§3.1), crypto erase (§3.2), verification vs validation (§4.5), certificate (§4.6, App. C). No per-media tables. |
| **IEEE 2883-2022** | Current (revision P2883 in progress) | Per-interface technique → level. NIST defers to it. |
| **IEEE 2883.1** | Published 2025-06-19 per IEEE SA [VERIFY: NIST r2 reference list shows "2022"] | Recommended practice for 2883 methods. |
| **ISO/IEC 27040:2024** | Current | International framework; CE preconditions. |
| DoD 5220.22-M | Obsolete | Never cite. |

- **One overwrite pass suffices for Clear** (FAQ Q6 per research [VERIFY wording]; r2 §3.1.1 also says
  multi-pass isn't needed). We do 1 PRNG pass + full verify.
- NIST r2 doesn't require post-sanitize sampling unless policy does; IEEE 2883 recommends verification.
  **Our policy requires it** and the certificate says so.
- If the org chooses to destroy a drive: shred/pulverize only suit the lowest categories (r2
  **§3.1.3**). The FAIL screen's suggestion text says "disintegrate / incinerate / certified
  destruction vendor".

## 3. Platform, build & stick

### 3.1 Stick layout (Ventoy)

```
USB stick — Ventoy 1.1.18+, MBR, Secure Boot support ON, ~1 GiB reserved at end
├─ Part1  exFAT  "Ventoy"   ISOs: Windows, Vanilla OS, diagnostics, …
│    ├─ WIPE/wipekey-<version>.iso
│    └─ ventoy/ventoy.json      ← menupwd (parent:/WIPE), alias, tip, VTOY_PARAM_NO_ACPI=0
├─ Part2  FAT    VTOYEFI (32 MiB, Ventoy ESP)
└─ Part3  FAT32  "CERTS"        ← created by make-stick.sh in the reserved space
     ├─ wipekey/ID              ← stick ID = Ventoy disk UUID (MBR 0x180..0x18F) + key fingerprint
     ├─ keys/signing.key.enc    ← Ed25519 private key, encrypted under operator PIN (§11.4)
     ├─ config/wipekey.json     ← org name/address/logo only; policy is baked into the image
     ├─ config/approved_models.json + .sig   ← signed with the off-stick admin key
     ├─ journal/                ← per-session state for resume (§12.3)
     └─ reports/YYYY-MM-DD/<cert_id>.{json,pdf}, hosts/<host_record_id>.json, log.csv, session-*.log
```

- Ventoy upgrades only rewrite boot code and Part2, so Part3 survives (confirmed in Ventoy source;
  still a [TEST] on a loop device in M0). A Ventoy **install** wipes everything → `make-stick.sh` refuses
  if CERTS holds reports that weren't exported.
- No ShredOS sentinel files and no version-in-filename rule: those only fed ShredOS scripts we remove.

### 3.2 Build

- **Base**: ShredOS tag `v2025.11_32_x86-64_0.43.1` (commit b2c99419) as a git submodule. Buildroot
  2025.11, kernel 6.18 (pin with `BR2_LINUX_KERNEL_CUSTOM_VERSION`), nwipe 0.43.1, python 3.13,
  openSeaChest 25.05.3, nvme-cli 2.15, sedutil 1.20, mmc-utils, ufs-utils **already in-tree**.
- **How we customize**: a `BR2_EXTERNAL` tree holds only *new* things (our `wipekey` package, overlay,
  defconfig, board files). Packages that already exist in ShredOS can't be redefined externally (Buildroot
  errors "defined a second time"), so version bumps live in `patches/shredos/*.patch` that
  `scripts/build.sh` applies to the submodule, then resets it after the build (ShredOS's build writes
  into its own tree). Bumping ShredOS = bump submodule + re-apply/refresh patches + hand-merge the
  defconfig. Record in DECISIONS.md.
- **Build command**: `make -C shredos BR2_EXTERNAL=$PWD/external wipekey_defconfig && make -C shredos`.
  Don't use `build_all_shredos.sh`; drop `make_img_file.sh` (we only ship the ISO).
- **Build host: the Mac (Apple M2 Max, 96 GB), building inside Docker Desktop** as a `linux/amd64`
  container run through Rosetta. Checked: Docker 29.5 is installed and an amd64 Debian container runs
  (`uname -m` = `x86_64`). The Windows PC (Docker on WSL2) is an equivalent fallback; same script.
  - `docker/Dockerfile`: Debian trixie pinned by digest, with Buildroot's host dependencies.
    `scripts/build.sh` copies the checkout into a Docker volume (`wipekey-work`) and builds there.
    The Mac's APFS (like `C:\`) is case-insensitive, which breaks Buildroot, so nothing builds in the
    checkout itself. Patches are applied to the volume copy only. Downloads and output stay on
    the volume, so rebuilds are incremental; the ISO is copied back to `out/`.
  - Give Docker Desktop more memory than its 8 GB default (Settings → Resources; ~32 GB) for faster
    builds. The first build is slower than native because the compilers run under Rosetta.
  - QEMU tests run natively on the Mac (Homebrew `qemu`, x86 emulated with TCG, no acceleration): slow
    but enough for boot, menu and smoke tests. `scripts/qemu-test.sh` boots BIOS (SeaBIOS) and UEFI
    (OVMF) and reads the smoke-test results from the serial port.
  - Installing Ventoy needs a Linux or Windows machine with the stick attached (Docker on macOS can't
    reach USB): the Windows PC, or a Linux VM (UTM) with USB passthrough.
  - Real-drive testing is on physical machines regardless; nothing here replaces the hardware matrix.
  - Later, optional CI: GitHub Actions' free x86-64 Linux runners (with KVM) can build and run the QEMU
    tests on each push. Watch the runner's disk space (~14 GB free by default) and the free-minutes
    limit on private repos.
- **`wipekey_defconfig`** (derived from `shredos_defconfig`):
  - **Trim hard**: drop mesa/LLVM/Gallium, ffmpeg (stock build sets `FFMPEG_NONFREE`, which makes the
    image legally unredistributable), perl, collectd, nmap, scapy, openssh, lftp, minicom, network
    services. The current ~95 MiB bzImage is unpacked into RAM and some UEFI machines fail with "can't
    allocate kernel" (ShredOS #350/#355). Measure size + minimum RAM in M0.
  - **Turn on**: `BR2_PACKAGE_JSON_C` (else `nvme -o json` is rejected), `PYTHON3_CURSES`,
    `PYTHON3_ZLIB`, `LIBOPENSSL_BIN`, `UTIL_LINUX_WIPEFS`, in-tree `sedutil`, `mmc-utils`, `ufs-utils`,
    `tpm2-tools` (optional, §9). Set `BR2_PACKAGE_PYTHON3=y` explicitly. Ship `.py` with `.pyc`
    (readable tracebacks).
  - **nvme-cli: stay on 2.15** + libnvme 1.16.x. nvme-cli 3.x merged libnvme into itself, which
    means rewriting two Buildroot packages. Keep 3.x output only as parser fixtures.
  - **openSeaChest 26.03.2** bump via patch (needs json-c dependency + hash; its meson wrap can't
    download inside Buildroot). Optional: stay on 25.05.3 if the bump fights back.
- **Kernel fragment**: `CONFIG_BLK_SED_OPAL=y`, `CONFIG_KEYS=y`, `CONFIG_SCSI_UFS_BSG=y` (check),
  `CONFIG_MMC_SDHCI_PCI=y`, `CONFIG_MMC_SDHCI_ACPI=y`, TPM (`TCG_TPM`, `TCG_CRB`, `TCG_TIS`) for PPI.
  VMD, UFS PCI, exFAT/VFAT are already on.
- **Kernel cmdline** (all five boot configs: `iso/isolinux.cfg`, `iso/grub.cfg`, `iso/efigrub.cfg`,
  `embed/grub.cfg`, plus any BIOS path; a post-image test extracts each with xorriso and checks):
  `libata.allow_tpm=1 usbcore.autosuspend=-1 consoleblank=0` + `nomodeset` entry. Unique GRUB ident
  file and ISO volume name, so a stock ShredOS stick plugged in can't be booted by mistake.
- **Remove stock ShredOS behavior** (overlay): our own `/etc/inittab` (no root shell on tty2 except in
  dev builds, no smartdmt/hexviewer ttys, no network init), delete `nwipe_launcher`,
  `find_shredos_boot_disc.sh`, `archive_log.sh`, config sync, `S40network`. Strip md-raid and LVM
  auto-assembly udev rules (customer RAID must not assemble).
- **Acceptance test for the image**: log `/proc/self/mountinfo` for a whole session; fail on any
  read-write mount other than CERTS.
- **nwipe headless**: nwipe 0.43.1 only runs without its UI with `--autonuke --nogui`. That's fine
  *because* we pass exactly one explicit `/dev/disk/by-id/...` path, only from `runner.destructive()`,
  only after arming. Runner refuses any nwipe invocation without exactly one device. Pin
  `/etc/nwipe/nwipe.conf`. [TEST] what progress `--nogui` prints for our ETA.

### 3.3 Device classification and stick protection

**Stick identification** — all must hold, else **refuse to arm**:
1. Ventoy's boot-info ACPI table `/sys/firmware/acpi/tables/VTOY` (enabled by
   `"control":[{"VTOY_PARAM_NO_ACPI":"0"}]` in ventoy.json) gives the UUID of the disk we booted from.
   [TEST] it appears in both BIOS and UEFI boots, and that turning it on doesn't break the other ISOs
   on the stick (Ventoy notes it's incompatible with Windows 7/8; Win10/11 installers must still boot).
   If the table is absent, fall back to the remaining checks and warn.
2. Exactly **one** disk has MBR bytes 0x180..0x18F equal to that UUID (it's a random per-install ID,
   not a fixed signature), a Ventoy layout (Part1 at sector 2048, Part2 = 65536 sectors), and a `CERTS`
   partition (found with `blkid -p`, raw probe, no mount) whose `wipekey/ID` matches.
3. That disk is on **USB** transport (sysfs ancestry).
4. Zero or two-plus matches → refuse to arm and show both. Two WipeKey sticks plugged in is an error.

**Internal vs. external**, decided by the sysfs parent chain, never by the `removable` flag:
- USB, Thunderbolt or USB4 ancestry → **external** → excluded. External SSDs report `removable=0` and
  Thunderbolt NVMe looks like plain PCIe NVMe, so ancestry is the only reliable test.
- MMC devices of type `SD` (card readers) → excluded.
- loop, ram, zram, sr, dm, md → never targets (md *members* are targets).
- Any disk carrying a Ventoy layout or a `wipekey/ID` → never a target.
- Adding an external device (e.g. a loose drive in a dock) needs its own confirmation showing its
  model, serial and size. It gets Clear at most (§6).

**Identity and re-resolution**:
- At arm time, freeze the target set by strong identity: WWN/EUI-64/NGUID; else serial + model + capacity
  + by-path. A blank or placeholder serial (§11.3 list) is "unknown", never a match.
- Before **every** command (each step, retry, verify), re-resolve the device and re-identify it. Abort that
  drive if identity or major:minor changed. Devices that appear after arming are never targets.
- Multipath: de-duplicate only when WWN/EUI match **and** the drives share a SAS address or NVMe
  subsystem. Never de-duplicate on serial alone (two cheap SSDs can share a blank serial).
- Pre-flight requires each target's `holders/` to be empty.

**Mounting**: only CERTS is ever mounted read-write. The optional "what's on this disk" preview uses
`blockdev --setro` first and `ro,noload`/`norecovery` (plain `ro` still replays ext4/XFS journals).

### 3.4 Accident prevention

- `ventoy.json`: `menupwd` with `parent: "/WIPE"` (so a new ISO version stays protected), `menu_alias`
  and `menu_tip` by directory [TEST that those plugins accept directory form; otherwise
  `update-iso.sh` regenerates ventoy.json]. Never default image, no timeout, `VTOY_SECONDARY_BOOT_MENU`.
  The menu password is a speed bump (Ventoy says so), not the real guard.
- The real guard is in-app: **inventory is the default action**; wiping needs a second, deliberate step.
- Confirmation before arming:
  1. Operator scans or types the **asset tag** (mandatory; the primary key for the host record).
  2. Operator enters the **number of drives they physically see/expect**. Mismatch blocks arming
     (catches drives hidden by RAID mode, a bad cable, VMD).
  3. Types `WIPE` + the last 4 characters of the host serial; if the serial is a placeholder, the last 4
     of the largest target drive's serial instead.
- App warns if the ISO wasn't booted from `/WIPE` (Ventoy image path from the ACPI table).

### 3.5 Secure Boot and BIOS changes

- Ventoy 1.1.14+ ships a shim dual-signed with Microsoft's 2011 and 2023 UEFI CAs. Enroll Ventoy's MOK
  key once per machine; unsigned kernels then boot. Secured-core/vPro machines (Lenovo 2022+, Dell
  vPro Latitude, Surface) need "Allow Microsoft 3rd Party UEFI CA" on, or Secure Boot off.
- QEMU can test this (OVMF + secboot vars, `q35,smm=on`); MokManager enrollment is interactive.
- **End-of-job checklist screen** lists every BIOS change made on this machine (MOK enrolled, Secure Boot
  off, 3rd-party CA on, RAID→AHCI, Block SID off) so the operator restores them before donation.

## 4. Repo layout

```
wipekey/
  HANDOFF.md  HANDOFF.v1.md  HANDOFF.v2.md
  docs/DECISIONS.md  docs/OPERATOR_GUIDE.md  docs/STICK_SETUP.md
  shredos/                       # submodule, pinned tag
  patches/shredos/*.patch        # version bumps to in-tree packages
  external/                      # BR2_EXTERNAL: Config.in, external.mk, external.desc
    package/wipekey/
    board/wipekey/{overlay/,kernel.fragment,post-build.sh,post-image.sh,boot-configs/}
    configs/wipekey_defconfig
  orchestrator/wipekey/
    main.py  runner.py  detect.py  identify.py  capabilities.py  plan.py  preflight.py
    methods/{nvme_sanitize,nvme_format,ata_sanitize,ata_secure_erase,scsi_sanitize,
             tcg_revert,emmc,ufs,overwrite}.py
    verify.py  journal.py  report.py  pdf.py  sign.py  certs_store.py  config.py
  orchestrator/tests/{fixtures/,test_*.py}
  qualify/
  config/{wipekey.json,approved_models.json}
  docker/Dockerfile
  scripts/{build.sh,make-stick.sh,update-iso.sh,qemu-test.sh,verify-cert.py}
```

Python 3 stdlib only on the image. Every external command goes through `runner.py`.

## 5. Backends

| Interface | Primary | Cross-check / fallback | Notes |
|---|---|---|---|
| SATA Sanitize, Security Erase, HPA/AMAC | **openSeaChest** | hdparm (HPA/DCO read only) | openSeaChest handles the Security Erase sequence and restores max LBA (`--eraseRestoreMaxPrep`), incl. AMAC. **hdparm has no AMAC support** → never use hdparm `-N` to set max. Erase output is text; parse exit code + text, confirm state with a fresh identify. |
| SAS Sanitize, FORMAT UNIT | **openSeaChest** | `sg_sanitize`, `sg_format` | |
| NVMe | **nvme-cli 2.15, `-o json`** | openSeaChest_NVMe | Flags (2.15, verify in M0): `--sanact=start-block-erase|start-crypto-erase|start-overwrite`, `--ause`, `--no-dealloc`, `--emvs`, `--preq`, `--owpass`. Full long option names only. |
| TCG Opal/Enterprise | **sedutil-cli 1.20** | `nvme sed revert --psid` (needs `BLK_SED_OPAL`), go-tcg-storage | Open-source openSeaChest has TCG compiled out. sedutil NVMe PSID issue #468 → [TEST]. |
| eMMC | **mmc-utils** | — | |
| UFS | **ufs-utils** via `/dev/bsg/ufs-bsg*` | — | Deferred to phase 2 (§15). |
| Overwrite | **nwipe 0.43** `--autonuke --nogui --method=prng --verify=last <one by-id path>` | Python writer | nwipe's PDF kept as a supplementary file, not the certificate. |

## 6. Method decision table

Every row: re-read the capability bit right before issuing, capture the device's status/log after
**each** operation (a second sanitize overwrites the log), take ETAs from the drive's own estimates
(NVMe ETBE/ETCE/ETO, ATA time fields), never claim more than the table.

| Media | Order | Level if command succeeds **and** §7 passes |
|---|---|---|
| **NVMe** | Sanitize: crypto erase **then** block erase if both supported; else block; else crypto; else overwrite. Set `--preq` if supported; `--emvs` if supported (§7). AUSE=0. | **Purge** |
| | Format NVM SES=2/1 — only after checking FNA bits (bit 0: format applies to all namespaces; bit 2: crypto erase supported), NSID=all, `--lbaf` pinned to the current format | **Clear** |
| | Overwrite every namespace → **verify** → optional discard | Clear |
| **SATA SSD** | ATA Sanitize: crypto scramble then block erase if both; else block; else crypto; else **Sanitize Overwrite** | **Purge** |
| | Enhanced Security Erase | Purge **only** if model+fw approved (§8); else Clear |
| | Normal Security Erase / host overwrite | Clear |
| **SATA HDD** | ATA Sanitize Overwrite (or Crypto on SED HDDs) → Enhanced Security Erase | Purge |
| | Normal Security Erase / host overwrite | Clear |
| **SAS** | SCSI Sanitize crypto → block → overwrite | Purge |
| | FORMAT UNIT + Security Initialize (rarely supported) | Purge |
| | Plain FORMAT UNIT / Write Same | not counted on its own; host overwrite + verify | Clear |
| **Opal / Opalite / Ruby / Enterprise SED** | PSID revert (operator enters PSID, §12.4), **then always** the interface Sanitize (or overwrite if none) | Purge if the Sanitize qualifies; PSID + overwrite only → Clear |
| **Pyrite** | TCG revert is not sanitization; use interface commands. Record feature 0x0404 if present. | — |
| **eMMC** | Full-range ERASE/discard → `mmc sanitize`. Boot0/1 opt-in via `force_ro`. Never `bootpart enable`, never RPMB. | **Clear** (Dell/IEEE) |
| **UFS** (phase 2) | UNMAP every LU → set fPurgeEnable → poll bPurgeStatus (clears on first read: log it); runtime PM off | Purge [TEST] |
| **External / bridged / SD (if added)** | Overwrite + verify | Clear |
| TRIM / UNMAP / Deallocate alone | never sanitization | — |

Rules:
- **Pending or failed sanitize at boot**: read the sanitize log / SANITIZE STATUS before planning. In
  progress → wait and report. Failed (AUSE=0 means the drive stays restricted) → re-run sanitize. If no
  sanitize can succeed, the drive can't even be overwritten → **FAIL**, with the reason on screen.
- **Sanitize Frozen bit** (some BIOSes send SANITIZE FREEZE LOCK): read it before planning; if set, treat
  like security-frozen (§9.5).
- **No-Deallocate**: off by default; record SSTAT either way.
- **Security Erase password safety**:
  1. Restore max LBA **before** setting a password (max-address changes abort while security is enabled).
  2. Use one fixed, documented WipeKey user password.
  3. Journal "password set on <identity>" to CERTS with fsync **before** SET PASSWORD.
  4. After success, confirm a fresh identify shows security "not enabled".
  5. On any failure: `security-disable` with the known password.
  6. Never over a USB bridge.
  7. At pre-flight, a drive locked with *our* password (journal or one attempt with the known password)
     is unlocked and continued, never reported as FAIL. One attempt only, to protect the 5-try counter.
- **Multi-namespace / unallocated NVMe** (tnvmcap vs namespace sizes, inactive namespaces): Sanitize covers
  all namespaces, caches, CMB. Boot partitions and RPMB are **not** covered → certificate records
  `boot_partitions: present/absent, not sanitized` (no user data expected).
- **Crypto erase with no physical follow-up available** (e.g. NVMe with crypto only): Purge per NIST r2
  §3.2 with the §3.2.5 fields filled ("vendor-asserted" where unknown).
- **Fallback chain**: next Purge step, then Clear. Every attempt is in `attempts[]`.

### 6.1 Results and what they mean

The tool always aims for Purge and falls back to Clear. It reports; it doesn't decide disposition.

| Result | Meaning |
|---|---|
| **PURGE** | A Purge-level firmware command completed per the drive's own status **and** §7 passed. |
| **CLEAR** | Purge wasn't possible (reason stated); the drive was Cleared (verified overwrite or Clear-level command). Fine for donors who accept Clear. |
| **FAIL** | The drive could not be verifiably sanitized (locked, verify failed, unreadable, sanitize failed). Data may remain. The screen says so plainly and suggests next steps: BIOS wipe (§10), PSID, retry, or destruction. |
| *INCOMPLETE* | Interrupted job (§12.3); not a final result. Re-run it. |

- The plan screen shows **before arming** which drives will only reach Clear (and why) or will FAIL,
  so the operator can try fixes first (BIOS wipe, PSID, AHCI switch, direct connection).
- `log.csv` has `result` and `reason` columns, so filtering "everything that's only Clear" is one click.
- The certificate has an optional, operator-entered **disposition note** (e.g. "donate — recipient
  accepts Clear", "recycle", "destroy"). The tool never sets it.
- No auto power-off unless every drive finished; the end screen keeps the per-drive results up until
  the operator acknowledges them.
- eMMC is Clear at best, so eMMC machines will always show CLEAR.
- **BitLocker does not make a drive Purge.** An SSD keeps old copies of data in spare blocks the host
  can't reach, including plaintext written before encryption started and the "clear key" BitLocker
  stores during setup and every time it is suspended for an update. Record `bitlocker_detected` on the
  certificate as defence in depth; the level is unaffected.
- Procurement: buy SSDs listing NVMe/ATA **Sanitize**; `approved_models.json` becomes the buy list.

## 7. Verification

**Method: before/after comparison**, independent of what pattern the drive returns:
1. **Before** erasing: pick the sample set (first + last 1 GiB, plus ≥10 % of capacity in random 1 MiB
   chunks, seed recorded). Hash each sampled chunk. Write a unique marker into a set of sampled sectors
   (marker = random tag + LBA) and re-hash.
2. **After**: re-read the sample set. **Pass** only if:
   - no sampled chunk matches its "before" hash,
   - no marker found, no partition table or filesystem signature (`wipefs -n`, `blkid -p`, GPT/MBR magic
     at LBA 0/1/last),
   - the device's own status reports the operation completed successfully,
   - readable coverage ≥ 95 % of sampled bytes.
   Record the observed pattern (zeros / 0xFF / random / vendor / read errors) and NVMe DLFEAT.
3. **Host overwrite**: full read-back; every sector must match the regenerated PRNG stream
   (nwipe `--verify=last`). Discard, if any, only after verification.
4. **NVMe Media Verification (TP4152)**: if SANICAP reports it, run sanitize with `--emvs`, read the media
   in media-verification state, then exit (sanact 5). Record `media_verification: used`. This is the
   only check that reads past the FTL.
5. **Low coverage** (read errors after erase): run EMVS if available, else an overwrite pass + full
   re-read. If that passes, the result stands (PURGE if the firmware Purge completed). If the drive
   still can't be read back, the result is FAIL: we never certify what we couldn't check.
6. Re-read native max vs current max right before verifying (some BIOSes reinstate HPA).
7. **Any failed verify after a firmware erase → FAIL** (untrusted firmware; the screen recommends not
   reusing that drive).
8. Every certificate carries the sentence: *"Verification reads through the drive controller; physical
   media was not observed"* unless EMVS was used.

## 8. Model qualification (`qualify/`)

- Same method as v1: 100 % marker fill + 20 % random rewrites → firmware erase → full read for markers.
- What it proves: the firmware's erase isn't broken in ways the host can see. It **can't** see spare NAND
  either, so it adds the same kind of assurance as §7, not more.
- What it gates: **Enhanced Security Erase on SSDs**. ESE is only defined for "user data areas", while
  ATA Sanitize is defined over all physical storage, so ESE needs extra evidence: approval requires
  the qualification pass **and** vendor documentation that ESE does block or crypto erase of all NAND.
- Unknown fleet models: every run appends model + firmware + what worked to `seen_models` in the
  journal; qualification is run on a sample drive the first time a model shows up. `approved_models.json`
  is signed with an off-stick admin key; unsigned/tampered → ignored.

## 9. Pre-flight checks (priority order)

All of these run **before** any job starts.

1. **Hidden drives**: RST "RAID On" (dmesg `Found N remapped NVMe devices`, Intel class 0104 with no
   NVMe) → "BIOS → AHCI (disable Optane first)". Hardware RAID (MegaRAID/PERC) → "HBA/IT mode". Drive
   count mismatch with the operator's count (§3.4) → block.
2. **Pending/failed sanitize** (§6).
3. **SED state** from Level 0 Discovery: Locking feature **0x0002** (locked?) and Block SID **0x0402**.
   Locked → plan PSID revert. Block SID blocks the SID authority; whether it blocks PSID is [TEST], so
   only send the operator to the BIOS if a PSID attempt is refused. No PSID label → FAIL.
4. **ATA password-locked**: try our own known password once (§6). Otherwise only an operator-entered
   user/master password (no guessing; the master revision code doesn't reveal the password). Else
   BIOS wipe path (§10) or FAIL.
5. **Frozen** (security frozen or Sanitize Frozen):
   - Try ATA Sanitize first if *it* isn't frozen.
   - Else, if `/sys/power/mem_sleep` lists `deep`: **sync + unmount CERTS**, `rtcwake -m mem -s 5`
     once, then redo detection and stick ID from scratch.
   - S0ix-only laptops: [TEST]; expect no help → desktop: hot-plug the SATA cable; laptop: BIOS wipe.
   - Only before any job; never while anything is running.
6. **HPA/DCO/AMAC**: restore to the native max **the drive reports**, via openSeaChest, direct-attached
   SATA only. Never a computed value; never DCO freeze. If a power cycle is needed, do it now.
7. **No Purge method** → show "will reach Clear only" (with reason) before arming.
8. **Multi-namespace / unallocated NVMe** → Sanitize only.
9. **Components**: Optane H10/H20 = two NVMe controllers (both targets); Optane cache modules; eMMC
   boot partitions.
10. **Power**: require AC; inhibit lid/sleep; **poll AC during jobs** (overwrite: pause on AC loss;
    sanitize: can't pause → warn loudly).
11. **Long jobs**: SMR detection (sequential overwrite only), ETA > 24 h warning, NVMe temperature.
12. **Clock** (§11.3).
13. **CERTS health**: `fsck.vfat` at boot, free space ≥ worst case for this session, else refuse to arm.
14. **Unsupported platform**: Apple DMI → "Erase All Content and Settings"; Chromebook; ARM won't boot.

## 10. BIOS built-in wipe path

For frozen / password-locked internal drives that pre-flight can't resolve: Dell Data Wipe, HP Secure
Erase, Lenovo ThinkShield Secure Wipe (run before the BIOS freezes the drive).
1. Show the vendor's BIOS menu path (OPERATOR_GUIDE table).
2. Reboot into WipeKey **verify & certify** mode: restore native max, then full §7 after-checks.
3. **Purge only if the drive's own persistent record shows a completed sanitize** (NVMe sanitize log,
   ATA SANITIZE STATUS). Operator attestation alone caps the result at Clear (a drive can be blank for
   other reasons). ESE-based BIOS wipes leave no persistent record → Clear unless the model is approved.

## 11. Certificates and records

### 11.1 Files

- `reports/YYYY-MM-DD/<cert_id>.json` (canonical, signed) and `.pdf`. Named by **cert_id** (UUID),
  created with O_EXCL, never overwritten. Serials live inside the JSON only (they can contain `/ : * ?`).
- A re-run issues a new certificate with `supersedes: <old cert_id>`.
- **Write order**: pending record (at drive start) → JSON + fsync file + fsync directory → CSV row + fsync.
  The JSON chain is the source of truth; `log.csv` can be regenerated from it. CSV: quote every field,
  prefix cells starting with `= + - @` (Excel safety). Staff copy, never edit, and import with
  `verify-cert.py`.
- One serialized writer process for CERTS (parallel drives never race).
- Write failure (full, stick pulled, I/O error): retry, keep the record in RAM, block "done", offer
  re-plug; if it still fails → on-screen `UNCERTIFIED — re-run verify & certify`.
- Show "safe to power off" only after sync + unmount.

### 11.2 Host record (per session)

`hosts/<host_record_id>.json`: asset tag, DMI, operator, drive count the operator entered, drives
detected, each drive's cert_id and level, BIOS changes made (§3.5), and `host_result` = the weakest result of any drive (PURGE / CLEAR / FAIL).
Signed and chained like certificates. Also written when **zero** drives are found. This is the record
to check before a machine leaves: it shows the weakest result on that machine.

### 11.3 Identity and time hygiene

- Placeholder serial list (treated as missing): `To Be Filled By O.E.M.`, `Default string`,
  `System Serial Number`, `0`, `123456789`, `Not Specified`, blank, all-same-character.
- Clock: keep `last_issued_utc` on CERTS. If the RTC reads earlier than that, or implausibly far ahead,
  show it and make the operator confirm or enter the time. Record `time_source: rtc|operator|ntp` and
  the raw RTC value. Windows machines often keep the RTC in local time; the operator check catches it.

### 11.4 Signing key and tamper evidence

- One Ed25519 key per stick, generated by `make-stick.sh`, stored **encrypted under an operator PIN**
  entered at boot (FAT32 has no permissions, and every PC the stick is plugged into can read it).
  Signing via `openssl pkeyutl -sign -rawin` (needs `LIBOPENSSL_BIN`) or a pure-Python RFC 8032
  implementation (avoids temp files holding key material).
- Off-stick **key registry** (stick ID, fingerprint, issued, revoked) + a revocation procedure for lost sticks.
- Verification policy baked into the image; `approved_models.json` signed by
  an off-stick admin key; every certificate records the hashes of the config and model list it used.
- Hash chain per stick (`prev_record_sha256`), keyed by stick ID.
- `wipekey_build_id` (git sha baked into the rootfs) instead of `image_sha256` (the ISO isn't readable at
  runtime); publish ISO hash per build id.
- Honest limit (DECISIONS.md): the signature shows the record is unchanged since a stick holding that
  key issued it. Anyone who has the stick **and** the PIN can still forge one.

### 11.5 Content

Top of PDF, large: result (`PURGE` / `CLEAR` / `FAIL` / `INCOMPLETE`),
"NIST SP 800-88 Rev. 2 · IEEE 2883-2022", technique in plain English, **verification coverage %**,
reason if below Purge, the controller-read sentence (§7.8).

Fields:
- **Certificate**: cert_id, supersedes, issued_utc, time_source, raw_rtc, wipekey_build_id,
  tool_versions, config_sha256, models_sha256.
- **Org/operator**: org name/address/contact, operator name/title, location; one operator signature line.
- **Host**: make, model, serial, UUID (DMI), asset_tag, host_record_id.
- **Drive**: manufacturer, model, serial, firmware, WWN/EUI-64/NGUID, interface, transport, media type,
  capacity, native/user max LBA, HPA/DCO/AMAC before/after, sed_type, namespaces, boot partitions,
  bitlocker_detected, SMART before/after (raw), operational/damaged, model_qualified.
- **Policy**: target PURGE, achieved level, reason, standard_refs, verification_policy.
- **Operation**: attempts[] {technique, command line, start/end, exit code, raw device status/log, result},
  AUSE/preq/emvs/no-dealloc flags used, passes and pattern for overwrite.
- **Crypto erase** (when used): all 10 NIST r2 §3.2.5 items, "unknown/vendor-asserted" where unknown,
  `fips_140_status`.
- **Assurance**: method, sample seed, coverage %, observed pattern, read errors, DLFEAT, media
  verification used, result; validation accept/reject (defaults to the verify result; reject turns
  the result into FAIL).
- **Disposition note**: optional, operator-entered; never set by the tool.
- **Integrity**: record_sha256, signature, key fingerprint, prev_record_sha256, session_log_sha256.

PDF: our own pure-Python writer (standard fonts are WinAnsi/Latin only, so normalize operator names;
logo normalized by `make-stick.sh` to non-interlaced RGB PNG). nwipe's PDF attached for overwrite runs.

## 12. Operator UX and job control

### 12.1 Flow
boot → enter PIN → stick + platform check → pre-flight (§9) → inventory table (model, serial, size,
interface, planned technique, **expected level**, reason) → *inventory saved* → asset tag + drive count +
PSIDs (§12.4) → confirm → jobs → per-drive result banners → host result → BIOS-changes checklist →
results acknowledged → "safe to power off".

### 12.2 Concurrency
Drives run **in parallel** (one worker per drive), CERTS writes go through one writer, the TUI is a
separate view. Firmware sanitize can't be aborted: the abort key stops overwrite jobs only and says so.

### 12.3 Journal and resume
`journal/<session>.json` on CERTS holds per-drive state (planned → started → step N → verifying → done),
fsynced on each change. tty1 respawns the app; on start it checks the journal:
- unfinished overwrite → restart that drive from zero,
- unfinished sanitize → wait for the drive to finish (it resumes after power loss), then read the log,
- anything else → explicit `INCOMPLETE` certificate. A drive never silently looks "clean".

### 12.4 PSID
Collected **during planning, before arming**: power off, read the label (or scan its 2D code with a USB
barcode scanner), reinstall, reboot. Show the remaining attempts; stop after 2 wrong tries until a power
cycle. Masked in logs.

### 12.5 Manual entry (phase 2)
Record devices handled elsewhere (Mac Erase All Content and Settings, phone reset, BIOS wipe, destruction
vendor certificate) in the same records, marked `attested, not verified by WipeKey`.

## 13. Safety rules (non-negotiable)

- No positive stick ID (§3.3) → can't arm. Externals excluded by ancestry.
- `runner.destructive()` is the only path to destructive commands. It requires `armed=True`, an explicit
  by-id target in the frozen target set, identity re-checked at call time, and exactly one device per call.
- `--dry-run` prints the plan and every command; default ON in dev builds.
- Never claim PURGE unless: a Purge-level command completed per the device's own status **and** §7
  passed **and** (SSD ESE) the model is approved.
- Logs and journals are never deleted by the program.
- No root shell, network or ShredOS scripts in release builds.
- `make-stick.sh` is itself a disk-wiping script on a staff PC: USB targets only, shows model/serial/size,
  typed confirmation, refuses disks with mounted partitions, refuses a stick whose CERTS holds
  unexported reports.

## 14. Testing

- **Unit**: parsers from captured fixtures (`hdparm -I`, openSeaChest `--showEraseSupport`, `nvme id-ctrl
  -o json` 2.15 and 3.x, sanitize log, `sedutil-cli --scan`, `mmc extcsd read`, lsblk/sysfs trees), plan
  selection for every §6 row, every §9 check, schema, signature, chain, CSV escaping.
- **Safety fixtures**: two WipeKey sticks; a cloned stick ID on an internal disk; external USB SSD with
  removable=0; Thunderbolt NVMe; SD card reader; nvme0n1/mmcblk0 name confusion; multipath SAS; two drives
  with blank serials; md/LVM members; device renamed mid-job.
- **Mock end-to-end**: runner replays fixtures; assert attempts[], levels, journal, resume.
- **Fault injection**: power pulled during Security Erase, sanitize and overwrite; stick pulled mid-write;
  CERTS full/dirty; RTC set to 2009 and to local time; app crash mid-job.
- **QEMU (limits known)**: QEMU has **no** NVMe Sanitize, no ATA Security Erase/Sanitize, no TCG Opal. It
  covers Ventoy BIOS/UEFI/Secure Boot boot, detection, stick ID, overwrite + verify, Format NVM, CERTS,
  journal/resume. All Purge paths are tested on hardware and with fixtures only.
- **Hardware matrix**: SATA HDD, SMR HDD, SATA SSD (name brand), NVMe (name brand + one with EMVS if
  findable), a sample of each cheap SSD model, Opal SSD (PSID, incl. inactive Locking SP), Pyrite, eMMC
  laptop, Dell RAID On, S3 and S0ix-only freezing laptops, VMD laptop, Optane H10, Secured-core laptop,
  Latitude 7400-class UEFI machine, external drive left plugged in. Seed files → wipe → PhotoRec/TestDisk
  recover nothing.
- **[TEST] list**: VTOY ACPI table in BIOS+UEFI and impact on the other ISOs; menupwd/alias/tip by
  directory; Ventoy upgrade keeps Part3; grub2 mode (Ventoy's init runs first and may create a dm device;
  normal mode is the supported path); nwipe `--nogui` progress; S0ix unfreeze; NVMe sanitize through VMD;
  RTL9210/JMS583 passthrough; sedutil NVMe PSID (#468); Block SID vs PSID; PSID revert on inactive
  Locking SP; UFS Purge.

## 15. Milestones

**Phase 1**

0. **M0 Foundations (riskiest first)**:
   - Docker build container on the Mac (amd64 under Rosetta) + QEMU harness (BIOS + UEFI, serial smoke test).
   - Patch workflow on the submodule; trimmed `wipekey_defconfig`; measure bzImage and minimum RAM; boot
     on a Latitude 7400-class UEFI machine.
   - Ventoy stick via `make-stick.sh`: BIOS + UEFI + Secure Boot (MOK); VTOY ACPI table test; Part3
     survives a Ventoy upgrade (loop device).
   - On the built image: `nvme id-ctrl -o json`, `sedutil-cli --scan`, `openSeaChest_Erase --version`,
     `nwipe --autonuke --nogui` on a scratch disk.
   - Stick ID + CERTS write; the mountinfo acceptance test.
   - *Accept*: boots on 3 machines; nothing mounted rw except CERTS; all tool smoke tests pass.
1. **M1 Read-only inventory — run on the real fleet early.** Detection, classification, identity,
   capabilities, pre-flight, planned technique + expected level, JSON inventory, fixtures captured from
   every drive seen. No destructive code compiled in.
   *Accept*: correct on 5 machines incl. a RAID-On Dell. **Go/no-go**: the share of fleet drives that can
   reach Purge vs. only Clear decides how much M3's effort pays off.
2. **M2 Clear path + records**: nwipe overwrite, full verify, signed JSON/PDF/CSV, host record, chain,
   journal/resume, PIN-encrypted key, `verify-cert.py`.
   *Accept*: PhotoRec recovers nothing; fault-injection tests pass.
3. **M3 Firmware Purge**: NVMe/SATA/SAS sanitize (incl. EMVS), Security Erase with password safety,
   unfreeze, HPA/DCO/AMAC, pending/failed sanitize, PSID revert, before/after verify.
   *Accept*: hardware matrix passes; power-pull tests never leave a drive locked by us.

**Phase 2**

4. **M4**: eMMC, qualification tool + signed approved list, BIOS verify & certify mode, manual-entry screen.
5. **M5 Release**: OPERATOR_GUIDE (Secure Boot, BIOS paths, restore checklist, what each result means),
   `make legal-info` bundle, ISO hashes, pilot alongside Parted Magic on one batch.
6. **Later**: UFS, server upload, ADISA product certification.

## 16. Out of scope

Apple T2/Apple Silicon, Windows-on-ARM (Snapdragon X), phones/tablets, Chromebooks without dev mode
(all → native reset + manual entry). Own Secure Boot signing, PXE, fleet dashboard.

## 17. Licensing

- ShredOS/nwipe/hdparm/Ventoy are GPL (Ventoy GPL-3), sedutil GPL-3, openSeaChest MPL-2.0, linux-firmware
  per-blob licenses.
- **Drop ffmpeg** (stock `FFMPEG_NONFREE` makes the image unredistributable).
- **Internal use only** (owner decision): images and sticks stay inside the org, so the GPL source-offer
  obligations (which apply on distribution) aren't triggered. Still keep the `make legal-info` output
  for each release build, in case that ever changes.
- The Python orchestrator calls GPL tools as separate processes, so it isn't a derived work (DECISIONS.md).
- Don't use or reverse-engineer commercial wipe-stick software. No leaked controller "MPTools".

## 18. Answered questions

1. For the nonprofit's refurb fleet; single operator signature, no second-person sign-off.
2. Fresh Ventoy install is fine → `make-stick.sh` owns the layout.
3. Cheap SSD models unknown and varied → learn as we go (§8), M1 inventory on the fleet.
4. Certificates on the stick only for now; server upload later.
5. Aim for Purge; some donors accept Clear. Tool reports PURGE / CLEAR / FAIL and never forces a
   disposition (§6.1).
6. The org installs its own SSDs; BitLocker usually on. It does **not** change the level (§6.1).

## 19. Open questions

None blocking M0. Answered since v3: build on the Mac in Docker, Windows PC as fallback (§3.2); images and
sticks stay internal (§17).

## 20. Audit changelog (v2 → v3)

v3.1 (owner decision): no forced destruction. Results are PURGE / CLEAR / FAIL; the tool aims for Purge,
falls back to Clear, and leaves disposition to the org (optional note on the certificate). Removed
`required_level`, `needs_destruction`, destroy-bin acknowledgements, `reconcile.py`, and the host-record
donation gate (host record now shows the weakest result). Low-coverage verification resolves to a real
result (re-check by overwrite, else FAIL) instead of "PURGE — UNVERIFIED".

v3:

Standards: BitLocker route removed as Purge; verification redesigned to before/after + EMVS; UFS needs
UNMAP before Purge; SATA SSD gains Sanitize Overwrite; Format checks FNA bits and pins LBA format;
overwrite → verify → discard order; boot partitions/RPMB recorded as not covered; Locking 0x0002 vs
Block SID 0x0402 corrected; master-password guess removed; hdparm has no AMAC; NIST §3.1.3 cited.
Safety: stock ShredOS scripts removed; exactly-one stick rule + ACPI boot ID; internal/external by
ancestry; strong identity re-checked before every command; multipath, md/LVM, holders; known Security
Erase password + journal so power loss can't make us destroy a good drive; cert_id filenames, no
overwrite; host record + drive-count check; clock checks; CERTS write failures; PIN-encrypted per-stick
key + registry; signed model list; serialized writer + CSV escaping; journal/resume/INCOMPLETE; destroy-bin
procedure; PSID before arming; AC polling; BIOS-changes checklist; make-stick.sh guardrails.
Build: in-tree packages enabled, bumps as patches; ShredOS build quirks; json-c, python curses/zlib,
openssl bin, wipefs; nvme-cli stays 2.15; trim image (and drop non-free ffmpeg); kernel fragment
reduced to what's missing; all five boot configs; own inittab, no network; nwipe headless via one
explicit device; Linux build host; QEMU limits; M0 expanded, M1 as go/no-go, UFS deferred.

## References

- NIST SP 800-88 Rev. 2 — https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf ·
  FAQ — https://csrc.nist.gov/files/pubs/sp/800/88/r2/final/docs/sp800-88r2-faq.pdf
- IEEE 2883-2022 — https://standards.ieee.org/ieee/2883/10277/ · 2883.1 — https://standards.ieee.org/ieee/2883.1/11015/
- SNIA IEEE 2883 overview — https://www.snia.org/sites/default/files/Security-Summit/2022/SNIA-SSS22-Hatfield-IEEE-2883-Standard.pdf
- SNIA CMSS24 (TP4152 media verification) — https://www.snia.org/sites/default/files/SSSI/CMSS24/CMSS24-Suhler-Storage-Sanitization-Recent-Evolution.pdf
- openSeaChest sanitizing wiki — https://github.com/Seagate/openSeaChest/wiki/Sanitizing-Storage-Devices
- Dell Data Wipe levels — https://www.dell.com/support/kbdoc/en-us/000186133
- nvme-sanitize(1) — https://man.archlinux.org/man/nvme-sanitize.1.en.txt · nvme-cli NEWS — https://github.com/linux-nvme/nvme-cli/blob/master/NEWS.md
- ShredOS — https://github.com/PartialVolume/shredos.x86_64 (issues #350, #355, #517) · nwipe — https://github.com/martijnvanbrummelen/nwipe
- sedutil — https://github.com/Drive-Trust-Alliance/sedutil · TCG Pyrite 2.01 — https://trustedcomputinggroup.org/wp-content/uploads/TCG_Storage-Pyrite_SSC_v2p01_r1p04_pubrev.pdf
- Ventoy layout — https://www.ventoy.net/en/doc_disk_layout.html · Secure Boot — https://www.ventoy.net/en/doc_secure.html ·
  password — https://www.ventoy.net/en/plugin_password.html · control — https://www.ventoy.net/en/plugin_control.html
- Microsoft BitLocker — https://learn.microsoft.com/en-us/windows/security/operating-system-security/data-protection/bitlocker/
- Microsoft 2011 CA expiry — https://support.microsoft.com/help/5062710
- hdparm AMAC request — https://sourceforge.net/p/hdparm/support-requests/4 · openSeaChest #114 — https://github.com/Seagate/openSeaChest/issues/114
- Wei et al. FAST '11 — https://static.usenix.org/event/fast11/tech/full_papers/Wei.pdf
- Meijer & van Gastel 2019 — https://www.ieee-security.org/TC/SP2019/papers/310.pdf
