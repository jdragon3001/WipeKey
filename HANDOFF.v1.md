# HANDOFF: WipeKey — bootable USB data-sanitization stick

> For Claude Code. Read this whole file before writing code. Save it as `HANDOFF.md` at the repo root
> (or rename to `CLAUDE.md`). Background research: the "Building Our Own DIY Data Wipe USB" doc.

## 1. What we are building

A bootable USB stick for a nonprofit that refurbishes and donates computers. Staff plug it in, boot,
and every internal drive is sanitized with the **strongest method that drive actually supports**,
verified, and documented with a per-drive certificate. It replaces commercial sticks (commercial wipe sticks).

Target standard: **NIST SP 800-88 Rev. 2 (Sept 2025)**, which defers technique choice to
**IEEE 2883-2022**. Certificates must cite both. Do not cite Rev. 1 (withdrawn).

### Hard truths the code must respect

1. **Purge on flash requires the drive's own firmware** (Sanitize / Security Erase / crypto erase).
   Host overwrites reach only user-addressable LBAs, never over-provisioned or spared blocks, so
   any overwrite-only result is **Clear**, never Purge. Never label it otherwise.
2. Our fleet includes **cheap no-name SSDs**. Some lack firmware erase; some implement it wrongly
   (UCSD FAST '11: only 4 of 12 SSDs fully erased with the standard command). So: never trust a
   status code alone; verify; and keep an approved-models list (section 7).
3. If a drive cannot be verifiably Purged, the output is **CLEAR ONLY — DESTROY IF PURGE REQUIRED**.
   Honest labeling matters more than a green screen.

## 2. Base platform

- **ShredOS** (https://github.com/PartialVolume/shredos.x86_64): Buildroot Linux, ~260 MiB image,
  boots BIOS + UEFI, ships `nwipe`, `hdparm`, `nvme-cli`, `sg3_utils`, `smartmontools`.
- Use the **partition-plus / .img** variant so the stick has a writable partition for reports + config.
- **Add packages** via the Buildroot tree: `sedutil` (sedutil-cli), `openSeaChest`, `mmc-utils`,
  `util-linux` (`blkdiscard`, `rtcwake`), `python3` (stdlib only — no pip at runtime).
- Hook our program in through ShredOS's `shredos_pre_wipe` / launcher mechanism, or replace
  `/usr/bin/nwipe_launcher` in the fs overlay. Inspect the ShredOS tree first and pick the
  least invasive option; document the choice in `docs/DECISIONS.md`.
- Secure Boot: assume **disabled** (ShredOS does not document Secure Boot support). Show a clear
  message if boot fails; don't attempt shim signing in v1.

## 3. Repo layout (proposed — adjust if ShredOS's structure demands)

```
wipekey/
  HANDOFF.md
  docs/DECISIONS.md            # choices made + why
  docs/OPERATOR_GUIDE.md       # 1-page staff procedure (plain English)
  orchestrator/                # Python 3, stdlib only
    wipekey/
      main.py                  # entry point, TUI flow
      runner.py                # ALL subprocess calls go through here (mockable, logged)
      detect.py                # enumerate drives, exclude boot stick
      capabilities.py          # parse hdparm / nvme / sedutil / mmc output into a Capability object
      plan.py                  # pick method per drive (the decision table, section 5)
      methods/                 # one module per technique: nvme_sanitize, ata_sanitize,
                               #   ata_secure_erase, scsi_sanitize, opal_psid, mmc_sanitize, overwrite
      unfreeze.py
      hidden_areas.py          # HPA / DCO detect + remove
      verify.py
      report.py                # JSON + CSV + PDF certificate
      config.py                # reads /config/wipekey.json on the stick
    tests/
      fixtures/                # captured real tool output per drive model (text files)
      test_capabilities.py
      test_plan.py
      test_end_to_end_mock.py
  qualify/                     # model qualification tool (section 7)
  config/
    wipekey.json               # defaults: autonuke, operator prompt, upload target
    approved_models.json       # model+firmware -> qualified method + date + result
  buildroot/                   # external tree / overlay / package defs for ShredOS
  scripts/
    build.sh                   # produce wipekey.img + SHA256
    qemu-test.sh               # boot image in QEMU with emulated SATA + NVMe disks
```

Language: Python 3 stdlib. Keep every external command in `runner.py` so tests can replay
fixture output and the log records exact command lines + exit codes + stdout/stderr.

## 4. Per-drive pipeline

1. **Detect** all block devices (`lsblk -J -O`). Exclude: the boot stick (device backing the live
   root / the partition holding `/config`), loop, ram, zram, optical. Removable USB disks are
   excluded unless `config.include_usb=true`.
2. **Identify**: model, serial, firmware rev, interface (SATA/SAS/NVMe/eMMC/USB-bridge), capacity,
   rotational flag, SMART health (`smartctl -a -j`).
3. **Capabilities** (parse, never guess):
   - SATA: `hdparm -I /dev/sdX` → Security feature set (supported / enabled / locked / **frozen** /
     enhanced erase supported, erase time estimates) and Sanitize feature set (crypto / block / overwrite).
   - NVMe: `nvme id-ctrl /dev/nvmeX -o json` → `sanicap` bits (crypto / block / overwrite),
     `fna` (format attributes: crypto erase supported), `oacs`. Note nvme-cli **3.x renamed/moved
     commands** (3.0 shipped Sept 2026); detect version and support both 2.x and 3.x syntax.
   - SAS/SCSI: `sg_opcodes` / `sg_sanitize` support checks; `openSeaChest_Erase -d /dev/sgN --showEraseSupport`
     is a good cross-check for any interface.
   - Opal SED: `sedutil-cli --scan` (SATA needs kernel param `libata.allow_tpm=1`).
   - eMMC: `mmc extcsd read /dev/mmcblk0` → sanitize support.
4. **Unfreeze** if SATA security is frozen: `rtcwake -m mem -s 5`, re-read `hdparm -I`. If still
   frozen, tell the operator to hot-plug the drive or use another machine; don't loop.
5. **Hidden areas**: `hdparm -N` (HPA) and `hdparm --dco-identify` (DCO). If present, restore native
   max (`hdparm -N p<native>` / `--dco-restore`) before erasing; record before/after in the report.
   nwipe detects HPA/DCO but does not remove them — we must.
6. **Plan** the method (section 5) and show it on screen.
7. **Execute** and poll to completion (`nvme sanitize-log`, `hdparm --sanitize-status`). Handle power
   loss / timeouts: a sanitize in progress resumes after power cycle on most drives — detect and report.
8. **Fallback**: if the chosen Purge method is unsupported or errors, try the next one down; if none
   remain, do overwrite (Clear).
9. **Verify** (section 6).
10. **Report** (section 8) and show a large PASS / CLEAR-ONLY / FAIL line per drive. Optionally upload.
11. Power off when all drives finish (configurable).

## 5. Method decision table (strongest first)

Before running any command, re-check the drive reports support for it. Verify exact flags against
the installed tool's `--help` / man page — **do not trust these lines blindly**.

| Media | Order to try | Command sketch | NIST level |
|---|---|---|---|
| NVMe | 1. Sanitize crypto erase 2. Sanitize block erase 3. Sanitize overwrite | `nvme sanitize /dev/nvmeX --sanact=4` / `=2` / `=3` | Purge |
| NVMe | 4. Format NVM, SES=2 (crypto) or 1 (user data) | `nvme format /dev/nvmeXnY --ses=2` | **Clear** (per Seagate matrix) |
| SATA SSD | 1. Sanitize crypto scramble 2. Sanitize block erase | `hdparm --yes-i-know-what-i-am-doing --sanitize-crypto-scramble` / `--sanitize-block-erase` | Purge |
| SATA SSD | 3. Enhanced Security Erase | set temp pw → `hdparm --user-master u --security-erase-enhanced <pw>` | Purge only if model is on approved list; else Clear |
| SATA HDD | 1. Sanitize overwrite 2. Enhanced Security Erase | `hdparm --sanitize-overwrite ...` / `--security-erase-enhanced` | Purge |
| SAS/SCSI | Sanitize crypto → block → overwrite | `sg_sanitize --crypto|--block|--overwrite` | Purge |
| Opal SED | TCG Revert with PSID (operator types PSID from label) | `sedutil-cli --yesIreallywanttoERASEALLmydatausingthePSID <PSID> <dev>` | Purge |
| eMMC | Sanitize | `mmc sanitize /dev/mmcblkX` | Clear (Dell/IEEE treat eMMC as Clear) |
| Anything left | 2 full random passes (nwipe PRNG, AES-CTR) + `blkdiscard` + verify | nwipe CLI | Clear |

Rules:
- **Security Erase password safety**: always clear the temporary password on failure
  (`--security-disable`), and log it, so a failed run never leaves a locked drive.
- **USB-bridged drives**: many bridges block ATA/NVMe passthrough. Detect, warn, and fall back to Clear;
  tell operator to connect the drive directly.
- **RAID / Intel RST / VMD**: drives may be hidden. Detect and show "set storage mode to AHCI / disable VMD".
- **Approved list wins**: if `approved_models.json` has a qualified method for this model+firmware,
  use it; if it marks the model `clear_only`, skip firmware erase claims and label Clear.

## 6. Verification

- Always do a post-erase read check. Full read by default; `config.verify="sample"` allows ≥10%
  random sampling + first/last 1 GiB.
- Expected results: block erase → all 0x00 or all 0xFF; crypto erase → high-entropy data, no readable
  structure; overwrite → exactly the written pattern (nwipe verify) or zeros after final zero pass.
- **Fail conditions**: any recognizable partition table, filesystem signature (`blkid -p` / `wipefs -n`),
  or long runs of the qualification marker. FAIL means: label FAIL, recommend destruction.
- Record verification method + coverage % in the certificate.

## 7. Model qualification tool (`qualify/`)

Our cheap SSDs are bought in bulk, so qualify each **model + firmware** once:
1. Write a unique marker pattern (random 16-byte tag + sequence number per 4 KiB) across 100% of LBAs,
   then write an extra 20% of capacity again (overwrite random regions) so spare blocks hold marker data.
2. Run the planned firmware erase.
3. Full read back; count marker hits.
4. Zero hits → add to `approved_models.json` with method, date, operator, tool versions. Any hits →
   mark `clear_only`.
Caveat to print in the tool and docs: this catches broken firmware but can't see hidden blocks;
only chip-off reading proves Purge.

## 8. Reports / certificate

Per drive, written to the stick's writable partition under `/reports/YYYY-MM-DD/`:
- `<serial>.json` (machine-readable, schema below), appended row in `log.csv`, and `<serial>.pdf`.
- PDF: pure-Python minimal PDF writer (no third-party deps) unless Buildroot already provides a
  library — decide and record in DECISIONS.md. Optional org logo from `/config/logo.png`.

Fields (modeled on the NIST sample certificate):
`org_name, operator, asset_tag, host_make_model, host_serial, drive_model, drive_serial, firmware,
interface, capacity_bytes, smart_health, hpa_dco_before, hpa_dco_after, method_level
(PURGE|CLEAR|FAIL), technique (e.g. "NVMe Sanitize Crypto Erase"), command_line, tool_versions,
start_utc, end_utc, verification_method, verification_coverage_pct, verification_result,
standard_refs ["NIST SP 800-88 Rev. 2", "IEEE 2883-2022"], post_disposition
(reuse|recycle|destroy), wipekey_version, image_sha256, log_sha256`.

Optional upload: reuse ShredOS `shredos_output` (FTP/TFTP) for v1; HTTPS POST is a later milestone.

## 9. Operator UX

- Text UI (curses or plain prompts), readable on a 1024×768 console, big status words.
- Start screen lists drives + planned method + expected level **before** anything destructive.
- One confirmation ("type WIPE"), unless `config.autonuke=true` (then a 10-second abort countdown).
- Prompt for operator name + asset tag once per session (skippable via config).
- Opal PSID entry screen when needed (validate 32 chars, uppercase, no dashes).

## 10. Safety rules (non-negotiable)

- Never touch the boot stick or any device holding `/config` or `/reports`.
- `--dry-run` mode prints the full plan and every command without executing; default ON in dev builds.
- All destructive commands go through one function in `runner.py` that refuses unless
  `armed=True` was set after the confirmation screen.
- Never claim PURGE unless (a) a Purge-level firmware command completed successfully **and**
  (b) verification passed (and, for Enhanced Security Erase on SSDs, the model is approved).
- Log everything; logs are never deleted by the program.

## 11. Testing

- Unit tests: capability parsing from captured fixtures (collect real `hdparm -I`, `nvme id-ctrl -o json`,
  `sedutil-cli --scan` output from our hardware into `tests/fixtures/`), plan selection, report schema.
- Mock end-to-end: runner replays fixtures; assert correct method chosen and correct labels.
- QEMU (`scripts/qemu-test.sh`): boot the image with an emulated SATA disk and an emulated NVMe
  disk (QEMU's NVMe device supports Format and some Sanitize actions — check what the installed QEMU
  version implements) to test boot flow, detection, overwrite path, reporting.
- Real hardware matrix before release: SATA HDD, SATA SSD (name brand), NVMe (name brand),
  **each of our cheap SSD models**, an Opal SSD, an eMMC laptop, a laptop that freezes drives.
  Seed known files, wipe, then try recovery with PhotoRec/TestDisk; zero recovered files required.

## 12. Milestones & acceptance

1. **M1 Read-only inventory stick**: boots, lists drives with capabilities + planned method, writes a
   JSON inventory. No destructive code paths. *Accept*: correct output on 5 real machines.
2. **M2 Overwrite + reports**: Clear path via nwipe, verification, JSON/CSV/PDF. *Accept*: PhotoRec
   recovers nothing from test HDD; certificate fields complete.
3. **M3 Firmware Purge**: NVMe/SATA/SAS sanitize, Security Erase, unfreeze, HPA/DCO, fallbacks.
   *Accept*: full hardware matrix passes; failure paths leave no locked drives.
4. **M4 Opal + eMMC + qualification tool + approved list**.
5. **M5 Release**: build script, SHA-256, operator guide, side-by-side pilot vs Parted Magic on one batch.

## 13. Out of scope (v1)

- Apple silicon / T2 Macs: can't boot this stick → procedure says use macOS "Erase All Content and
  Settings". Phones/tablets: factory reset on device. Record both in the same CSV via a manual-entry screen (M4+).
- Secure Boot signing, network/PXE wiping, multi-machine dashboard.

## 14. Licensing

ShredOS/nwipe/sedutil are GPL; openSeaChest is MPL. If the image is distributed outside the org,
publish our source and modifications. Do not use or reverse-engineer any commercial vendor's wipe software.
Do not include leaked controller "MPTools".

## 15. Open questions for the nonprofit (ask before M3)

1. Are the cheap SSDs installed by us (→ enable BitLocker/LUKS at first use so retirement is a crypto
   erase) or do they arrive with donor data?
2. Which models/firmware are in the fleet? (Feeds fixtures + qualification.)
3. Where should certificates end up (stick only, FTP server, cloud folder)?
4. Data sensitivity policy: which devices require Purge vs Clear, and who approves destruction?

## References

- NIST SP 800-88 Rev. 2: https://csrc.nist.gov/pubs/sp/800/88/r2/final (FAQ July 2026: https://csrc.nist.gov/files/pubs/sp/800/88/r2/final/docs/sp800-88r2-faq.pdf)
- Seagate secure erase matrix (Purge/Clear per command): https://www.seagate.com/sg/en/support/secure-erase-matrix/
- Parted Magic erase paths (reference implementation of the same logic): https://partedmagic.com/secure-erase/
- ShredOS: https://github.com/PartialVolume/shredos.x86_64 · nwipe: https://github.com/martijnvanbrummelen/nwipe
- openSeaChest: https://github.com/Seagate/openSeaChest · sedutil: https://github.com/Drive-Trust-Alliance/sedutil
- Wei et al., Reliably Erasing Data From Flash-Based SSDs (FAST '11): https://static.usenix.org/event/fast11/tech/full_papers/Wei.pdf
