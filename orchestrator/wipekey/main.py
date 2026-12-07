"""Operator flow (HANDOFF §12.1): stick check -> pre-flight -> inventory -> confirm -> jobs -> results."""
import datetime
import hashlib
import json
import os
import re
import signal
import sys
import threading
import time
import uuid

from . import approved as approvedmod
from . import caps as capsmod
from . import detect, jobs, plan, preflight, records, stick
from .runner import Log, Runner
from .ui import BOLD, RED, UI, YELLOW, color, result
from .util import dmi, flag, human, is_placeholder, iso, rd, utcnow

VERSION = rd("/etc/wipekey/version") or "dev"
BIOS_CHANGES = ["Enrolled the Ventoy MOK key", "Turned Secure Boot off",
                "Turned on 'Allow Microsoft 3rd-party UEFI CA'", "Changed storage mode RAID -> AHCI",
                "Turned off Block SID / TCG protection", "Other (write it on the summary sheet)"]
DEFAULT_ORG = {"name": "Your Organization", "address": "", "contact": "", "location": "",
               "utc_offset_hours": 0}


STICK_WAIT_S = 20  # some laptops take several seconds to enumerate USB after the firmware hands over


class Restart(Exception):
    pass


SUSPEND_TRIED = False  # one suspend/resume attempt per boot


class Ctx:
    def __init__(self, ui, log, runner):
        self.ui, self.log, self.runner = ui, log, runner
        self.store = None
        self.stick = None
        self.drives = []
        self.targets = []
        self.host = {}
        self.operator = ""
        self.asset_tag = ""
        self.disposition = None
        self.session_id = None
        self.journal = None
        self.cert_folder = None
        self.jlock = threading.Lock()
        self.org = dict(DEFAULT_ORG)
        self.supersedes = {}
        self.time_source, self.raw_rtc = "rtc", iso()
        self.build_id = records.build_id()
        self.tool_versions = records.tool_versions()
        self.config_sha256 = self.models_sha256 = None
        self.approved = approvedmod.Approved()
        self.warnings = []
        self.blocks = []

    def org_block(self):
        return {"name": self.org.get("name"), "address": self.org.get("address"),
                "contact": self.org.get("contact"), "location": self.org.get("location"),
                "utc_offset_hours": self.org.get("utc_offset_hours"), "operator": self.operator}

    def journal_drive(self, d, state=None, event=None, data=None, **kv):
        if not self.journal:
            return
        with self.jlock:
            e = self.journal["drives"].setdefault(d.key, {"label": d.label(), "identity": d.identity(),
                                                          "kind": d.kind, "events": []})
            if state:
                e["state"] = state
            e.update({k: v for k, v in kv.items() if v is not None})
            if event:
                e["events"].append({"t": iso(), "event": event, "data": data})
            if state == "done" and kv.get("cert"):
                st = self.store.state()
                st.setdefault("last_cert_by_drive", {})[d.key] = e.get("cert_id")
                self.store.save_state(st)
            self.store.journal_write(self.journal)


# ---------------------------------------------------------------------------------------------
def boot_stick(ctx):
    ui = ctx.ui
    ui.header("Starting", f"version {VERSION}  build {ctx.build_id}" + (color("   DRY RUN", YELLOW) if ctx.runner.dry_run else ""))
    ui.say("Looking for drives...")
    deadline = time.monotonic() + STICK_WAIT_S
    while True:
        ctx.drives = detect.detect()
        try:
            ctx.stick = stick.find(ctx.runner, ctx.drives, ctx.log)
            break
        except stick.StickError as e:
            ctx.stick = None
            if time.monotonic() >= deadline:
                return str(e)
            ui.say("Waiting for the WipeKey stick to appear on USB...")
            time.sleep(2)
    ctx.warnings += ctx.stick.warnings
    return None


def unlock_store(ctx):
    ui = ctx.ui
    s = ctx.store = records.Store(ctx.runner, ctx.log, ctx.stick.certs_node)
    s.mount()
    ident = s.read_id()
    if ident and ident.get("ventoy_uuid") and ctx.stick.uuid and ident["ventoy_uuid"] != ctx.stick.uuid:
        raise SystemExit("This CERTS partition belongs to a different stick (ID mismatch). Refusing to continue.")
    if not s.has_key():
        ui.header("First-time setup of this stick")
        ui.say("Creating this stick's signing key...")
        s.create_key()
        s.write_id(ctx.stick.uuid)
        if not os.path.exists(s.p(records.CONFIG)):
            cfg = dict(DEFAULT_ORG)
            cfg["name"] = ui.ask("Organization name (printed on certificates): ").strip() or cfg["name"]
            while True:
                v = ui.ask("Your time zone as hours from UTC, e.g. -5 for US Eastern, 0 for UK winter: ").strip()
                try:
                    cfg["utc_offset_hours"] = float(v or 0)
                    break
                except ValueError:
                    ui.error("Type a number like -5 or 1.")
            s.write_atomic(records.CONFIG, json.dumps(cfg, indent=1).encode())
    else:
        if not s.load_key():
            raise SystemExit("This stick's signing key can't be read. Refusing to continue.")
        if not ident:
            s.write_id(ctx.stick.uuid)
        elif ident.get("key_fingerprint") and ident["key_fingerprint"] != s.fingerprint:
            raise SystemExit("Signing key does not match this stick's ID file. Refusing to continue.")
    cfg = s.p(records.CONFIG)
    if os.path.exists(cfg):
        raw = open(cfg, "rb").read()
        ctx.config_sha256 = hashlib.sha256(raw).hexdigest()
        try:
            ctx.org.update(json.loads(raw.decode("utf-8")))
        except ValueError:
            ctx.warnings.append("The settings file on the stick is not valid JSON; using defaults.")
    s.set_utc_offset(ctx.org.get("utc_offset_hours"))
    ctx.approved = approvedmod.load(ctx.runner, s.p(records.APPROVED), s.p(records.APPROVED + ".sig"))
    ctx.models_sha256 = ctx.approved.sha256
    ctx.supersedes = (s.state().get("last_cert_by_drive") or {})


def resume_incomplete(ctx):
    open_j = ctx.store.open_journals()
    if not open_j:
        return
    ui = ctx.ui
    ui.header("Interrupted session found")
    for j in open_j:
        for key, e in j.get("drives", {}).items():
            if e.get("state") == "done":
                continue
            rec = jobs.incomplete_record(ctx, j, key, e)
            folder = j.get("cert_folder") or ctx.store.session_folder(
                j.get("started_utc"), j.get("asset_tag"), (j.get("host") or {}).get("model"))
            try:
                ctx.store.issue(rec, "cert", folder, f"{e.get('label')} - INCOMPLETE")
                ui.say(f"{result('INCOMPLETE')}  {e.get('label')}  (was: {e.get('state')})")
            except Exception as ex:
                ui.error(f"could not write INCOMPLETE record for {e.get('label')}: {ex}")
        j["closed"] = True
        j["closed_reason"] = "interrupted; INCOMPLETE records issued on " + iso()
        ctx.store.journal_write(j)
    ui.say("\nThese drives were NOT verified as erased. Run the wipe again on that computer.")
    ui.say("(A sanitize that was running inside a drive continues by itself; WipeKey waits for it.)")
    ui.pause()


def check_clock(ctx):
    ui, st = ctx.ui, ctx.store.state()
    now = utcnow()
    ctx.raw_rtc = iso(now)
    off = datetime.timedelta(hours=float(ctx.org.get("utc_offset_hours") or 0))
    last = st.get("last_issued_utc")
    suspicious = now.year < 2025
    if last:
        try:
            lt = datetime.datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
            suspicious = suspicious or now < lt - datetime.timedelta(minutes=5) or now > lt + datetime.timedelta(days=730)
        except ValueError:
            pass
    local = now + off
    ui.header("Date and time")
    if suspicious:
        ui.warn("The computer's clock looks wrong.")
    ui.say(f"The computer's clock says: {color(local.strftime('%Y-%m-%d %H:%M'), BOLD)} (local time, "
           f"UTC{'+' if off.total_seconds() >= 0 else ''}{off.total_seconds() / 3600:g})")
    if ui.yes("Is that correct (within a few minutes)?"):
        return
    while True:
        v = ui.ask("Enter the correct local date and time (YYYY-MM-DD HH:MM): ").strip()
        try:
            t = datetime.datetime.strptime(v, "%Y-%m-%d %H:%M")
        except ValueError:
            ui.error("Format: 2026-11-30 14:05")
            continue
        utc = t - off
        r = ctx.runner.run(["date", "-u", "-s", utc.strftime("%Y-%m-%d %H:%M:00")])
        if r.ok:
            ctx.time_source = "operator"
            ctx.log(f"clock set by operator; RTC read {ctx.raw_rtc}")
            return
        ui.error("Could not set the clock: " + r.text)


def ask_operator(ctx):
    st = ctx.store.state()
    last = st.get("last_operator", "")
    v = ctx.ui.ask(f"Operator name{f' [{last}]' if last else ''}: ").strip() or last
    while not v:
        v = ctx.ui.ask("Operator name: ").strip()
    ctx.operator = v
    st["last_operator"] = v
    ctx.store.save_state(st)


def host_info(ctx):
    d = dmi()
    serial = d.get("product_serial") or d.get("chassis_serial")
    ctx.host = {"make": d.get("sys_vendor"), "model": d.get("product_name"), "version": d.get("product_version"),
                "serial": serial, "serial_is_placeholder": is_placeholder(serial), "uuid": d.get("product_uuid"),
                "board": f"{d.get('board_vendor')} {d.get('board_name')}".strip(),
                "bios": f"{d.get('bios_vendor')} {d.get('bios_version')} {d.get('bios_date')}".strip(),
                "dmi_asset_tag": d.get("chassis_asset_tag"), "asset_tag": None, "host_record_id": None}
    return d


def analyse(ctx, dmi_info):
    ui = ctx.ui
    ui.header("Reading drives")
    ctx.targets = [d for d in ctx.drives if d.is_target_candidate]
    our_pw = ctx.store.our_password_ids() if ctx.store else set()
    for d in ctx.targets:
        ui.say(f"  {d.name}: {d.model} ...")
        capsmod.gather(ctx.runner, d)
        if d.kind == "ata":
            a = d.caps.get("ata") or {}
            if a.get("wwn") and not d.wwn:
                d.wwn = a["wwn"]
        plan.make(d, ctx.approved, our_pw)
    b, w = preflight.check_platform(dmi_info, ctx.runner)
    ctx.blocks = b + preflight.check_drives(ctx.targets)
    ctx.warnings += w
    bat = preflight.battery_check(ctx.targets)
    if bat:
        ctx.warnings.append(bat["message"])


def show_inventory(ctx):
    ui = ctx.ui
    ui.header("Drives in this computer",
              f"{ctx.host.get('make')} {ctx.host.get('model')}  serial {ctx.host.get('serial') or '-'}"
              + (color("   DRY RUN: nothing will be written", YELLOW) if ctx.runner.dry_run else ""))
    rows = []
    for d in ctx.targets:
        p = d.plan
        rows.append([d.name, d.model[:28], d.serial[:20], human(d.size), d.transport,
                     "HDD" if d.rotational else "SSD", p.technique[:38], result(p.expected)])
    if rows:
        ui.table(rows, ["dev", "model", "serial", "size", "bus", "type", "planned method", "expected"])
    else:
        ui.say(color("No internal drives found.", BOLD))
    for d in ctx.targets:
        p = d.plan
        if p.blocked:
            ui.say(color(f"  {d.name}: will FAIL - {p.blocked}", RED))
        elif p.expected != plan.PURGE:
            ui.say(f"  {d.name}: Clear only - {p.reason}")
        for n in p.notes:
            ui.say(f"  {d.name}: {n}")
        if d.caps.get("bitlocker_detected"):
            ui.say(f"  {d.name}: BitLocker detected (does not change the result level)")
    others = [d for d in ctx.drives if not d.is_target_candidate]
    if others:
        ui.say("\nNot touched:")
        for d in others:
            why = "this WipeKey stick" if d.is_stick else (d.never_target or f"external ({d.external_reason})")
            ui.say(f"  {d.name}  {d.model} {d.serial}  {human(d.size)}  - {why}")
    for w in ctx.warnings:
        ui.warn(w)
    for b in ctx.blocks:
        ui.error(b)


def save_inventory(ctx):
    """Snapshot of what was detected and planned, saved when a real wipe starts."""
    inv = {"schema": "wipekey.inventory/1", "issued_utc": iso(), "host": ctx.host, "operator": ctx.operator,
           "wipekey_build_id": ctx.build_id,
           "drives": [{"name": d.name, "model": d.model, "serial": d.serial, "firmware": d.firmware,
                       "wwn": d.wwn, "size": d.size, "transport": d.transport, "kind": d.kind,
                       "rotational": d.rotational, "caps": d.caps, "plan": d.plan.to_dict()} for d in ctx.targets],
           "excluded": [{"name": d.name, "model": d.model, "serial": d.serial, "external": d.external_reason,
                         "never_target": d.never_target} for d in ctx.drives if not d.is_target_candidate],
           "warnings": ctx.warnings, "blocks": ctx.blocks}
    try:
        ctx.store.write_excl(f"{records.SYS}/inventory/{ctx.cert_folder}.json",
                             json.dumps(inv, indent=1, default=str).encode())
    except OSError as e:
        ctx.log(f"could not save inventory: {e}")


def try_unfreeze(ctx):
    global SUSPEND_TRIED
    frozen = preflight.frozen_drives(ctx.targets)
    if not frozen or SUSPEND_TRIED or not preflight.can_suspend() or ctx.runner.dry_run:
        return False
    ui = ctx.ui
    ui.say("")
    ui.warn("The BIOS froze these drives, which blocks their firmware erase: "
            + ", ".join(d.label() for d in frozen))
    for d in frozen:
        ctx.log(f"{d.label()} {d.model} {d.serial}: frozen by BIOS ({preflight.freeze_reason(d)})")
    if not ui.yes("Put the computer to sleep for 5 seconds to unfreeze them?"):
        ctx.log("operator declined the sleep/wake unfreeze")
        return False
    SUSPEND_TRIED = True
    try:
        preflight.select_deep_sleep()
    except OSError as e:
        ctx.log(f"could not select deep sleep: {e}")
    # Logged before the log closes; the restarted session re-reads each drive's freeze state.
    ctx.log(f"sleeping 5 s to unfreeze (mem_sleep: {rd('/sys/power/mem_sleep')}); WipeKey restarts on wake")
    ui.say("Saving and unmounting the stick, then sleeping...")
    ctx.log.detach()
    ctx.store.unmount()
    r = ctx.runner.run(["rtcwake", "-m", "mem", "-s", "5"], timeout=120)
    ctx.log(f"rtcwake rc={r.rc}")
    time.sleep(3)
    raise Restart()


def confirm(ctx):
    ui = ctx.ui
    ui.header("Confirm wipe")
    while not ctx.asset_tag:
        ctx.asset_tag = ui.ask("Asset tag (scan or type): ").strip()
    ctx.host["asset_tag"] = ctx.asset_tag
    n = len(ctx.targets)
    while True:
        v = ui.ask("How many drives do you see/expect in this computer? ").strip()
        if v.isdigit():
            break
    if int(v) != n:
        ui.error(f"You said {v}, WipeKey found {n}. Check BIOS storage mode (RAID/AHCI), cables, and that "
                 "drives aren't in a dock. Wipe cancelled.")
        ui.pause()
        return False
    for d in ctx.targets:
        sed = d.caps.get("sed") or {}
        if sed.get("sed") and sed.get("locked") and not d.psid:
            ui.say(f"\n{d.label()} is a locked self-encrypting drive.")
            ui.say("Power off, read the 32-character PSID from the drive's label, then boot WipeKey again,")
            v = ui.ask("or type the PSID now (Enter to skip, the drive will FAIL): ").strip()
            if v:
                d.psid = v
                plan.make(d, ctx.approved, ctx.store.our_password_ids())
    ctx.disposition = ui.ask("Disposition note for the certificates (optional, e.g. 'donate'): ").strip() or None
    ui.header("Final check", f"Asset {ctx.asset_tag}   {ctx.host.get('make')} {ctx.host.get('model')}")
    rows = [[d.name, d.model[:28], d.serial[:20], human(d.size), d.plan.technique[:40], result(d.plan.expected)]
            for d in ctx.targets]
    if rows:
        ui.table(rows, ["dev", "model", "serial", "size", "method", "expected"])
    ui.say("")
    ui.say(color("EVERYTHING ON THE DRIVES ABOVE WILL BE PERMANENTLY DESTROYED.", RED))
    if ctx.runner.dry_run:
        ui.say(color("(Dry run: commands are only printed.)", YELLOW))
    bat = preflight.battery_check(ctx.targets)
    if bat and bat["override"]:
        ui.say(color(bat["message"].split(" (To go")[0], RED))
        if ui.ask("Type ON BATTERY to wipe without the charger (Enter to cancel): ").strip().upper() != "ON BATTERY":
            ui.error("Wipe cancelled. Plug in the charger and choose W again.")
            ui.pause()
            return False
    ctx.host["power_at_start"] = ("battery " + (f"{bat['pct']}%" if bat["pct"] is not None else "unknown")
                                  + (" (operator override)" if bat["override"] else "")) if bat else "mains"
    for _ in range(3):
        v = ui.ask("Type WIPE to start, or press Enter to cancel: ").strip().upper()
        if v == "WIPE":
            break
        if not v:
            ui.error("Wipe cancelled.")
            ui.pause()
            return False
        ui.error("Type the word WIPE.")
    else:
        ui.error("Wipe cancelled.")
        ui.pause()
        return False
    return True


def wiping_screen(ctx, workers, t0, power):
    ui = ctx.ui
    on_ac, batt, batt_pct = power
    ui.header("Wiping", f"Asset {ctx.asset_tag}   elapsed {int(time.time() - t0) // 60} min"
              + (color("   DRY RUN", YELLOW) if ctx.runner.dry_run else ""))
    for w in workers:
        prog = f"{100 * w.frac:5.1f}%" if w.frac is not None else "      "
        ui.say(f"{w.d.name:9} {w.d.model[:26]:26} {prog}  {w.result and result(w.result) or ''} {w.status}")
    if batt and on_ac is False:
        low = batt_pct is not None and batt_pct < preflight.BATTERY_LOW_PCT
        ui.say(color(f"\nOn battery ({batt_pct if batt_pct is not None else '?'}%)"
                     + (": plug the charger in now." if low else "."), RED if low else YELLOW))
    ui.say("\nFirmware erases can't be stopped once started. Don't power off.")


def run_jobs(ctx):
    ui = ctx.ui
    ctx.session_id = f"{utcnow().strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:8]}"
    ctx.host["host_record_id"] = str(uuid.uuid4())
    started = iso()
    ctx.cert_folder = ctx.store.session_folder(started, ctx.asset_tag, ctx.host.get("model"))
    if not ctx.runner.dry_run:  # a dry run writes nothing to CERTS except its session log
        ctx.journal = {"session_id": ctx.session_id, "started_utc": started, "host": ctx.host,
                       "operator": ctx.operator, "asset_tag": ctx.asset_tag, "drives": {}, "closed": False,
                       "cert_folder": ctx.cert_folder}
        ctx.store.journal_write(ctx.journal)
        save_inventory(ctx)
    # Ctrl+C / Ctrl+Z / Ctrl+\ must not kill running erases (children inherit "ignore").
    old = {sig: signal.signal(sig, signal.SIG_IGN) for sig in (signal.SIGINT, signal.SIGTSTP, signal.SIGQUIT)}
    ctx.runner.arm(ctx.targets)
    workers = [jobs.DriveJob(ctx, d) for d in ctx.targets]
    for w in workers:
        ctx.journal_drive(w.d, state="planned", technique=w.d.plan.technique, cert_id=w.cert_id)
    for w in workers:
        w.start()
    t0 = time.time()
    while any(w.is_alive() for w in workers):
        if ctx.ui.script is None:
            try:
                wiping_screen(ctx, workers, t0, preflight.power())
            except Exception as e:  # a display bug must never stop us waiting for running erases
                ctx.log(f"wiping screen error: {type(e).__name__}: {e}")
        time.sleep(2)
    ctx.runner.disarm()
    for sig, h in old.items():
        signal.signal(sig, h)
    return workers


def finish(ctx, workers):
    ui = ctx.ui
    ui.header("Results", f"Asset {ctx.asset_tag}")
    res = [w.result for w in workers]
    for w in workers:
        ui.say(f"{result(w.result):>20}  {w.d.name} {w.d.model} {w.d.serial}")
        if w.reason:
            ui.say(f"           {w.reason}")
        if w.cert_error:
            ui.say(color(f"           UNCERTIFIED - certificate not written: {w.cert_error}. Run again.", RED))
    if ctx.runner.dry_run:
        ui.say("\nDry run finished. Commands that would have run are in the session log.")
        ui.pause()
        return
    host_res = plan.weakest(res) if res else "NO DRIVES"
    ui.say("\nBIOS changes made on this computer for WipeKey (restore them before it leaves):")
    for i, b in enumerate(BIOS_CHANGES, 1):
        ui.say(f"  {i}. {b}")
    v = ui.ask("Type the numbers that apply, separated by commas (Enter for none): ").strip()
    picked = [BIOS_CHANGES[int(x) - 1] for x in re.findall(r"\d+", v) if 1 <= int(x) <= len(BIOS_CHANGES)]
    host = {"schema": "wipekey.host/1", "host_record_id": ctx.host["host_record_id"], "issued_utc": iso(),
            "session_id": ctx.session_id, "org": ctx.org_block(), "host": ctx.host, "operator": ctx.operator,
            "drive_count_entered": len(ctx.targets), "drives_detected": len(ctx.targets),
            "drives": [{"model": w.d.model, "serial": w.d.serial, "capacity_bytes": w.d.size, "result": w.result,
                        "reason": w.reason, "cert_id": w.cert_id if w.cert_rel else None} for w in workers],
            "host_result": host_res, "bios_changes": picked, "disposition_note": ctx.disposition,
            "wipekey_build_id": ctx.build_id, "integrity": {}}
    try:
        ctx.store.issue(host, "host", ctx.cert_folder, f"Computer summary - {host_res}")
    except Exception as e:
        ui.error(f"Host record not written: {e}")
    ctx.journal["closed"] = True
    ctx.store.journal_write(ctx.journal)
    ui.header("Computer result", f"Asset {ctx.asset_tag}")
    ui.say(f"   {result(host_res)}   (weakest result of any drive)\n")
    for w in workers:
        ui.say(f"   {result(w.result)}  {w.d.model} {w.d.serial}")
    if picked:
        ui.say("\nRestore before the computer leaves:")
        for b in picked:
            ui.say("  - " + b)
    while ui.ask("\nType OK to confirm you've read the results: ").strip().upper() != "OK":
        pass


def end_menu(ctx):
    ui = ctx.ui
    ctx.log.detach()
    ok = ctx.store.unmount() if ctx.store else True
    ui.say("")
    ui.say(color("Safe to power off." if ok else "Could not unmount the stick; wait, then power off.", BOLD))
    if ui.script is not None:
        return "quit"
    v = ui.ask("[P]ower off, [R]eboot, or [S]tart over: ").strip().lower()
    if v.startswith("p"):
        ctx.runner.run(["poweroff"])
    elif v.startswith("r"):
        ctx.runner.run(["reboot"])
    return "again"


def session(ui, log, runner):
    ctx = Ctx(ui, log, runner)
    err = boot_stick(ctx)
    dmi_info = host_info(ctx)
    if err:
        ui.header("Inventory only")
        ui.error(err)
        ui.say("Without a positive stick ID WipeKey will not erase anything or save certificates.\n")
        analyse(ctx, dmi_info)
        show_inventory(ctx)
        ui.say("")
        ui.error("INVENTORY ONLY: " + err)
        ui.say("Without a positive stick ID WipeKey will not erase anything or save certificates.")
        ui.say("\nUSB diagnosis (photograph this screen if the stick is plugged in):")
        for line in stick.usb_diagnosis(runner):
            ui.say("  " + line)
        ui.ask("\nPress Enter to scan again. ")
        return "again"
    unlock_store(ctx)
    check_clock(ctx)  # before anything is written with a timestamp
    ctx.log.attach(ctx.store.p(records.SYS, "logs", f"session-{utcnow().strftime('%Y%m%dT%H%M%SZ')}.log"))
    resume_incomplete(ctx)
    ask_operator(ctx)
    analyse(ctx, dmi_info)
    while True:
        show_inventory(ctx)
        try_unfreeze(ctx)
        ui.say("")
        choices = "[W]ipe these drives   [R]escan   [Q]uit (safe to power off)"
        v = ui.ask(choices + "\n> ").strip().lower()
        if v.startswith("r"):
            ctx.log.detach()
            ctx.store.unmount()
            return "again"
        if v.startswith("q"):
            return end_menu(ctx)
        if v.startswith("w"):
            if ctx.blocks:
                ui.error("Can't wipe until the problems above are fixed.")
                ui.pause()
                continue
            if confirm(ctx):
                break
    workers = run_jobs(ctx)
    finish(ctx, workers)
    return end_menu(ctx)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    script = None
    if "--script" in argv:
        with open(argv[argv.index("--script") + 1]) as f:
            script = [l.rstrip("\n") for l in f if not l.startswith("#")]
    dry = flag("wipekey.dryrun") or "--dry-run" in argv
    ui = UI(script)
    while True:
        log = Log()
        runner = Runner(log, dry_run=dry)
        log(f"WipeKey {VERSION} build {records.build_id()} dry_run={dry}")
        try:
            r = session(ui, log, runner)
        except Restart:
            continue
        except EOFError as e:
            ui.error(str(e))
            return 2
        except SystemExit as e:
            ui.error(str(e))
            if script is not None:
                return 3
            ui.ask("Press Enter to start over. ")
            continue
        if r == "quit" or script is not None:
            return 0
