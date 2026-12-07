import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from wipekey import caps, plan, records, pdf, verify  # noqa: E402
from wipekey.approved import Approved  # noqa: E402
from wipekey.runner import Runner, SafetyError, Result  # noqa: E402


def fx(name):
    with open(os.path.join(HERE, "fixtures", name)) as f:
        return f.read()


class FakeDrive:
    def __init__(self, name="sda", kind="ata", caps_=None, rotational=False, transport="sata", nodes=None):
        self.name, self.kind, self.transport = name, kind, transport
        self.node = "/dev/" + name
        self.ctrl = "/dev/nvme0" if kind == "nvme" else None
        self.namespaces = [(n, 1 << 30, "0:0") for n in (nodes or [self.node])]
        self.caps = caps_ or {}
        self.rotational = rotational
        self.model, self.firmware, self.serial, self.size = "M", "F", "S", 1 << 30
        self.holders, self.mounted, self.psid, self.never_target = [], [], None, ""
        self.key = "k:" + name
        self.changed = None

    def target_nodes(self):
        return [n for n, _, _ in self.namespaces]

    def allowed_nodes(self):
        s = {self.node} | set(self.target_nodes())
        if self.ctrl:
            s.add(self.ctrl)
        return s

    def recheck(self):
        return self.changed

    def label(self):
        return self.name


def nvme_ctrl_bytes(sanicap=0, oacs=0x2, fna=0x4):
    b = bytearray(4096)
    b[4:24] = b"SN123".ljust(20)
    b[24:64] = b"Model X".ljust(40)
    struct.pack_into("<H", b, 256, oacs)
    struct.pack_into("<I", b, 328, sanicap)
    b[524] = fna
    return bytes(b)


class TestParsers(unittest.TestCase):
    def test_hdparm_ssd(self):
        c = caps.parse_hdparm_i(fx("hdparm_ssd_frozen.txt"))
        self.assertTrue(c["ssd"])
        self.assertEqual(c["model"], "Samsung SSD 860 EVO 500GB")
        self.assertTrue(c["sanitize"] and c["sanitize_crypto"] and c["sanitize_block"])
        self.assertFalse(c["sanitize_overwrite"])
        self.assertTrue(c["security_supported"])
        self.assertTrue(c["security_frozen"])
        self.assertFalse(c["security_locked"])
        self.assertFalse(c["security_enabled"])
        self.assertTrue(c["enhanced_erase"])
        self.assertEqual(c["wwn"], "5002538e40a1b2c3")

    def test_hdparm_hdd(self):
        c = caps.parse_hdparm_i(fx("hdparm_hdd_nosanitize.txt"))
        self.assertFalse(c["ssd"])
        self.assertFalse(c["sanitize"])
        self.assertFalse(c["security_frozen"])
        self.assertEqual(c["ese_minutes"], 104)

    def test_hdparm_locked(self):
        c = caps.parse_hdparm_i(fx("hdparm_locked.txt"))
        self.assertTrue(c["security_locked"] and c["security_enabled"])
        self.assertFalse(c["enhanced_erase"])

    def test_hdparm_n(self):
        h = caps.parse_hdparm_n(" max sectors   = 976771055/976773168, HPA is enabled")
        self.assertEqual(h, {"current_max": 976771055, "native_max": 976773168, "hpa_enabled": True})

    def test_sedutil(self):
        s = caps.parse_sedutil_query(fx("sedutil_locked.txt"))
        self.assertTrue(s["sed"] and s["locked"] and s["locking_enabled"] and s["media_encrypt"])
        self.assertIn("Opal 2.0", s["ssc"])
        self.assertFalse(caps.parse_sedutil_query("Invalid or unsupported disk")["sed"])

    def test_id_ctrl(self):
        c = caps.parse_id_ctrl(nvme_ctrl_bytes(sanicap=0b1011, fna=0x5))
        self.assertTrue(c["sanitize_crypto"] and c["sanitize_block"] and c["media_verification"])
        self.assertFalse(c["sanitize_overwrite"])
        self.assertTrue(c["format_all_ns"] and c["format_crypto"])
        self.assertEqual(c["sn"], "SN123")

    def test_id_ns_and_log(self):
        b = bytearray(4096)
        struct.pack_into("<Q", b, 0, 1000)
        b[26] = 0x21  # index 1 + upper bits 01 -> 0x11
        self.assertEqual(caps.parse_id_ns(bytes(b))["lbaf"], 0x11)
        log = struct.pack("<HHIIII", 65535, 0x101, 0x4, 10, 20, 30) + bytes(492)
        L = caps.parse_sanitize_log(log)
        self.assertEqual(L["state"], 1)
        self.assertTrue(L["global_data_erased"])


class TestNvmeFreeze(unittest.TestCase):
    # nvme-cli 2.15 output from a Dell Latitude 5400 / Samsung PM981, before and after a deep sleep
    FROZEN = ("NVME Security Receive Command Success\n"
              "       0  1  2  3  4  5  6  7  8  9  a  b  c  d  e  f\n"
              "0000: 00 0e 00 01 00 01 ff fe 00 29 00 00 00 00 00 00 \"..........).....\"\n")
    THAWED = FROZEN.replace("00 29 00", "00 21 00")

    def test_parse(self):
        f = caps.parse_nvme_ata_security(self.FROZEN)
        self.assertTrue(f["supported"] and f["frozen"] and f["enhanced_erase"])
        self.assertFalse(f["enabled"] or f["locked"])
        self.assertFalse(caps.parse_nvme_ata_security(self.THAWED)["frozen"])
        self.assertIsNone(caps.parse_nvme_ata_security("garbage"))
        self.assertIsNone(caps.parse_nvme_ata_security(self.FROZEN.replace("00 0e", "00 0f")))

    def test_frozen_drive_is_offered_unfreeze_and_noted(self):
        from wipekey import preflight
        c = caps.parse_id_ctrl(nvme_ctrl_bytes(sanicap=0, oacs=0x17, fna=0))
        c["namespaces"] = {"/dev/nvme0n1": {"lbaf": 0}}
        c["ata_security"] = caps.parse_nvme_ata_security(self.FROZEN)
        d = FakeDrive("nvme0", "nvme", {"nvme": c}, nodes=["/dev/nvme0n1"])
        self.assertEqual(preflight.frozen_drives([d]), [d])
        self.assertEqual(preflight.freeze_reason(d), "NVMe security status 0x29")
        p = plan.make(d, Approved(), ())
        self.assertEqual(p.alternatives[0].actions[0].params["ses"], 1)
        self.assertTrue(any("froze" in n for n in p.notes))
        c["ata_security"] = caps.parse_nvme_ata_security(self.THAWED)
        self.assertEqual(preflight.frozen_drives([d]), [])
        self.assertEqual(preflight.freeze_reason(d), "")

    def test_sata_freeze_reason(self):
        from wipekey import preflight
        d = FakeDrive(caps_={"ata": caps.parse_hdparm_i(fx("hdparm_ssd_frozen.txt"))})
        self.assertIn("ATA security frozen", preflight.freeze_reason(d))
        self.assertEqual(preflight.frozen_drives([d]), [d])

    def test_unfreeze_is_logged_before_the_log_closes(self):
        from unittest import mock
        from wipekey import main, preflight
        events = []

        class Log:
            def __call__(self, m): events.append(("log", m))
            def detach(self): events.append(("detach",))

        class UI:
            answer = True
            def say(self, *a): pass
            def warn(self, *a): pass
            def yes(self, q): return self.answer

        c = caps.parse_id_ctrl(nvme_ctrl_bytes(oacs=0x17, fna=0))
        c["ata_security"] = caps.parse_nvme_ata_security(TestNvmeFreeze.FROZEN)
        ctx = mock.Mock(targets=[FakeDrive("nvme0", "nvme", {"nvme": c})], log=Log(), ui=UI())
        ctx.runner.dry_run = False
        ctx.store.unmount.side_effect = lambda: events.append(("unmount",))
        with mock.patch.object(preflight, "can_suspend", return_value=True), \
                mock.patch.object(preflight, "select_deep_sleep"), mock.patch.object(main.time, "sleep"):
            ctx.ui.answer = False
            main.SUSPEND_TRIED = False
            self.assertFalse(main.try_unfreeze(ctx))
            self.assertIn("declined", events[-1][1])
            events.clear()
            ctx.ui.answer = True
            with self.assertRaises(main.Restart):
                main.try_unfreeze(ctx)
        main.SUSPEND_TRIED = False
        closed = events.index(("detach",))
        before = " ".join(e[1] for e in events[:closed])
        self.assertIn("frozen by BIOS (NVMe security status 0x29)", before)
        self.assertIn("sleeping 5 s to unfreeze", before)
        self.assertLess(closed, events.index(("unmount",)))
        self.assertEqual(ctx.runner.run.call_args[0][0][:3], ["rtcwake", "-m", "mem"])

    def test_sedutil_crash_is_unknown_not_none(self):
        class R:
            def run(self, cmd, timeout=120):
                return Result(cmd, 136, "", "", "t", "t")
        d = FakeDrive("nvme0", "nvme")
        s = caps.sed(R(), d)
        self.assertIsNone(s["sed"])
        self.assertIn("crashed", s["error"])


class TestPlan(unittest.TestCase):
    A = Approved()

    def mk(self, d, pw=()):
        return plan.make(d, self.A, pw)

    def test_nvme_crypto_then_block(self):
        c = caps.parse_id_ctrl(nvme_ctrl_bytes(sanicap=0b011))
        c["namespaces"] = {"/dev/nvme0n1": {"lbaf": 0}}
        p = self.mk(FakeDrive("nvme0", "nvme", {"nvme": c}, nodes=["/dev/nvme0n1"]))
        self.assertEqual(p.expected, plan.PURGE)
        self.assertEqual([a.params["sanact"] for a in p.alternatives[0].actions], [4, 2])
        self.assertEqual(p.alternatives[-1].level, plan.CLEAR)

    def test_nvme_format_only_is_clear(self):
        c = caps.parse_id_ctrl(nvme_ctrl_bytes(sanicap=0, fna=0x5))
        c["namespaces"] = {"/dev/nvme0n1": {"lbaf": 0}}
        p = self.mk(FakeDrive("nvme0", "nvme", {"nvme": c}, nodes=["/dev/nvme0n1"]))
        self.assertEqual(p.expected, plan.CLEAR)
        self.assertEqual(p.alternatives[0].actions[0].kind, "nvme_format")
        self.assertEqual(p.alternatives[0].actions[0].params["ses"], 2)
        self.assertIn("Sanitize", p.reason)

    def test_sata_ssd_sanitize_purge(self):
        c = caps.parse_hdparm_i(fx("hdparm_ssd_frozen.txt"))
        p = self.mk(FakeDrive(caps_={"ata": c}))
        self.assertEqual(p.expected, plan.PURGE)
        self.assertEqual([a.params["mode"] for a in p.alternatives[0].actions], ["crypto", "block"])
        # security frozen -> no security erase alternatives
        self.assertFalse(any(a.actions[0].kind == "ata_secure_erase" for a in p.alternatives))

    def test_sata_ssd_ese_unapproved_is_clear(self):
        c = caps.parse_hdparm_i(fx("hdparm_hdd_nosanitize.txt"))
        c["ssd"] = True
        p = self.mk(FakeDrive(caps_={"ata": c}))
        self.assertEqual(p.expected, plan.CLEAR)
        self.assertIn("not qualified", p.reason)
        approved = Approved([{"model": "M", "firmware": "*"}])
        self.assertEqual(plan.make(FakeDrive(caps_={"ata": c}), approved).expected, plan.PURGE)

    def test_hdd_ese_is_purge(self):
        c = caps.parse_hdparm_i(fx("hdparm_hdd_nosanitize.txt"))
        p = self.mk(FakeDrive(caps_={"ata": c}, rotational=True))
        self.assertEqual(p.expected, plan.PURGE)
        self.assertEqual(p.technique, "ATA Enhanced Security Erase")

    def test_locked_ata_fails_unless_ours(self):
        c = caps.parse_hdparm_i(fx("hdparm_locked.txt"))
        d = FakeDrive(caps_={"ata": c})
        self.assertEqual(self.mk(d).expected, plan.FAIL)
        p = self.mk(FakeDrive(caps_={"ata": c}), pw={"k:sda"})
        self.assertEqual(p.pre[0].kind, "ata_unlock")
        self.assertNotEqual(p.expected, plan.FAIL)

    def test_locked_sed_needs_psid(self):
        s = caps.parse_sedutil_query(fx("sedutil_locked.txt"))
        c = caps.parse_id_ctrl(nvme_ctrl_bytes(sanicap=0b010))
        c["namespaces"] = {"/dev/nvme0n1": {"lbaf": 0}}
        d = FakeDrive("nvme0", "nvme", {"nvme": c, "sed": s}, nodes=["/dev/nvme0n1"])
        self.assertEqual(self.mk(d).expected, plan.FAIL)
        d.psid = "ABCDEFGH" * 4
        p = self.mk(d)
        self.assertEqual(p.pre[0].kind, "psid_revert")
        self.assertEqual(p.expected, plan.PURGE)

    def test_emmc_clear_and_holders_block(self):
        p = self.mk(FakeDrive("mmcblk0", "mmc", {"mmc": {"sanitize": True}}, transport="mmc"))
        self.assertEqual(p.expected, plan.CLEAR)
        d = FakeDrive()
        d.holders = ["md0"]
        self.assertEqual(self.mk(d).expected, plan.FAIL)

    def test_weakest(self):
        self.assertEqual(plan.weakest(["PURGE", "CLEAR", "PURGE"]), "CLEAR")
        self.assertEqual(plan.weakest(["PURGE", "FAIL"]), "FAIL")


class TestBattery(unittest.TestCase):
    def drive(self, name, first_action):
        from types import SimpleNamespace
        p = plan.Plan()
        p.alternatives = [plan.Alternative(plan.PURGE, "t", [plan.Action(first_action, "d")], 10)]
        return SimpleNamespace(name=name, plan=p)

    def test_rules(self):
        from wipekey import preflight
        fw, ow = self.drive("nvme0", "nvme_sanitize"), self.drive("sda", "overwrite")
        self.assertIsNone(preflight.battery_check([fw], (True, True, 50)))       # charger in
        self.assertIsNone(preflight.battery_check([ow], (None, False, None)))    # desktop
        r = preflight.battery_check([fw], (False, True, 60))
        self.assertFalse(r["override"])                                          # firmware erase, enough charge
        self.assertTrue(preflight.battery_check([fw], (False, True, 15))["override"])   # low battery
        r = preflight.battery_check([fw, ow], (False, True, 90))
        self.assertTrue(r["override"])                                           # overwrite planned
        self.assertIn("sda", r["message"])


class TestWipingScreen(unittest.TestCase):
    def test_draws_on_battery_and_mains(self):
        from types import SimpleNamespace
        from wipekey import main as M
        out = []
        ui = SimpleNamespace(header=lambda *a: out.append(a), say=lambda *a: out.append(a))
        ctx = SimpleNamespace(ui=ui, asset_tag="A1", runner=SimpleNamespace(dry_run=True))
        d = SimpleNamespace(name="nvme0", model="SAMSUNG X")
        workers = [SimpleNamespace(d=d, frac=0.5, result=None, status="erasing"),
                   SimpleNamespace(d=d, frac=None, result="PURGE", status="done")]
        for power in ((False, True, 15), (False, True, 80), (False, True, None), (True, True, 50), (None, False, None)):
            M.wiping_screen(ctx, workers, 0, power)
        self.assertTrue(any("plug the charger in now" in str(a) for a in out))


class TestLocalDay(unittest.TestCase):
    def test_folder_uses_local_date(self):
        s = records.Store(Runner(lambda m: None), lambda m: None, "/dev/null")
        self.assertEqual(s.local_day("2026-12-02T03:37:00Z"), "2026-12-02")
        s.utc_offset_hours = -6.0
        self.assertEqual(s.local_day("2026-12-02T03:37:00Z"), "2026-12-01")
        s.utc_offset_hours = 5.5
        self.assertEqual(s.local_day("2026-12-01T20:00:00Z"), "2026-12-02")
        self.assertEqual(s.local_day("garbage"), "garbage")


class TestRunnerSafety(unittest.TestCase):
    def setUp(self):
        self.r = Runner(lambda m: None)
        self.d = FakeDrive()

    def test_not_armed(self):
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sda"])

    def test_not_in_target_set(self):
        self.r.arm([FakeDrive("sdb")])
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sda"])

    def test_exactly_one_device(self):
        self.r.arm([self.d])
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sda", "/dev/sda"])
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe"])

    def test_foreign_node(self):
        self.r.arm([self.d])
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sdb"])

    def test_identity_changed(self):
        self.r.arm([self.d])
        self.d.changed = "serial changed"
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sda"])

    def test_protected(self):
        self.r.arm([self.d])
        self.d.never_target = "stick"
        with self.assertRaises(SafetyError):
            self.r.destructive(self.d, ["nwipe", "/dev/sda"])

    def test_dry_run_and_secret_mask(self):
        lines = []
        r = Runner(lines.append, dry_run=True)
        r.arm([self.d])
        res = r.destructive(self.d, ["sedutil-cli", "--psid", "SECRETPSID", "/dev/sda"], secrets=("SECRETPSID",))
        self.assertTrue(res.dry and res.ok)
        self.assertNotIn("SECRETPSID", " ".join(lines) + " ".join(res.cmd))


class FileRunner:
    """Lets verify.before/after run against a regular file standing in for a disk."""
    dry_run = False

    def __init__(self, path):
        self.path = path

    def open_for_write(self, drive, node):
        return os.open(node, os.O_RDWR)

    def run(self, cmd, **kw):
        return Result(cmd, 1, "", "", "", "")


class TestVerify(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "disk.img")
        with open(self.path, "wb") as f:
            f.write(os.urandom(8 * verify.CHUNK))
            f.write(bytes(56 * verify.CHUNK))  # mostly-empty disk, like a real one
        self.size = 64 * verify.CHUNK
        self.r = FileRunner(self.path)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_offsets(self):
        offs = verify.sample_offsets(10 * 1024 * verify.CHUNK, 10, 1)
        self.assertEqual(offs, sorted(set(offs)))
        self.assertIn(0, offs)
        self.assertIn((10 * 1024 - 1) * verify.CHUNK, offs)
        self.assertEqual(verify.sample_offsets(5 * verify.CHUNK, 10, 1), [i * verify.CHUNK for i in range(5)])

    def test_erased_passes(self):
        s = verify.before(self.r, None, self.path, self.size, 10, 7)
        with open(self.path, "r+b") as f:
            f.write(bytes(self.size))
        res = verify.after(self.r, s)
        self.assertTrue(res["passed"], res)
        self.assertEqual(verify.observed_pattern([res]), "zeros")

    def test_untouched_fails(self):
        s = verify.before(self.r, None, self.path, self.size, 10, 7)
        res = verify.after(self.r, s)
        self.assertFalse(res["passed"])
        self.assertTrue(res["markers_found"] > 0)

    def test_partial_erase_fails(self):
        s = verify.before(self.r, None, self.path, self.size, 10, 7)
        with open(self.path, "r+b") as f:
            f.write(os.urandom(self.size // 2))
        self.assertFalse(verify.after(self.r, s)["passed"])

    def test_mbr_signature_fails(self):
        s = verify.before(self.r, None, self.path, self.size, 10, 7)
        with open(self.path, "r+b") as f:
            f.write(os.urandom(self.size))
            f.seek(446 + 4)
            f.write(b"\x07")
            f.seek(510)
            f.write(b"\x55\xaa")
        res = verify.after(self.r, s)
        self.assertIn("MBR partition table at LBA 0", res["signatures"])
        self.assertFalse(res["passed"])


class TestRecords(unittest.TestCase):
    def test_csv_safe(self):
        self.assertEqual(records.csv_safe("=cmd()"), "'=cmd()")
        self.assertEqual(records.csv_safe("-5"), "'-5")
        self.assertEqual(records.csv_safe("ok"), "ok")

    def test_payload_excludes_signature(self):
        r = {"a": 1, "integrity": {"record_sha256": "x", "signature": "y", "prev_record_sha256": None}}
        self.assertEqual(records.signed_payload(r), b'{"a":1,"integrity":{"prev_record_sha256":null}}')

    def test_pdf(self):
        rec = {"certificate": {"cert_id": "c", "issued_utc": "2026-01-01T00:00:00Z"}, "org": {"name": "Org (test)"},
               "host": {}, "drive": {"model": "Ünïcode \\ (x)"}, "policy": {"achieved": "PURGE", "standard_refs": []},
               "operation": {"technique": "t", "attempts": [{"technique": "x", "result": "ok",
                                                              "commands": [{"command": "c" * 300}]}] * 40},
               "assurance": {"coverage_pct": 100}, "integrity": {}}
        b = pdf.render(rec)
        self.assertTrue(b.startswith(b"%PDF-1.4") and b.rstrip().endswith(b"%%EOF"))
        self.assertRegex(b, rb"/Count [2-9]")
        # every result, sparse records (an INCOMPLETE record has almost nothing), and a computer summary
        for res in ("PURGE", "CLEAR", "FAIL", "INCOMPLETE", "weird"):
            sparse = {"certificate": {"cert_id": "c"}, "policy": {"achieved": res, "reason": "r"}}
            self.assertTrue(pdf.render(sparse).startswith(b"%PDF"))
        host = {"host_result": "CLEAR", "host_record_id": "h", "issued_utc": "2026-01-01T00:00:00Z",
                "org": {"utc_offset_hours": -6}, "drives": [{"result": "FAIL", "model": "m" * 80, "reason": "x"}],
                "bios_changes": ["Turned Secure Boot off"], "integrity": {"signature": "ab" * 64}}
        self.assertRegex(pdf.render(host, "host"), rb"/Count 1 ")
        self.assertEqual(pdf.when("2026-12-02T04:09:00Z", -6), "Dec 1, 2026 10:09 PM (UTC-6)\n2026-12-02 04:09 UTC")


def load_verify_cert():
    p = os.path.join(os.path.dirname(os.path.dirname(HERE)), "scripts", "verify-cert.py")
    spec = importlib.util.spec_from_file_location("verify_cert", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TestEd25519(unittest.TestCase):
    def test_rfc8032_vector(self):
        vc = load_verify_cert()
        pub = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig = bytes.fromhex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
        self.assertTrue(vc.ed25519_verify(pub, b"", sig))
        self.assertFalse(vc.ed25519_verify(pub, b"x", sig))
        bad = bytearray(sig)
        bad[0] ^= 1
        self.assertFalse(vc.ed25519_verify(pub, b"", bytes(bad)))


def _openssl_ed25519():
    try:
        r = subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519"], capture_output=True)
        return r.returncode == 0
    except FileNotFoundError:
        return False


@unittest.skipUnless(_openssl_ed25519(), "openssl without Ed25519")
class TestSigningChain(unittest.TestCase):
    """Sign real records with the Store (openssl) and check them with verify-cert.py."""

    def test_chain(self):
        tmp = tempfile.mkdtemp()
        try:
            records.MOUNT = tmp
            s = records.Store(Runner(lambda m: None), lambda m: None, "/dev/null")
            for sub in (records.CERTS_DIR, records.SYS + "/keys"):
                os.makedirs(os.path.join(tmp, sub))
            s.create_key()
            self.assertTrue(s.load_key())
            folder = s.session_folder("2026-11-30T03:00:00Z", "A/1", "HP ProBook 450 G7")
            self.assertEqual(folder, "2026-11-30 03h00 - A_1 - HP ProBook 450 G7")
            for i in range(3):
                rec = {"certificate": {"cert_id": f"id{i}", "issued_utc": "2026-11-30T00:00:00Z"},
                       "org": {"operator": "op"}, "host": {}, "drive": {"model": "m", "serial": f"s{i}"},
                       "policy": {"achieved": "PURGE", "standard_refs": []}, "operation": {"technique": "t"},
                       "assurance": {"coverage_pct": 100.0}, "integrity": {}}
                s.issue(rec, "cert", folder, "nvme0 m s - PURGE")   # same name 3x -> " (2)", " (3)"
            d = os.path.join(tmp, records.CERTS_DIR, folder)
            self.assertEqual(sorted(os.listdir(d)), sorted(
                f"nvme0 m s - PURGE{sfx}.{ext}" for sfx in ("", " (2)", " (3)") for ext in ("json", "pdf")))
            vc = load_verify_cert()
            self.assertTrue(vc.check(tmp))
            # tamper with one record -> verification fails
            f = os.path.join(d, "nvme0 m s - PURGE (2).json")
            with open(f) as fh:
                txt = fh.read().replace('"PURGE"', '"CLEAR"')
            with open(f, "w") as fh:
                fh.write(txt)
            self.assertFalse(vc.check(tmp))
            # delete a record -> chain broken
            with open(f, "w") as fh:
                fh.write(txt.replace('"CLEAR"', '"PURGE"'))
            self.assertTrue(vc.check(tmp))
            os.unlink(f)
            self.assertFalse(vc.check(tmp))
            with open(os.path.join(tmp, records.CSV_NAME)) as fh:
                self.assertEqual(len(fh.read().strip().splitlines()), 4)
        finally:
            shutil.rmtree(tmp)


if __name__ == "__main__":
    unittest.main()
