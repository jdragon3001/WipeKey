"""Minimal PDF writer (standard Helvetica, WinAnsi). The JSON is the canonical record; the PDF is for people."""
import textwrap
import unicodedata

W, H = 612, 792
MARGIN = 50


def _latin(s):
    s = unicodedata.normalize("NFKD", str(s))
    return s.encode("cp1252", "replace").decode("cp1252")


def _esc(s):
    return _latin(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


class Doc:
    def __init__(self):
        self.pages = [[]]
        self.y = H - MARGIN

    def line(self, text, size=9, bold=False, gap=None, wrap=110):
        width = max(20, int(wrap * 9 / size))
        for i, chunk in enumerate(textwrap.wrap(_latin(text), width) or [""]):
            if self.y < MARGIN + size:
                self.pages.append([])
                self.y = H - MARGIN
            self.pages[-1].append((MARGIN + (12 if i else 0), self.y, size, bold, chunk))
            self.y -= gap or size + 3

    def space(self, n=6):
        self.y -= n

    def kv(self, k, v):
        self.line(f"{k}: {'' if v is None else v}")

    def render(self):
        objs = []

        def add(b):
            objs.append(b)
            return len(objs)

        f1 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        f2 = add(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        pages_id = len(objs) + 1 + 2 * len(self.pages)
        kids = []
        for i, items in enumerate(self.pages):
            ops = []
            for x, y, size, bold, text in items:
                ops.append(f"BT /{'F2' if bold else 'F1'} {size} Tf {x} {y:.1f} Td ({_esc(text)}) Tj ET")
            ops.append(f"BT /F1 7 Tf {MARGIN} 25 Td (Page {i + 1} of {len(self.pages)}) Tj ET")
            stream = "\n".join(ops).encode("cp1252", "replace")
            c = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {W} {H}] "
                            f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R >> >> /Contents {c} 0 R >>".encode()))
        add(f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {len(kids)} >>".encode())
        cat = add(f"<< /Type /Catalog /Pages {pages_id} 0 R >>".encode())
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offs = []
        for i, o in enumerate(objs, 1):
            offs.append(len(out))
            out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
        x = len(out)
        out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
        for o in offs:
            out += f"{o:010d} 00000 n \n".encode()
        out += f"trailer\n<< /Size {len(objs) + 1} /Root {cat} 0 R >>\nstartxref\n{x}\n%%EOF\n".encode()
        return bytes(out)


def render(rec, kind="cert"):
    d = Doc()
    if kind == "host":
        return _host(d, rec)
    c, org, h, dr, pol, op, a = (rec["certificate"], rec["org"], rec["host"], rec["drive"], rec["policy"],
                                 rec["operation"], rec.get("assurance", {}))
    d.line("Certificate of Media Sanitization", 16, True, gap=22)
    d.line(pol["achieved"], 30, True, gap=34)
    d.line("NIST SP 800-88 Rev. 2  -  IEEE 2883-2022", 10, True)
    d.line(f"Technique: {op.get('technique')}", 10)
    d.line(f"Verification coverage: {a.get('coverage_pct')}% of sampled data"
           + ("; full read-back of every sector" if op.get("full_readback") else ""), 10)
    if pol.get("reason"):
        d.line(f"Why not higher: {pol['reason']}", 10)
    d.line(a.get("statement", ""), 9)
    d.space(8)
    d.line("Certificate", 11, True)
    for k in ("cert_id", "supersedes", "issued_utc", "time_source", "wipekey_build_id"):
        d.kv(k, c.get(k))
    d.space()
    d.line("Organization", 11, True)
    for k in ("name", "address", "contact", "operator", "operator_title", "location"):
        d.kv(k, org.get(k))
    d.space()
    d.line("Computer", 11, True)
    for k in ("asset_tag", "make", "model", "serial", "uuid", "host_record_id"):
        d.kv(k, h.get(k))
    d.space()
    d.line("Drive", 11, True)
    for k in ("manufacturer", "model", "serial", "firmware", "wwn", "interface", "transport", "media_type",
              "capacity_bytes", "sed_type", "bitlocker_detected", "boot_partitions", "hidden_area"):
        d.kv(k, dr.get(k))
    d.space()
    d.line("Sanitization", 11, True)
    d.kv("target", pol.get("target"))
    d.kv("achieved", pol.get("achieved"))
    d.kv("standards", ", ".join(pol.get("standard_refs", [])))
    for i, at in enumerate(op.get("attempts", []), 1):
        d.line(f"{i}. {at.get('technique')} - {at.get('result')} {at.get('note') or ''}")
        for cmd in at.get("commands", []):
            d.line(f"   $ {cmd.get('command')}  (exit {cmd.get('exit_code')}, {cmd.get('start')} - {cmd.get('end')})", 7)
    d.space()
    d.line("Verification", 11, True)
    for k in ("method", "sample_seed", "coverage_pct", "observed_pattern", "read_errors", "media_verification",
              "result", "validation"):
        d.kv(k, a.get(k))
    for f in a.get("failures", []):
        d.line(f"  failure: {f}")
    if rec.get("disposition_note"):
        d.space()
        d.kv("Disposition note (operator)", rec["disposition_note"])
    d.space(10)
    d.line("Integrity", 11, True)
    i = rec.get("integrity", {})
    d.line(f"record_sha256: {i.get('record_sha256')}", 7)
    d.line(f"signature (Ed25519): {i.get('signature')}", 7, wrap=200)
    d.line(f"key fingerprint: {i.get('key_fingerprint')}", 7)
    d.line(f"previous record: {i.get('prev_record_sha256')}", 7)
    d.space(24)
    d.line("Operator signature: ______________________________    Date: ______________", 10)
    return d.render()


def _host(d, rec):
    d.line("Computer Sanitization Summary", 16, True, gap=22)
    d.line(rec.get("host_result") or "-", 30, True, gap=34)
    d.line("Weakest result of any drive in this computer.", 9)
    d.space()
    h = rec.get("host", {})
    for k in ("asset_tag", "make", "model", "serial", "uuid"):
        d.kv(k, h.get(k))
    d.kv("operator", rec.get("operator"))
    d.kv("issued_utc", rec.get("issued_utc"))
    d.kv("drives expected (operator)", rec.get("drive_count_entered"))
    d.kv("drives detected", rec.get("drives_detected"))
    d.space()
    for dr in rec.get("drives", []):
        d.line(f"{dr.get('result')}: {dr.get('model')} {dr.get('serial')} ({dr.get('capacity_bytes')} bytes) "
               f"cert {dr.get('cert_id')}" + (f" - {dr.get('reason')}" if dr.get("reason") else ""))
    if rec.get("bios_changes"):
        d.space()
        d.line("BIOS changes to restore before the computer leaves:", 10, True)
        for b in rec["bios_changes"]:
            d.line(f"- {b}")
    d.space()
    i = rec.get("integrity", {})
    d.line(f"record_sha256: {i.get('record_sha256')}", 7)
    d.line(f"signature (Ed25519): {i.get('signature')}", 7, wrap=200)
    return d.render()
