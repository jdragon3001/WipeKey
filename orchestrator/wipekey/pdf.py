"""PDF certificates for people (the JSON next to each PDF is the canonical, signed record).

Self-contained PDF 1.4 writer using the standard Helvetica/Courier fonts (WinAnsi), so it needs no
libraries in the boot image. Letter size, laid out with measured text so nothing overlaps or runs off.
"""
import datetime
import unicodedata

W, H = 612, 792
M = 48                      # page margin
CW = W - 2 * M              # content width
LABEL_W = 84                # width of the label column in field lists

NAVY = (0.11, 0.17, 0.27)
INK = (0.13, 0.13, 0.15)
GREY = (0.42, 0.44, 0.48)
RULE = (0.82, 0.84, 0.87)
PALE = (0.96, 0.97, 0.98)
WHITE = (1, 1, 1)
RESULT_STYLE = {
    "PURGE": ((0.10, 0.48, 0.29), "Data recovery is infeasible, even with state-of-the-art laboratory techniques."),
    "CLEAR": ((0.72, 0.47, 0.10), "Data can't be recovered with ordinary tools; laboratory recovery may be possible."),
    "FAIL": ((0.71, 0.14, 0.09), "The drive was NOT confirmed sanitized. Don't release or reuse it."),
    "INCOMPLETE": ((0.40, 0.42, 0.46), "The job was interrupted. Data may remain; run WipeKey again."),
}
INTERFACES = {"nvme": "NVMe", "ata": "SATA", "sas": "SAS", "scsi": "SCSI", "mmc": "eMMC", "usb": "USB",
              "virtio": "Virtio"}

# Advance widths (1/1000 em) for ASCII 32..126; other characters use 556 (Helvetica) / 600 (Courier).
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556,
         556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778,
         722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278,
         278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
         556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
_HELV_B = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556,
           556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778,
           722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333,
           278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
           611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]
FONTS = {"R": ("Helvetica", _HELV), "B": ("Helvetica-Bold", _HELV_B), "C": ("Courier", None)}


def _latin(s):
    s = unicodedata.normalize("NFKC", "" if s is None else str(s)).replace("−", "-")
    return s.encode("cp1252", "replace").decode("cp1252")


def _esc(s):
    return _latin(s).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def width(text, font="R", size=10):
    table = FONTS[font][1]
    if table is None:
        return len(text) * 600 * size / 1000
    return sum(table[ord(ch) - 32] if 32 <= ord(ch) <= 126 else 556 for ch in text) * size / 1000


def wrap(text, font, size, maxw):
    """Word-wrap to maxw points; words longer than a line (hashes, paths) are broken."""
    out = []
    for para in _latin(text).split("\n"):
        line = ""
        for word in para.split(" "):
            cand = f"{line} {word}" if line else word
            if width(cand, font, size) <= maxw:
                line = cand
                continue
            if line:
                out.append(line)
            while width(word, font, size) > maxw:
                n = len(word)
                while n > 1 and width(word[:n], font, size) > maxw:
                    n -= 1
                out.append(word[:n])
                word = word[n:]
            line = word
        out.append(line)
    return out


class Doc:
    def __init__(self, footer):
        self.footer = footer
        self.pages = []
        self.new_page()

    def new_page(self):
        self.pages.append([])
        self.y = H - M

    def ensure(self, h):
        if self.y - h < 44:        # footer sits at y=26
            self.new_page()

    # -- drawing primitives (PDF origin is bottom-left; self.y is the top of the next thing) --
    def text(self, x, y, s, font="R", size=10, color=INK):
        self.pages[-1].append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg BT /{font} {size} Tf "
                              f"{x:.1f} {y:.1f} Td ({_esc(s)}) Tj ET")

    def rect(self, x, y, w, h, color):
        self.pages[-1].append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")

    def hline(self, x, y, w, color=RULE, lw=0.6):
        self.pages[-1].append(f"{color[0]:.3f} {color[1]:.3f} {color[2]:.3f} RG {lw} w "
                              f"{x:.1f} {y:.1f} m {x + w:.1f} {y:.1f} l S")

    # -- layout blocks --
    def banner(self, title, subtitle, org):
        self.rect(0, H - 66, W, 66, NAVY)
        self.text(M, H - 34, title, "B", 17, WHITE)
        self.text(M, H - 51, subtitle, "R", 9, (0.78, 0.83, 0.90))
        if org:
            o = _latin(org)[:48]
            self.text(W - M - width(o, "B", 11), H - 34, o, "B", 11, WHITE)
        self.y = H - 66 - 18

    def result_box(self, result, reason=None):
        color, meaning = RESULT_STYLE.get(result, (GREY, ""))
        lines = wrap(meaning, "R", 10.5, CW - 175)
        h = max(50, 22 + 14 * len(lines))
        self.ensure(h)
        top = self.y
        self.rect(M, top - h, CW, h, color)
        fs = min(28.0, 128 / max(width(result, "B", 1), 0.1))
        self.text(M + 18, top - h / 2 - fs * 0.36, result, "B", round(fs, 1), WHITE)
        ty = top - (h - 14 * len(lines)) / 2 - 9
        for ln in lines:
            self.text(M + 165, ty, ln, "R", 10.5, WHITE)
            ty -= 14
        self.y = top - h - 10
        if reason:
            for ln in wrap(reason, "R", 9.5, CW):
                self.ensure(13)
                self.text(M, self.y - 9.5, ln, "R", 9.5, INK)
                self.y -= 13
        self.y -= 8

    def heading(self, title):
        self.ensure(40)
        self.y -= 4
        self.text(M, self.y - 10, title.upper(), "B", 9, NAVY)
        self.y -= 15
        self.hline(M, self.y, CW, NAVY, 1)
        self.y -= 7

    def fields(self, rows, x, w):
        """Label/value rows in a column; returns the height used. rows: [(label, value)]"""
        y = self.y
        lw = LABEL_W
        for label, value in rows:
            if value in (None, "", [], {}):
                continue
            lines = wrap(str(value), "R", 9.5, w - lw)
            self.text(x, y - 9.5, label, "R", 8.5, GREY)
            for ln in lines:
                self.text(x + lw, y - 9.5, ln, "R", 9.5, INK)
                y -= 12.5
            y -= 2
        return self.y - y

    def two_columns(self, left_title, left, right_title, right):
        colw = (CW - 24) / 2
        rows_h = 13 * (max(len(left), len(right)) + 2)
        self.ensure(min(rows_h, 300) + 30)
        top = self.y
        self.text(M, top - 10, left_title.upper(), "B", 9, NAVY)
        self.text(M + colw + 24, top - 10, right_title.upper(), "B", 9, NAVY)
        self.hline(M, top - 15, colw, NAVY, 1)
        self.hline(M + colw + 24, top - 15, colw, NAVY, 1)
        self.y = top - 23
        h1 = self.fields(left, M, colw)
        h2 = self.fields(right, M + colw + 24, colw)
        self.y -= max(h1, h2) + 6

    def rows(self, rows):
        h = self.fields_height(rows, CW)
        self.ensure(min(h, 400))
        used = self.fields(rows, M, CW)
        self.y -= used + 2

    def fields_height(self, rows, w):
        return sum(12.5 * len(wrap(str(v), "R", 9.5, w - LABEL_W)) + 2 for _, v in rows if v not in (None, "", [], {}))

    def para(self, text, size=9.5, color=INK, font="R"):
        for ln in wrap(text, font, size, CW):
            self.ensure(size + 4)
            self.text(M, self.y - size, ln, font, size, color)
            self.y -= size + 3.5
        self.y -= 3

    def mono(self, text, size=7.5, color=INK, indent=0):
        for ln in wrap(text, "C", size, CW - indent):
            self.ensure(size + 3)
            self.text(M + indent, self.y - size, ln, "C", size, color)
            self.y -= size + 2.5

    def table(self, cols, rows):
        """cols: [(title, width_fraction)]; rows: [[cell, ...]] with cell = str or (str, color)."""
        xs, x = [], M
        for _, frac in cols:
            xs.append(x)
            x += CW * frac
        ws = [CW * frac - 8 for _, frac in cols]
        self.ensure(40)
        self.rect(M, self.y - 18, CW, 18, PALE)
        for (title, _), cx in zip(cols, xs):
            self.text(cx + 4, self.y - 12.5, title, "B", 8.5, GREY)
        self.y -= 18
        for row in rows:
            cells = [c if isinstance(c, tuple) else (c, INK) for c in row]
            wrapped = [wrap(str(t), "R", 9, w) for (t, _), w in zip(cells, ws)]
            h = 8 + 12 * max(len(w) for w in wrapped)
            self.ensure(h)
            for (t, color), lines, cx in zip(cells, wrapped, xs):
                yy = self.y - 13
                for ln in lines:
                    self.text(cx + 4, yy, ln, "B" if color != INK else "R", 9, color)
                    yy -= 12
            self.y -= h
            self.hline(M, self.y, CW)
        self.y -= 10

    def signature_lines(self):
        self.ensure(40)
        self.y -= 20
        half = (CW - 40) / 2
        self.hline(M, self.y, half, INK, 0.7)
        self.hline(M + half + 40, self.y, half, INK, 0.7)
        self.text(M, self.y - 11, "Operator signature", "R", 8.5, GREY)
        self.text(M + half + 40, self.y - 11, "Date", "R", 8.5, GREY)
        self.y -= 20

    def render(self):
        objs = []

        def add(b):
            objs.append(b)
            return len(objs)

        fonts = {k: add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
                 for k, (name, _) in FONTS.items()}
        font_res = " ".join(f"/{k} {v} 0 R" for k, v in fonts.items())
        pages_id = len(objs) + 1 + 2 * len(self.pages)
        kids = []
        n = len(self.pages)
        for i, ops in enumerate(self.pages, 1):
            foot = f"{self.footer}   |   Page {i} of {n}"
            ops = ops + [f"{GREY[0]} {GREY[1]} {GREY[2]} rg BT /R 7.5 Tf {M} 26 Td ({_esc(foot)}) Tj ET"]
            stream = "\n".join(ops).encode("cp1252", "replace")
            c = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {W} {H}] "
                            f"/Resources << /Font << {font_res} >> >> /Contents {c} 0 R >>".encode()))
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


# ---- formatting helpers ----
def size_text(n):
    try:
        n = float(n)
    except (TypeError, ValueError):
        return None
    for unit in ("bytes", "KB", "MB", "GB", "TB", "PB"):
        if n < 1000 or unit == "PB":
            return f"{n:.0f} {unit}" if unit == "bytes" else f"{n:.1f} {unit}"
        n /= 1000


def when(utc, offset_hours):
    """'Dec 1, 2026 10:12 PM (UTC-6)  |  2026-12-02 04:12 UTC'"""
    try:
        t = datetime.datetime.strptime(utc, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return utc
    try:
        off = float(offset_hours or 0)
    except (TypeError, ValueError):
        off = 0.0
    local = t + datetime.timedelta(hours=off)
    hh = int(local.strftime("%I"))
    tz = "UTC" if not off else f"UTC{off:+g}"
    return (f"{local.strftime('%b')} {local.day}, {local.year} {hh}:{local.strftime('%M %p')} ({tz})"
            + ("" if not off else f"\n{t.strftime('%Y-%m-%d %H:%M')} UTC"))


def cap(s):
    s = (s or "").strip()
    return s[:1].upper() + s[1:]


def yesno(v):
    return None if v is None else ("Yes" if v else "No")


def _integrity(d, integ):
    items = [(label, integ[key]) for label, key in
             (("Record SHA-256", "record_sha256"), ("Signature", "signature"),
              ("Signing key", "key_fingerprint"), ("Previous record", "prev_record_sha256")) if integ.get(key)]
    note = ("This PDF is a readable copy. The signed record is the .json file with the same name; check it "
            "with verify-cert.py and the organization's public key.")
    lines = [wrap(v, "C", 7, CW - LABEL_W) for _, v in items]
    d.ensure(36 + 11 * len(wrap(note, "R", 8, CW)) + sum(9.5 * len(ls) + 3 for ls in lines))
    d.heading("Record integrity")
    d.para(note, 8, GREY)
    for (label, _), ls in zip(items, lines):
        d.text(M, d.y - 7.5, label, "R", 7.5, GREY)
        for ln in ls:
            d.text(M + LABEL_W, d.y - 7.5, ln, "C", 7, INK)
            d.y -= 9.5
        d.y -= 3


# ---- documents ----
def render(rec, kind="cert"):
    if kind == "host":
        return _host(rec)
    c, org, h, dr = rec["certificate"], rec.get("org") or {}, rec.get("host") or {}, rec.get("drive") or {}
    pol, op, a = rec.get("policy") or {}, rec.get("operation") or {}, rec.get("assurance") or {}
    off = org.get("utc_offset_hours")
    d = Doc(f"WipeKey {c.get('wipekey_build_id') or ''}   |   Certificate {c.get('cert_id')}")
    d.banner("Certificate of Media Sanitization",
             "  |  ".join(pol.get("standard_refs") or ["NIST SP 800-88 Rev. 2"]), org.get("name"))
    result = pol.get("achieved") or "-"
    why = cap(pol.get("reason"))
    d.result_box(result, (why if result in ("FAIL", "INCOMPLETE") else f"Why not PURGE: {why}")
                 if why and result != "PURGE" else None)

    sed = dr.get("sed_type")
    d.two_columns(
        "Drive", [("Model", dr.get("model")), ("Serial number", dr.get("serial")),
                  ("Manufacturer", dr.get("manufacturer")), ("Capacity", size_text(dr.get("capacity_bytes"))),
                  ("Interface", INTERFACES.get(dr.get("interface"), dr.get("interface"))),
                  ("Media type", dr.get("media_type")), ("Firmware", dr.get("firmware")),
                  ("Self-encrypting", sed if sed and sed != "none" else "No"),
                  ("BitLocker", "Was on the drive before the wipe" if dr.get("bitlocker_detected") else None)],
        "Computer", [("Asset tag", h.get("asset_tag")),
                     ("Make / model", " ".join(x for x in (h.get("make"), h.get("model")) if x)
                      if h.get("model") and h.get("make") and not h["model"].startswith(h["make"]) else h.get("model")),
                     ("Serial number", h.get("serial")), ("Operator", org.get("operator")),
                     ("Organization", org.get("name")), ("Location", org.get("location")),
                     ("Power at start", h.get("power_at_start"))])

    d.heading("Sanitization")
    d.rows([("Date", when(c.get("issued_utc"), off)), ("Method", op.get("technique")),
            ("Disposition note", rec.get("disposition_note"))])
    attempts = op.get("attempts") or []
    if attempts:
        d.ensure(30)
        d.text(M, d.y - 8.5, "Commands sent to the drive", "R", 8.5, GREY)
        d.y -= 14
        for i, at in enumerate(attempts, 1):
            d.para(f"{i}. {at.get('technique')}: {at.get('result')}" + (f" ({at['note']})" if at.get("note") else ""),
                   9)
            for cmd in at.get("commands") or []:
                d.mono(f"$ {cmd.get('command')}   [exit {cmd.get('exit_code')}]", 7.5, INK, 12)
            d.y -= 2

    d.heading("Verification")
    passed = a.get("result") == "pass"
    d.rows([("Result", ("Passed" if passed else "Failed") if a.get("result") in ("pass", "fail") else cap(a.get("result"))),
            ("How", (a.get("method") or "").capitalize() or None),
            ("Data checked", f"{a.get('coverage_pct')}% of the sampled areas readable after the erase"
             if a.get("coverage_pct") is not None else None),
            ("Data found", (a.get("observed_pattern") or "").capitalize() or None),
            ("Read errors", a.get("read_errors")),
            ("Full read-back", "Yes, every sector was read back" if op.get("full_readback") else None)])
    for f in a.get("failures") or []:
        d.para("Failure: " + f, 9, RESULT_STYLE["FAIL"][0])
    if a.get("statement"):
        d.para(a["statement"], 8.5, GREY)
    d.signature_lines()
    _integrity(d, rec.get("integrity") or {})
    return d.render()


def _host(rec):
    h, org = rec.get("host") or {}, rec.get("org") or {}
    off = org.get("utc_offset_hours")
    d = Doc(f"WipeKey {rec.get('wipekey_build_id') or ''}   |   Computer record {rec.get('host_record_id')}")
    d.banner("Computer Sanitization Summary", "Every internal drive in this computer and its result",
             org.get("name"))
    res = rec.get("host_result") or "-"
    d.result_box(res, "The computer's result is the weakest result of any of its drives.")
    d.two_columns(
        "Computer", [("Asset tag", h.get("asset_tag")), ("Make", h.get("make")), ("Model", h.get("model")),
                     ("Serial number", h.get("serial")), ("Power at start", h.get("power_at_start"))],
        "Job", [("Date", when(rec.get("issued_utc"), off)), ("Operator", rec.get("operator")),
                ("Organization", org.get("name")),
                ("Drives", f"{rec.get('drives_detected')} found, {rec.get('drive_count_entered')} expected")])
    d.heading("Drives")
    rows = []
    for dr in rec.get("drives") or []:
        r = dr.get("result") or "-"
        rows.append([(r, RESULT_STYLE.get(r, (INK,))[0]), dr.get("model") or "", dr.get("serial") or "",
                     size_text(dr.get("capacity_bytes")) or "", cap(dr.get("reason"))])
    d.table([("Result", 0.13), ("Model", 0.35), ("Serial number", 0.22), ("Capacity", 0.11), ("Notes", 0.19)], rows)
    d.para("Each drive has its own certificate in this folder, with the method used and how it was verified.",
           8.5, GREY)
    if rec.get("bios_changes"):
        d.heading("BIOS changes to undo before the computer leaves")
        for b in rec["bios_changes"]:
            d.para("-  " + b)
    if rec.get("disposition_note"):
        d.heading("Disposition note")
        d.para(rec["disposition_note"])
    d.signature_lines()
    _integrity(d, rec.get("integrity") or {})
    return d.render()
