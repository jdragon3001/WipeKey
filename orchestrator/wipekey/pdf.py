"""PDF certificates for people (the JSON next to each PDF is the canonical, signed record).

Self-contained PDF 1.4 writer (standard Helvetica/Courier fonts, the BinaryHeart logo as an embedded image),
so the boot image needs no libraries. Letter size; text is measured so nothing overlaps or runs off the page.
Styled after binaryheart.org: plain white page, brand logo and colors, bold near-black headings.
"""
import base64
import datetime
import unicodedata
import zlib

from . import logo_data

W, H = 612, 792
M = 46                      # page margin
CW = W - 2 * M              # content width
LABEL_W = 84                # label column in field lists
BOTTOM = 52                 # lowest y for content; the footer sits below

# binaryheart.org palette
BH_RED = (1.0, 0.0, 0.251)          # #ff0040 "Binary"
BH_BLUE = (0.184, 0.290, 0.439)     # #2f4a70 "Heart"
NAVY = (0.098, 0.224, 0.380)        # #193961 buttons
INK = (0.067, 0.094, 0.153)         # #111827 headings / values
BODY = (0.294, 0.333, 0.388)        # #4b5563 body text
MUTED = (0.420, 0.447, 0.502)       # #6b7280 labels
LINE = (0.898, 0.906, 0.922)        # #e5e7eb borders
CARD = (0.976, 0.980, 0.984)        # #f9fafb card fill
CODE = (0.953, 0.957, 0.965)        # #f3f4f6 code block
WHITE = (1, 1, 1)
RESULT_STYLE = {
    "PURGE": ((0.082, 0.592, 0.204), "Data recovery is infeasible, even with state-of-the-art laboratory techniques."),
    "CLEAR": ((0.949, 0.478, 0.141), "Data can't be recovered with ordinary tools; laboratory recovery may be possible."),
    "FAIL": (BH_RED, "The drive was NOT confirmed sanitized. Don't release or reuse it."),
    "INCOMPLETE": (MUTED, "The job was interrupted. Data may remain; run WipeKey again."),
}
INTERFACES = {"nvme": "NVMe", "ata": "SATA", "sas": "SAS", "scsi": "SCSI", "mmc": "eMMC", "usb": "USB",
              "virtio": "Virtio"}
TAGLINE = "Student-run electronics recycling  |  binaryheart.org"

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


def tint(color, amount):
    """Mix a color with white (amount = share of the color)."""
    return tuple(1 - (1 - c) * amount for c in color)


def _rgb(c):
    return f"{c[0]:.3f} {c[1]:.3f} {c[2]:.3f}"


def _rrect(x, y, w, h, r):
    k = 0.5523 * r
    return (f"{x + r:.1f} {y:.1f} m {x + w - r:.1f} {y:.1f} l "
            f"{x + w - r + k:.1f} {y:.1f} {x + w:.1f} {y + r - k:.1f} {x + w:.1f} {y + r:.1f} c "
            f"{x + w:.1f} {y + h - r:.1f} l "
            f"{x + w:.1f} {y + h - r + k:.1f} {x + w - r + k:.1f} {y + h:.1f} {x + w - r:.1f} {y + h:.1f} c "
            f"{x + r:.1f} {y + h:.1f} l "
            f"{x + r - k:.1f} {y + h:.1f} {x:.1f} {y + h - r + k:.1f} {x:.1f} {y + h - r:.1f} c "
            f"{x:.1f} {y + r:.1f} l "
            f"{x:.1f} {y + r - k:.1f} {x + r - k:.1f} {y:.1f} {x + r:.1f} {y:.1f} c h")


class Doc:
    def __init__(self, footer):
        self.footer = footer
        self.pages = []
        self.new_page()

    def new_page(self):
        self.pages.append([f"1 1 1 rg 0 0 {W} {H} re f"])   # opaque white page
        self.y = H - M
        if len(self.pages) > 1:     # continuation page: small brand mark instead of the full header
            lw = self.logo(M, self.y - 16, 16)
            self.text(M + lw + 6, self.y - 12, "Binary", "B", 10, BH_RED)
            self.text(M + lw + 6 + width("Binary", "B", 10), self.y - 12, "Heart", "B", 10, BH_BLUE)
            self.text(W - M - width("continued", "R", 8.5), self.y - 12, "continued", "R", 8.5, MUTED)
            self.y -= 34

    def ensure(self, h):
        if self.y - h < BOTTOM:
            self.new_page()

    # -- primitives (PDF origin is bottom-left; self.y is the top of the next block) --
    def text(self, x, y, s, font="R", size=10, color=INK):
        self.pages[-1].append(f"{_rgb(color)} rg BT /{font} {size} Tf {x:.1f} {y:.1f} Td ({_esc(s)}) Tj ET")

    def box(self, x, y, w, h, r, fill, stroke=None, lw=0.8):
        if stroke:
            self.pages[-1].append(f"{_rgb(fill)} rg {_rgb(stroke)} RG {lw} w {_rrect(x, y, w, h, r)} B")
        else:
            self.pages[-1].append(f"{_rgb(fill)} rg {_rrect(x, y, w, h, r)} f")

    def hline(self, x, y, w, color=LINE, lw=0.8):
        self.pages[-1].append(f"{_rgb(color)} RG {lw} w {x:.1f} {y:.1f} m {x + w:.1f} {y:.1f} l S")

    def logo(self, x, y, h):
        w = h * logo_data.WIDTH / logo_data.HEIGHT
        self.pages[-1].append(f"q {w:.2f} 0 0 {h:.2f} {x:.1f} {y:.1f} cm /Logo Do Q")
        return w

    # -- blocks --
    def header(self, title, subtitle):
        top = self.y
        lw = self.logo(M, top - 30, 30)
        x = M + lw + 9
        self.text(x, top - 21, "Binary", "B", 17, BH_RED)
        self.text(x + width("Binary", "B", 17), top - 21, "Heart", "B", 17, BH_BLUE)
        site = "binaryheart.org"
        self.text(W - M - width(site, "R", 9), top - 19, site, "R", 9, MUTED)
        self.y = top - 48
        self.text(M, self.y - 22, title, "B", 23, INK)
        self.y -= 34
        self.text(M, self.y - 10, subtitle, "R", 9.5, BODY)
        self.y -= 22

    def result_card(self, result, reason=None):
        color, meaning = RESULT_STYLE.get(result, (MUTED, ""))
        fs = min(26.0, 120 / max(width(result, "B", 1), 0.1))
        tx = M + 22 + width(result, "B", fs) + 22
        lines = wrap(meaning, "B", 10.5, W - M - 18 - tx)
        extra = wrap(reason, "R", 9.5, W - M - 18 - tx) if reason else []
        inner = 13.5 * len(lines) + (5 + 12.5 * len(extra) if extra else 0)
        h = max(54, inner + 26)
        self.ensure(h)
        top = self.y
        self.box(M, top - h, CW, h, 14, tint(color, 0.09), tint(color, 0.35))
        self.text(M + 22, top - h / 2 - fs * 0.36, result, "B", round(fs, 1), color)
        ty = top - (h - inner) / 2 - 10
        for ln in lines:
            self.text(tx, ty, ln, "B", 10.5, INK)
            ty -= 13.5
        ty -= 5
        for ln in extra:
            self.text(tx, ty + 2, ln, "R", 9.5, BODY)
            ty -= 12.5
        self.y = top - h - 10

    def heading(self, title):
        self.ensure(50)
        self.y -= 4
        self.text(M, self.y - 12, title, "B", 13, INK)
        self.y -= 20

    def fields(self, rows, x, w, lw=LABEL_W):
        """Label/value rows in a column; returns the height used."""
        y = self.y
        for label, value in rows:
            if value in (None, "", [], {}):
                continue
            self.text(x, y - 9.5, label, "R", 8.5, MUTED)
            for ln in wrap(str(value), "R", 9.5, w - lw):
                self.text(x + lw, y - 9.5, ln, "R", 9.5, INK)
                y -= 12.5
            y -= 2.5
        return self.y - y

    @staticmethod
    def fields_height(rows, w, lw=LABEL_W):
        return sum(12.5 * len(wrap(str(v), "R", 9.5, w - lw)) + 2.5
                   for _, v in rows if v not in (None, "", [], {}))

    def cards(self, left_title, left, right_title, right, split=0.5):
        gap, pad, lw = 14, 14, 74
        widths = ((CW - gap) * split, (CW - gap) * (1 - split))
        h = 32 + max(self.fields_height(left, widths[0] - 2 * pad, lw),
                     self.fields_height(right, widths[1] - 2 * pad, lw)) + 6
        self.ensure(h)
        top = self.y
        x = M
        for (title, rows), colw in zip(((left_title, left), (right_title, right)), widths):
            self.box(x, top - h, colw, h, 10, WHITE, LINE)
            self.text(x + pad, top - 20, title, "B", 11, INK)
            self.y = top - 29
            self.fields(rows, x + pad, colw - 2 * pad, lw)
            x += colw + gap
        self.y = top - h - 8

    def rows(self, rows):
        self.ensure(min(self.fields_height(rows, CW), 400))
        self.y -= self.fields(rows, M, CW) + 2

    def para(self, text, size=9.5, color=BODY, font="R"):
        for ln in wrap(text, font, size, CW):
            self.ensure(size + 4)
            self.text(M, self.y - size, ln, font, size, color)
            self.y -= size + 3.5
        self.y -= 3

    def code(self, lines_text, size=7.5):
        lines = [ln for t in lines_text for ln in wrap(t, "C", size, CW - 24)]
        h = 14 + (size + 2.5) * len(lines)
        self.ensure(min(h, 300))
        top = self.y
        self.box(M, top - h, CW, h, 8, CODE)
        y = top - 7 - size
        for ln in lines:
            self.text(M + 12, y, ln, "C", size, INK)
            y -= size + 2.5
        self.y = top - h - 8

    def table(self, cols, rows):
        """cols: [(title, width_fraction)]; rows: [[cell, ...]] with cell = str or (str, color)."""
        xs, x = [], M
        for _, frac in cols:
            xs.append(x)
            x += CW * frac
        ws = [CW * frac - 12 for _, frac in cols]
        self.ensure(46)
        self.box(M, self.y - 22, CW, 22, 8, CARD, LINE)
        for (title, _), cx in zip(cols, xs):
            self.text(cx + 10, self.y - 14.5, title, "B", 8.5, MUTED)
        self.y -= 22
        for row in rows:
            cells = [c if isinstance(c, tuple) else (c, INK) for c in row]
            wrapped = [wrap(str(t), "R", 9, w) for (t, _), w in zip(cells, ws)]
            h = 10 + 12 * max(len(w) for w in wrapped)
            self.ensure(h)
            for (t, color), lines, cx in zip(cells, wrapped, xs):
                yy = self.y - 15
                for ln in lines:
                    self.text(cx + 10, yy, ln, "B" if color != INK else "R", 9, color)
                    yy -= 12
            self.y -= h
            self.hline(M + 6, self.y, CW - 12)
        self.y -= 12

    def signature_lines(self):
        self.ensure(36)
        self.y -= 16
        half = (CW - 40) / 2
        self.hline(M, self.y, half, INK, 0.7)
        self.hline(M + half + 40, self.y, half, INK, 0.7)
        self.text(M, self.y - 11, "Operator signature", "R", 8.5, MUTED)
        self.text(M + half + 40, self.y - 11, "Date", "R", 8.5, MUTED)
        self.y -= 22

    # -- output --
    def render(self):
        objs = []

        def add(b):
            objs.append(b)
            return len(objs)

        fonts = {k: add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
                 for k, (name, _) in FONTS.items()}
        alpha = base64.b64decode(logo_data.ALPHA_ZLIB_B64)
        smask = add(f"<< /Type /XObject /Subtype /Image /Width {logo_data.WIDTH} /Height {logo_data.HEIGHT} "
                    f"/ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {len(alpha)} >>\n"
                    .encode() + b"stream\n" + alpha + b"\nendstream")
        rgb = base64.b64decode(logo_data.RGB_ZLIB_B64)
        logo = add(f"<< /Type /XObject /Subtype /Image /Width {logo_data.WIDTH} /Height {logo_data.HEIGHT} "
                   f"/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /FlateDecode /SMask {smask} 0 R "
                   f"/Length {len(rgb)} >>\n".encode() + b"stream\n" + rgb + b"\nendstream")
        res = (f"/Font << {' '.join(f'/{k} {v} 0 R' for k, v in fonts.items())} >> "
               f"/XObject << /Logo {logo} 0 R >>")
        pages_id = len(objs) + 1 + 2 * len(self.pages)
        kids, n = [], len(self.pages)
        for i, ops in enumerate(self.pages, 1):
            right = f"Page {i} of {n}"
            foot = [f"{_rgb(LINE)} RG 0.8 w {M} 40 m {W - M} 40 l S",
                    f"{_rgb(BH_RED)} rg BT /B 7.5 Tf {M} 27 Td (Binary) Tj ET",
                    f"{_rgb(BH_BLUE)} rg BT /B 7.5 Tf {M + width('Binary', 'B', 7.5):.1f} 27 Td (Heart) Tj ET",
                    f"{_rgb(MUTED)} rg BT /R 7.5 Tf {M + width('BinaryHeart  ', 'B', 7.5):.1f} 27 Td "
                    f"({_esc('|  ' + TAGLINE + '  |  ' + self.footer)}) Tj ET",
                    f"{_rgb(MUTED)} rg BT /R 7.5 Tf {W - M - width(right, 'R', 7.5):.1f} 27 Td ({right}) Tj ET"]
            stream = "\n".join(ops + foot).encode("cp1252", "replace")
            c = add(b"<< /Length %d >>\nstream\n" % len(stream) + stream + b"\nendstream")
            kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {W} {H}] "
                            f"/Resources << {res} >> /Contents {c} 0 R >>".encode()))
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
    """'Dec 1, 2026 10:12 PM (UTC-6)' plus the UTC time on a second line."""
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


def _integrity(d, integ):
    items = [(label, integ[key]) for label, key in
             (("Record SHA-256", "record_sha256"), ("Signature", "signature"),
              ("Signing key", "key_fingerprint"), ("Previous record", "prev_record_sha256")) if integ.get(key)]
    note = "Readable copy. The signed record is the .json file with the same name; check it with verify-cert.py."
    note_lines = wrap(note, "R", 8, CW)
    lines = [wrap(v, "C", 6.8, CW - LABEL_W) for _, v in items]
    d.ensure(18 + 11.5 * len(note_lines) + 3 + sum(9 * len(ls) + 2.5 for ls in lines))
    d.text(M, d.y - 9, "Record integrity", "B", 10, INK)
    d.y -= 18
    d.para(note, 8, MUTED)
    for (label, _), ls in zip(items, lines):
        d.text(M, d.y - 7, label, "R", 7.5, MUTED)
        for ln in ls:
            d.text(M + LABEL_W, d.y - 7, ln, "C", 6.8, BODY)
            d.y -= 9
        d.y -= 2.5


def _why(result, reason):
    why = cap(reason)
    if not why or result == "PURGE":
        return None
    return why if result in ("FAIL", "INCOMPLETE") else f"Why not PURGE: {why}"


# ---- documents ----
def render(rec, kind="cert"):
    if kind == "host":
        return _host(rec)
    c, org, h, dr = rec["certificate"], rec.get("org") or {}, rec.get("host") or {}, rec.get("drive") or {}
    pol, op, a = rec.get("policy") or {}, rec.get("operation") or {}, rec.get("assurance") or {}
    off = org.get("utc_offset_hours")
    d = Doc(f"Certificate {c.get('cert_id')}")
    d.header("Certificate of Media Sanitization",
             "  |  ".join(pol.get("standard_refs") or ["NIST SP 800-88 Rev. 2"]))
    result = pol.get("achieved") or "-"
    d.result_card(result, _why(result, pol.get("reason")))

    sed = dr.get("sed_type")
    make_model = h.get("model")
    if h.get("make") and make_model and not make_model.startswith(h["make"]):
        make_model = f"{h['make']} {make_model}"
    d.cards(
        "Drive", [("Model", dr.get("model")), ("Serial number", dr.get("serial")),
                  ("Manufacturer", dr.get("manufacturer")), ("Capacity", size_text(dr.get("capacity_bytes"))),
                  ("Interface", INTERFACES.get(dr.get("interface"), dr.get("interface"))),
                  ("Media type", dr.get("media_type")), ("Firmware", dr.get("firmware")),
                  ("Self-encrypting", sed if sed and sed != "none" else "No"),
                  ("BitLocker", "Was on the drive before the wipe" if dr.get("bitlocker_detected") else None)],
        "Computer", [("Asset tag", h.get("asset_tag")), ("Make / model", make_model),
                     ("Serial number", h.get("serial")), ("Operator", org.get("operator")),
                     ("Organization", org.get("name")), ("Location", org.get("location")),
                     ("Power at start", h.get("power_at_start"))], split=0.55)

    d.heading("Sanitization")
    d.rows([("Date", when(c.get("issued_utc"), off)), ("Method", op.get("technique")),
            ("Disposition note", rec.get("disposition_note"))])
    attempts = op.get("attempts") or []
    if attempts:
        d.ensure(30)
        d.text(M, d.y - 8.5, "Commands sent to the drive", "R", 8.5, MUTED)
        d.y -= 14
        code = []
        for i, at in enumerate(attempts, 1):
            code.append(f"# {i}. {at.get('technique')}: {at.get('result')}"
                        + (f" ({at['note']})" if at.get("note") else ""))
            code += [f"$ {cmd.get('command')}   [exit {cmd.get('exit_code')}]" for cmd in at.get("commands") or []]
        d.code(code)

    d.heading("Verification")
    passed = a.get("result") == "pass"
    d.rows([("Result", ("Passed" if passed else "Failed") if a.get("result") in ("pass", "fail")
             else cap(a.get("result"))),
            ("How", cap(a.get("method")) or None),
            ("Data checked", f"{a.get('coverage_pct')}% of the sampled areas readable after the erase"
             if a.get("coverage_pct") is not None else None),
            ("Data found", cap(a.get("observed_pattern")) or None),
            ("Read errors", a.get("read_errors")),
            ("Full read-back", "Yes, every sector was read back" if op.get("full_readback") else None)])
    for f in a.get("failures") or []:
        d.para("Failure: " + f, 9, BH_RED)
    if a.get("statement"):
        d.para(a["statement"], 8.5, MUTED)
    d.signature_lines()
    _integrity(d, rec.get("integrity") or {})
    return d.render()


def _host(rec):
    h, org = rec.get("host") or {}, rec.get("org") or {}
    off = org.get("utc_offset_hours")
    d = Doc(f"Computer record {rec.get('host_record_id')}")
    d.header("Computer Sanitization Summary", "Every internal drive in this computer and its result")
    res = rec.get("host_result") or "-"
    d.result_card(res, "This computer's result is the weakest result of any of its drives.")
    d.cards(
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
           8.5, MUTED)
    if rec.get("bios_changes"):
        d.heading("BIOS changes to undo before the computer leaves")
        for b in rec["bios_changes"]:
            d.para("-  " + b, 9.5, INK)
    if rec.get("disposition_note"):
        d.heading("Disposition note")
        d.para(rec["disposition_note"], 9.5, INK)
    d.signature_lines()
    _integrity(d, rec.get("integrity") or {})
    return d.render()
