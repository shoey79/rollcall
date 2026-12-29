"""Monthly report (1.147, owner's 26 Dec list item 5; "1&2" on 28 Dec): uptime, patching, backups, certificates,
vulnerabilities and changes for a month, as a PDF, emailed on the 1st and downloadable from Manage -> Monthly report.

History is kept for a week by default, so each finished day is rolled up here as it ends (uptime and outages per
device, time OK / not OK for the checks the report covers, actions done, Administrators changes). The report for a
month is those days, plus how things stand when it's made (what's waiting now, certificates due, vulnerabilities).

The PDF is written here with the standard Helvetica fonts: the add-on has no PDF library, and a report needs only text,
tables and a few coloured marks.
"""
from __future__ import annotations

import json
import zlib
from datetime import datetime

import privfile

KEEP_MONTHS = 13
# The agent checks the report follows over the month: key -> heading
CHECKS = {"updates": "Updates", "featureupd": "Feature update", "backups": "Backups"}
CERT_DAYS = 60   # certificates due within this many days are listed


class Store:
    """{"months": {"YYYY-MM": {"days": [...], "hosts": {key: {...}}, "actions": {label: {state: n}}, "admins": [...]}},
    "rolled": "YYYY-MM-DD" (the last day rolled up), "sent": "YYYY-MM" (the last month emailed), "settings": {...}}"""

    def __init__(self, path):
        self.path = path
        try:
            self.data = json.loads(path.read_text())
            if not isinstance(self.data, dict):
                raise ValueError
        except (OSError, ValueError):
            self.data = {}
        self.data.setdefault("months", {})
        self.data.setdefault("settings", {})

    def save(self) -> None:
        months = self.data["months"]
        for m in sorted(months)[:-KEEP_MONTHS]:
            del months[m]
        privfile.write(self.path, json.dumps(self.data, separators=(",", ":")))

    def add_day(self, day: str, hosts: dict, actions: dict, admins: list) -> None:
        """One finished day: hosts {key: {"name", "up", "down", "outages", "longest", "checks": {ck: [ok, bad]}}}."""
        if not hosts and not actions and not admins and day[:7] not in self.data["months"]:
            self.data["rolled"] = day     # nothing to report (before Rollcall had any devices): no month for it yet
            return
        m = self.data["months"].setdefault(day[:7], {"days": [], "hosts": {}, "actions": {}, "admins": []})
        if day in m["days"]:
            return
        m["days"] = sorted(m["days"] + [day])
        for key, h in hosts.items():
            t = m["hosts"].setdefault(key, {"name": h["name"], "up": 0.0, "down": 0.0, "outages": 0, "longest": 0.0, "checks": {}})
            t["name"] = h["name"]
            t["up"] += h["up"]
            t["down"] += h["down"]
            t["outages"] += h["outages"]
            t["longest"] = max(t["longest"], h["longest"])
            for ck, (ok, bad) in h["checks"].items():
                c = t["checks"].setdefault(ck, [0.0, 0.0])
                c[0] += ok
                c[1] += bad
        for label, states in actions.items():
            a = m["actions"].setdefault(label, {})
            for st, n in states.items():
                a[st] = a.get(st, 0) + n
        m["admins"] = (m["admins"] + admins)[-200:]
        self.data["rolled"] = day


def pct(up: float, down: float) -> float | None:
    return round(100.0 * up / (up + down), 2) if up + down > 0 else None


def dur(s: float) -> str:
    s = int(s)
    if s < 60:
        return f"{s}s"
    if s < 3600:
        return f"{s // 60}m"
    if s < 86400:
        return f"{s // 3600}h {s % 3600 // 60:02d}m"
    return f"{s // 86400}d {s % 86400 // 3600}h"


def month_name(m: str) -> str:
    return datetime.strptime(m, "%Y-%m").strftime("%B %Y")


def build(month: str, rolled: dict | None, now_state: dict, made: datetime) -> dict:
    """The report's content, for the PDF and the email: {"title", "covers", "stats": [(value, label, tone)],
    "sections": [(heading, intro, columns, widths, rows)]}, each row [(text, tone or None), ...]."""
    m = rolled or {"days": [], "hosts": {}, "actions": {}, "admins": []}
    days = m["days"]
    covers = (f"{datetime.strptime(days[0], '%Y-%m-%d').strftime('%d %b')} to {datetime.strptime(days[-1], '%Y-%m-%d').strftime('%d %b %Y')}"
              f" ({len(days)} day{'s' if len(days) != 1 else ''})" if days else "no finished days yet")
    hosts = m["hosts"]
    up = sum(h["up"] for h in hosts.values())
    down = sum(h["down"] for h in hosts.values())
    overall = pct(up, down)
    sections = []

    # Uptime: worst first; those never down summed up in the intro
    rows, perfect = [], 0
    for key, h in sorted(hosts.items(), key=lambda kv: (pct(kv[1]["up"], kv[1]["down"]) if pct(kv[1]["up"], kv[1]["down"]) is not None else 101, kv[1]["name"].lower())):
        p = pct(h["up"], h["down"])
        if p is None:
            continue
        if h["down"] < 60:
            perfect += 1
            continue
        tone = "red" if p < 99 else "amber" if p < 99.9 else "green"
        rows.append([(h["name"], None), (f"{p:.2f}%", tone), (dur(h["down"]), None), (str(h["outages"]), None), (dur(h["longest"]) if h["longest"] else "", None)])
    sections.append(("Uptime", f"{perfect} device{'s were' if perfect != 1 else ' was'} up all the time it was checked."
                     + (" These had time down, worst first:" if rows else ""),
                     ["Device", "Uptime", "Down for", "Outages", "Longest"], [200, 70, 80, 60, 80], rows))

    # The security score (1.149): by area, then the devices with the most to fix
    sec = now_state.get("security") or {}
    if sec.get("score") is not None:
        lm = sec.get("last_month")
        tone = (lambda p: "green" if p >= 90 else "amber" if p >= 70 else "red")
        rows = [[(a["label"], None), (f"{a['score']}%", tone(a["score"])), (f"{a['passed']} of {a['counted']}", None)] for a in sec.get("areas") or []]
        sections.append(("Security", f"{sec['score']}% of the security checks on {sec.get('devices', 0)} devices passed when this was made"
                         + (f", against {lm}% last month" if lm is not None else "") + ". Only checks a device can do count; one acknowledged as "
                         "not applying, or held back on purpose, counts as passed.", ["Area", "Passed", "Checks"], [250, 80, 120], rows))
        rows = [[(d["name"], None), (f"{d['score']}%", tone(d["score"])), ("; ".join(g["text"][:90] for g in (d.get("gaps") or [])[:3]), None)] for d in sec.get("worst") or []]
        if rows:
            sections.append(("Security: most to fix", "The devices with the lowest scores, and their biggest gaps.", ["Device", "Score", "Biggest gaps"], [130, 55, 305], rows))

    # Patching, backups: how long each check wasn't OK this month, and how it stands now
    for ck, heading, intro in (("updates", "Patching", "Devices whose updates check was red for part of the month, or isn't OK now."),
                               ("featureupd", "Feature updates", "Windows PCs not on the newest version they could have."),
                               ("backups", "Backups", "Devices whose backups check was red for part of the month, or isn't OK now.")):
        rows = []
        names = {k: h["name"] for k, h in hosts.items()}
        names.update({k: v["name"] for k, v in now_state.get("checks", {}).get(ck, {}).items()})
        for key in sorted(names, key=lambda k: names[k].lower()):
            ok, bad = (hosts.get(key) or {}).get("checks", {}).get(ck, [0.0, 0.0])
            cur = now_state.get("checks", {}).get(ck, {}).get(key)
            if bad < 60 and not (cur and cur["tone"] != "green"):
                continue
            p = pct(ok, bad)
            rows.append([(names[key], None), (f"{p:.1f}%" if p is not None else "", "red" if p is not None and p < 90 else "amber" if p is not None and p < 100 else None),
                         ((cur or {}).get("state", ""), (cur or {}).get("tone")), ((cur or {}).get("detail", ""), None)])
        have = any(ck in (h.get("checks") or {}) for h in hosts.values()) or now_state.get("checks", {}).get(ck)
        if have:
            sections.append((heading, intro if rows else "All OK all month.", ["Device", "Not red", "Now", "Detail"], [130, 55, 60, 245], rows))

    # Certificates due
    rows = [[(c["name"], None), (c["cert"], None), (c["until"], "red" if c["days"] < 14 else "amber"), (f"{c['days']} days" if c["days"] >= 0 else "expired", "red" if c["days"] < 14 else "amber")]
            for c in sorted(now_state.get("certs", []), key=lambda c: c["days"])]
    sections.append(("Certificates", f"Due within {CERT_DAYS} days, as Rollcall's certificate checks see them." if rows else f"None due within {CERT_DAYS} days.",
                     ["Device", "Certificate", "Expires", "In"], [140, 190, 90, 70], rows))

    # Vulnerabilities now
    vulns = sorted(now_state.get("vulns", []), key=lambda v: (not v["exploited"], -v["score"], -v["devices"]))
    rows = [[(v["what"], None), (str(v["devices"]), None), (f"{v['score']:.1f}", "red" if v["score"] >= 9 or v["exploited"] else "amber"),
             ("yes" if v["exploited"] else "", "red" if v["exploited"] else None), (v["fixed"], None)] for v in vulns[:40]]
    sections.append(("Vulnerabilities", (f"Known vulnerabilities in installed programs and Windows when this was made, exploited and worst first"
                                         f"{f' (the first 40 of {len(vulns)})' if len(vulns) > 40 else ''}.") if rows else "None known when this was made.",
                     ["Program", "Devices", "Worst", "Exploited", "Fixed in"], [210, 55, 50, 65, 110], rows))

    # Changes: actions done, Administrators changes
    rows = []
    for label, st in sorted(m["actions"].items(), key=lambda kv: -sum(kv[1].values())):
        rows.append([(label, None), (str(st.get("done", 0)), "green" if st.get("done") else None), (str(st.get("failed", 0)), "red" if st.get("failed") else None),
                     (str(sum(v for k, v in st.items() if k not in ("done", "failed"))), None)])
    sections.append(("Actions from Rollcall", "Actions sent to agent devices and finished this month." if rows else "No actions finished this month.",
                     ["Action", "Done", "Failed", "Other"], [250, 70, 70, 100], rows))
    rows = [[(a.get("when") or "", None), (a["host"], None),
             (a["change"], "amber" if a["change"] == "added" else None), (a.get("account") or "", None)] for a in m["admins"]]
    sections.append(("Administrators changes", "Accounts added to or removed from devices' Administrators group." if rows else "No changes to Administrators groups.",
                     ["When", "Device", "Change", "Account"], [90, 140, 70, 190], rows))

    total_vuln_dev = len({d for v in now_state.get("vulns", []) for d in v.get("keys", [])})
    stats = [(f"{overall:.2f}%" if overall is not None else "-", "uptime", "ok" if overall is None or overall >= 99.9 else "amber" if overall >= 99 else "red"),
             (str(len(hosts)), "devices", ""),
             (dur(down) if down else "0", "time down, all devices", "red" if down > 3600 else "amber" if down else ""),
             (str(len(now_state.get("certs", []))), f"certificates due in {CERT_DAYS} days", "amber" if now_state.get("certs") else ""),
             (str(total_vuln_dev), "devices with vulnerabilities", "red" if total_vuln_dev else "")]
    if sec.get("score") is not None:
        stats.insert(1, (f"{sec['score']}%", "security score", "ok" if sec["score"] >= 90 else "amber" if sec["score"] >= 70 else "red"))
    return {"title": f"Rollcall monthly report: {month_name(month)}", "month": month, "covers": covers,
            "made": made.strftime("%d %b %Y %H:%M"), "stats": stats, "sections": sections}


# ---------------------------------------------------------------------------------------------------------------------
# A small PDF writer: A4 pages, Helvetica and Helvetica-Bold (WinAnsi), text, filled rectangles and lines.
HELV = {32: 278, 33: 278, 34: 355, 35: 556, 36: 556, 37: 889, 38: 667, 39: 191, 40: 333, 41: 333, 42: 389, 43: 584, 44: 278,
        45: 333, 46: 278, 47: 278, 58: 278, 59: 278, 60: 584, 61: 584, 62: 584, 63: 556, 64: 1015, 65: 667, 66: 667, 67: 722,
        68: 722, 69: 667, 70: 611, 71: 778, 72: 722, 73: 278, 74: 500, 75: 667, 76: 556, 77: 833, 78: 722, 79: 778, 80: 667,
        81: 778, 82: 722, 83: 667, 84: 611, 85: 722, 86: 667, 87: 944, 88: 667, 89: 667, 90: 611, 91: 278, 92: 278, 93: 278,
        94: 469, 95: 556, 96: 333, 97: 556, 98: 556, 99: 500, 100: 556, 101: 556, 102: 278, 103: 556, 104: 556, 105: 222,
        106: 222, 107: 500, 108: 222, 109: 833, 110: 556, 111: 556, 112: 556, 113: 556, 114: 333, 115: 500, 116: 278, 117: 556,
        118: 500, 119: 722, 120: 500, 121: 500, 122: 500, 123: 334, 124: 260, 125: 334, 126: 584}
HELV.update({c: 556 for c in range(48, 58)})
TONES = {"green": (0.086, 0.639, 0.290), "amber": (0.851, 0.467, 0.024), "red": (0.863, 0.149, 0.149), "ok": (0.086, 0.639, 0.290)}
INK, MUTED, LINE = (0.07, 0.09, 0.15), (0.29, 0.33, 0.39), (0.85, 0.87, 0.9)
W, H, MARGIN = 595.28, 841.89, 42


def text_width(s: str, size: float, bold: bool = False) -> float:
    return sum(HELV.get(ord(c), 556) for c in s) * size / 1000 * (1.06 if bold else 1)


def fit(s: str, width: float, size: float, bold: bool = False) -> str:
    s = " ".join(str(s).split())
    if text_width(s, size, bold) <= width:
        return s
    while s and text_width(s + "...", size, bold) > width:
        s = s[:-1]
    return s.rstrip() + "..."


def wrap(s: str, width: float, size: float) -> list[str]:
    out, line = [], ""
    for word in str(s).split():
        t = f"{line} {word}".strip()
        if line and text_width(t, size) > width:
            out.append(line)
            line = word
        else:
            line = t
    return out + ([line] if line else [])


def _esc(s: str) -> bytes:
    b = s.encode("cp1252", errors="replace")
    return b.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


class Pdf:
    def __init__(self, title: str):
        self.title, self.pages, self.y = title, [], 0.0
        self.new_page()

    def new_page(self) -> None:
        self.pages.append([])
        self.y = H - MARGIN

    def _op(self, s: bytes) -> None:
        self.pages[-1].append(s)

    def text(self, x: float, y: float, s: str, size: float = 9, bold: bool = False, colour=INK) -> None:
        self._op(b"%.3f %.3f %.3f rg BT /%s %.1f Tf %.2f %.2f Td (" % (*colour, b"F2" if bold else b"F1", size, x, y) + _esc(s) + b") Tj ET")

    def rect(self, x: float, y: float, w: float, h: float, colour) -> None:
        self._op(b"%.3f %.3f %.3f rg %.2f %.2f %.2f %.2f re f" % (*colour, x, y, w, h))

    def hline(self, x: float, y: float, w: float, colour=LINE) -> None:
        self._op(b"%.3f %.3f %.3f RG 0.6 w %.2f %.2f m %.2f %.2f l S" % (*colour, x, y, x + w, y))

    def need(self, h: float) -> bool:
        if self.y - h < MARGIN + 20:
            self.new_page()
            return True
        return False

    def build(self) -> bytes:
        n = len(self.pages)
        for i, ops in enumerate(self.pages):   # footers, now the pages are counted
            self.pages[i] = ops + [b"%.3f %.3f %.3f rg BT /F1 7.5 Tf %.2f %.2f Td (" % (*MUTED, MARGIN, 24) + _esc(fit(self.title, 380, 7.5)) + b") Tj ET",
                                   b"%.3f %.3f %.3f rg BT /F1 7.5 Tf %.2f %.2f Td (" % (*MUTED, W - MARGIN - 50, 24) + _esc(f"Page {i + 1} of {n}") + b") Tj ET"]
        objs = [b"<< /Type /Catalog /Pages 2 0 R >>", None,
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
                b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
                b"<< /Title (" + _esc(self.title) + b") /Producer (Rollcall) >>"]
        kids = []
        for ops in self.pages:
            raw = zlib.compress(b"\n".join(ops))
            objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(raw) + raw + b"\nendstream")
            objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>" % (W, H, len(objs)))
            kids.append(len(objs))
        objs[1] = b"<< /Type /Pages /Kids [" + b" ".join(b"%d 0 R" % k for k in kids) + b"] /Count %d >>" % len(kids)
        out, offs = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n"), []
        for i, o in enumerate(objs, 1):
            offs.append(len(out))
            out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
        x = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
        return bytes(out)


def pdf(rep: dict) -> bytes:
    p = Pdf(rep["title"])
    full = W - 2 * MARGIN
    p.text(MARGIN, p.y - 18, rep["title"], 17, True)
    p.text(MARGIN, p.y - 34, f"Covers {rep['covers']}. Made {rep['made']}; what's waiting, certificates and vulnerabilities are as they were then.", 8.5, colour=MUTED)
    p.y -= 52
    # The figures, in boxes
    n = max(len(rep["stats"]), 1)
    bw = (full - (n - 1) * 6) / n
    for i, (v, label, tone) in enumerate(rep["stats"]):
        x = MARGIN + i * (bw + 6)
        p.rect(x, p.y - 46, bw, 46, (0.96, 0.97, 0.98))
        p.text(x + 8, p.y - 24, fit(v, bw - 16, 15, True), 15, True, TONES.get(tone, INK))
        for j, ln in enumerate(wrap(label, bw - 16, 7.5)[:2]):
            p.text(x + 8, p.y - 35 - j * 8.5, ln, 7.5, colour=MUTED)
    p.y -= 64
    for heading, intro, cols, widths, rows in rep["sections"]:
        lines = wrap(intro, full, 8.5)
        p.need(30 + 11 * len(lines) + (30 if rows else 0))
        p.text(MARGIN, p.y - 13, heading, 12, True)
        p.y -= 20
        for ln in lines:
            p.text(MARGIN, p.y - 9, ln, 8.5, colour=MUTED)
            p.y -= 11
        if not rows:
            p.y -= 10
            continue
        scale = full / sum(widths)
        ws = [w * scale for w in widths]

        def head():
            p.y -= 4
            x = MARGIN
            for c, w in zip(cols, ws):
                p.text(x, p.y - 9, fit(c, w - 6, 7.5, True), 7.5, True, MUTED)
                x += w
            p.y -= 13
            p.hline(MARGIN, p.y, full)
        head()
        for r in rows:
            if p.need(14):
                p.text(MARGIN, p.y - 12, f"{heading} (continued)", 10, True)
                p.y -= 16
                head()
            x = MARGIN
            for (txt, tone), w in zip(r, ws):
                tx = x
                if tone in TONES:
                    p.rect(x, p.y - 8.8, 5, 5, TONES[tone])
                    tx += 8
                p.text(tx, p.y - 10, fit(txt, w - (tx - x) - 6, 8.5), 8.5)
                x += w
            p.y -= 14
            p.hline(MARGIN, p.y + 1, full, (0.93, 0.94, 0.95))
        p.y -= 14
    return p.build()


def email_html(rep: dict) -> tuple[str, str]:
    """(text, html body) for the email the PDF goes with: the figures and each section's first line."""
    import emailer
    tone = rep["stats"][0][2] or "ok"
    body = emailer._lead(rep["title"], tone if tone in ("red", "amber") else "ok", f"Covers {rep['covers']}. The full report is attached as a PDF.")
    body += emailer._stats([(v, label, t) for v, label, t in rep["stats"][:3]])
    rest = [(v, label, t) for v, label, t in rep["stats"][3:]]
    body += emailer._stats(rest + [("", "", "")] * (-len(rest) % 3))
    for heading, intro, _c, _w, rows in rep["sections"]:
        body += emailer._heading(heading) + f'<p style="margin:0;font-size:14px;color:#4b5563">{emailer.html.escape(intro)}' + (
            f" ({len(rows)} listed in the PDF)" if rows else "") + "</p>"
    text = f"{rep['title']}\nCovers {rep['covers']}.\n\n" + "\n".join(f"{v} {label}" for v, label, _t in rep["stats"]) + "\n\nThe full report is attached as a PDF."
    return text, emailer._page(rep["title"], body, "")

