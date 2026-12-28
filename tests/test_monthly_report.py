"""Monthly report (1.147, owner's 26 Dec list item 5; "1&2" on 28 Dec): each finished day rolled up, the month's report
as a PDF written without a PDF library, emailed with it attached on the 1st. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_monthly_report.py
"""
import asyncio
import re
import sys
import zlib
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import report as R  # noqa: E402

LON = ZoneInfo("Europe/London")


def _month(store):
    for i in range(1, 32):
        hosts = {f"pc{j:02d}": {"name": f"PC{j:02d}", "up": 86400 - (600 if j == 5 else 0), "down": 600 if j == 5 else 0, "outages": 1 if j == 5 else 0,
                                "longest": 600 if j == 5 else 0, "checks": {"updates": [80000, 6400] if j == 3 else [86400, 0]}} for j in range(1, 80)}
        store.add_day(f"2026-12-{i:02d}", hosts, {"Install updates": {"done": 2, "failed": 1}},
                      [{"when": "03 Dec 10:00", "time": 1, "host": "PC01", "change": "added", "account": "CONTOSO\\admin"}] if i == 3 else [])


NOW = {"checks": {"updates": {"pc03": {"name": "PC03", "tone": "amber", "state": "Amber", "detail": "3 updates waiting " + "x" * 300}}},
       "certs": [{"name": "SRV01", "cert": "server.example.local", "days": 12, "until": "09 Jan 2027"}],
       "vulns": [{"what": "Google Chrome (a made-up finding)", "devices": 4, "keys": ["pc01", "pc02"], "score": 8.8, "exploited": True, "fixed": "999.0"}]}


def _text(pdf: bytes) -> str:
    """The text drawn on every page, from the PDF's own streams (no PDF library needed)."""
    out = []
    for m in re.finditer(rb"stream\n(.*?)\nendstream", pdf, re.S):
        out += [re.sub(r"\\(.)", r"\1", t.decode("cp1252")) for t in re.findall(rb"\((.*?)(?<!\\)\) Tj", zlib.decompress(m.group(1)))]
    return "\n".join(out)


def test_store_and_build(tmp_path):
    st = R.Store(tmp_path / "report.json")
    _month(st)
    st.add_day("2026-12-01", {"pc01": {"name": "PC01", "up": 1, "down": 1, "outages": 0, "longest": 0, "checks": {}}}, {}, [])   # a day only once
    st.save()
    again = R.Store(tmp_path / "report.json")
    m = again.data["months"]["2026-12"]
    assert len(m["days"]) == 31 and again.data["rolled"] == "2026-12-31" and m["hosts"]["pc05"]["down"] == 31 * 600
    rep = R.build("2026-12", m, NOW, datetime(2027, 1, 1, 7, 0))
    assert rep["covers"] == "01 Dec to 31 Dec 2026 (31 days)" and rep["title"].endswith("December 2026")
    heads = [s[0] for s in rep["sections"]]
    assert heads == ["Uptime", "Patching", "Certificates", "Vulnerabilities", "Actions from Rollcall", "Administrators changes"]
    up = rep["sections"][0]
    assert up[1].startswith("78 devices were up all the time") and [r[0][0] for r in up[4]] == ["PC05"]
    assert rep["sections"][1][4][0][0][0] == "PC03"
    # Thirteen months kept
    for y, mo in [(2025, x) for x in range(1, 13)] + [(2026, 1)]:
        st.add_day(f"{y}-{mo:02d}-01", {"pc01": {"name": "PC01", "up": 1, "down": 0, "outages": 0, "longest": 0, "checks": {}}}, {}, [])
    st.add_day("2027-02-01", {}, {}, [])   # a day with nothing to report makes no month
    assert "2027-02" not in st.data["months"] and st.data["rolled"] == "2027-02-01"
    st.save()
    assert len(st.data["months"]) == R.KEEP_MONTHS and "2025-01" not in st.data["months"]


def test_pdf_is_well_formed(tmp_path):
    st = R.Store(tmp_path / "report.json")
    _month(st)
    data = R.pdf(R.build("2026-12", st.data["months"]["2026-12"], NOW, datetime(2027, 1, 1, 7, 0)))
    assert data.startswith(b"%PDF-1.4") and data.rstrip().endswith(b"%%EOF")
    # Every object is where the cross-reference table says
    x = int(re.search(rb"startxref\n(\d+)", data).group(1))
    assert data[x:x + 4] == b"xref"
    offs = [int(o) for o in re.findall(rb"(\d{10}) 00000 n ", data)]
    for i, o in enumerate(offs, 1):
        assert data[o:].startswith(b"%d 0 obj" % i)
    pages = int(re.search(rb"/Count (\d+)", data).group(1))
    t = _text(data)
    assert "Rollcall monthly report: December 2026" in t and f"Page {pages} of {pages}" in t
    assert "PC05" in t and "server.example.local" in t and "CONTOSO\\admin" in t
    long = next(ln for ln in t.splitlines() if ln.startswith("3 updates waiting"))
    assert long.endswith("...") and len(long) < 120   # cut to fit its column
    # A long table goes on over the page, its headings again
    for h in st.data["months"]["2026-12"]["hosts"].values():
        h["down"] = 300
    big = R.pdf(R.build("2026-12", st.data["months"]["2026-12"], NOW, datetime(2027, 1, 1, 7, 0)))
    assert int(re.search(rb"/Count (\d+)", big).group(1)) >= 2 and "Uptime (continued)" in _text(big)
    # Text that would break the PDF's own syntax is escaped
    p = R.Pdf("t")
    p.text(10, 10, "a (b) c\\ d")
    assert b"(a \\(b\\) c\\\\ d) Tj" in zlib.decompress(re.search(rb"stream\n(.*?)\nendstream", p.build(), re.S).group(1))


def test_a_day_rolled_up_from_history():
    import main
    tz = LON
    a = datetime(2026, 12, 27, tzinfo=tz).timestamp()
    b = datetime(2026, 12, 28, tzinfo=tz).timestamp()
    rows = {"pc01": [(a - 30, 1)] + [(a + i * 60, 0 if 600 <= i < 610 else 1) for i in range(1440)],
            "pc01__updates": [(a - 100, 1)] + [(a + i * 300, 1 if i < 144 else 0) for i in range(288)]}   # a report every 5 minutes
    h = SimpleNamespace(key="pc01", name="PC01", removed=False, agent_checks=[SimpleNamespace(key="updates")], services=[])
    fake = SimpleNamespace(hosts={"pc01": h}, store=SimpleNamespace(rows=lambda k, since: [r for r in rows.get(k, []) if r[0] >= since - 3600]),
                           max_gap=180, REPORT_CHECK_GAP=3 * 3600, actions=SimpleNamespace(items=[
                               {"action": "restart", "state": "done", "at": a + 100, "updated": a + 200},
                               {"action": "restart", "state": "failed", "at": a - 9000, "updated": a + 300},
                               {"action": "restart", "state": "sent", "at": a + 100}]),
                           agent_settings={"hosts": {"pc01": {"admins_changes": [{"time": a + 3600, "change": "removed", "account": "CONTOSO\\olduser"}]}}},
                           opts={"history_days": 7}, report=None)
    old = main.TZ
    main.TZ = tz
    try:
        hosts, acts, admins = main.Monitor.report_day(fake, a, b)
        assert hosts["pc01"]["outages"] == 1 and 590 <= hosts["pc01"]["down"] <= 610 and hosts["pc01"]["longest"] == 600
        ok, bad = hosts["pc01"]["checks"]["updates"]
        assert ok == 43200 and bad == 43200              # red from midday
        assert acts == {"Restart": {"done": 1, "failed": 1}}
        assert admins[0]["host"] == "PC01" and admins[0]["when"] == "27 Dec 01:00"
        # Rolling: back as far as history goes the first time, then each day once
        fake.report = SimpleNamespace(data={"months": {}}, added=[], add_day=None, save=lambda: None)
        fake.report.add_day = lambda day, *rest: (fake.report.added.append(day), fake.report.data.__setitem__("rolled", day))
        fake.report_day = lambda s, e: ({}, {}, [])
        now = datetime(2026, 12, 28, 9, 0, tzinfo=tz).timestamp()
        assert main.Monitor.report_roll(fake, now) == 7 and fake.report.added[0] == "2026-12-21" and fake.report.added[-1] == "2026-12-27"
        assert main.Monitor.report_roll(fake, now) == 0
        assert main.Monitor.report_roll(fake, datetime(2026, 12, 29, 0, 2, tzinfo=tz).timestamp()) == 0   # just after midnight: waits
        assert main.Monitor.report_roll(fake, datetime(2026, 12, 29, 0, 6, tzinfo=tz).timestamp()) == 1
    finally:
        main.TZ = old


def test_emailed_on_the_first_once(tmp_path):
    import main
    st = R.Store(tmp_path / "report.json")
    st.add_day("2026-12-30", {"pc01": {"name": "PC01", "up": 1, "down": 0, "outages": 0, "longest": 0, "checks": {}}}, {}, [])
    st.data["settings"] = {"on": True, "time": "07:00"}
    sent = []

    async def send(month, to):
        sent.append(month)
    fake = SimpleNamespace(report=st, report_roll=lambda now: 0, report_send=send, opts={"email_send": "smtp", "email_to": ["it@example.local"]})
    old = main.TZ
    main.TZ = LON
    try:
        for when in (datetime(2027, 1, 1, 6, 59), datetime(2027, 1, 1, 7, 0), datetime(2027, 1, 1, 7, 1), datetime(2027, 1, 2, 3, 0)):
            asyncio.run(main.Monitor.report_tick(fake, when.replace(tzinfo=LON).timestamp()))
        assert sent == ["2026-12"] and st.data["sent"] == "2026-12"
        st.data["settings"]["on"] = False
        st.data["sent"] = None
        asyncio.run(main.Monitor.report_tick(fake, datetime(2027, 1, 2, 9, tzinfo=LON).timestamp()))
        assert sent == ["2026-12"]
    finally:
        main.TZ = old


def test_pdf_attached_to_the_email():
    aiosmtpd = pytest.importorskip("aiosmtpd")  # noqa: F841
    from aiosmtpd.controller import Controller
    from test_email import BASE, Inbox, free_port, mailer
    inbox, port = Inbox(), free_port()
    c = Controller(inbox, hostname="127.0.0.1", port=port)
    c.start()
    try:
        asyncio.run(mailer({**BASE, "smtp_port": port}).send("Rollcall monthly report", "text", "<p>html</p>", None,
                                                             [("rollcall-report-2026-12.pdf", b"%PDF-1.4 made up", "application/pdf")]))
        msg = inbox.got[0][2]
        att = [p for p in msg.iter_attachments()]
        assert att[0].get_filename() == "rollcall-report-2026-12.pdf" and att[0].get_content() == b"%PDF-1.4 made up"
        assert msg.get_body(("html",)).get_content().strip() == "<p>html</p>"
    finally:
        c.stop()


def test_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        info = addon.api("/api/report")
        assert info["months"] == [] and info["on"] is False and info["time"] == "07:00"
        st, raw = call(addon.ui + "/api/report/pdf?month=2026-12", None, UI)
        assert st == 400
        st, raw = call(addon.ui + "/api/report/settings", {"on": True, "to": ["not an address"]}, UI, "POST")
        assert st == 400 and b"email address" in raw
        r = addon.api("/api/report/settings", {"on": True, "to": ["it@example.local"], "time": "06:30"}, "POST")
        assert r["on"] and r["to"] == ["it@example.local"] and r["time"] == "06:30" and r["sent"]   # waits for next month's 1st
    finally:
        addon.stop()
