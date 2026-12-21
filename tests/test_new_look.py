"""The new look (1.124): each person's own dashboard choices, the Overview's red alerts and week of uptime, tabs that
stay off the Overview, and the dashboard itself in both styles. Made-up names only (SRV01, PC01, 127.0.0.x)."""
import json
import re
import shutil
import subprocess
import sys
import time
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import uiprefs  # noqa: E402

HTML = (APP / "web" / "index.html").read_text()


# -- each person's choices ---------------------------------------------------------------------------------------
def test_choices_are_checked_and_kept_per_person(tmp_path):
    p = uiprefs.UiPrefs(tmp_path / "ui_prefs.json")
    assert p.get("u1", "classic") == {"style": "classic", "theme": "auto", "start": "", "fold_tabs": False, "eol_open": False, "uptime_range": "7d", "columns": None, "tab_columns": {}, "chosen": False, "default_style": "classic"}
    assert p.get("u1", "new")["style"] == "new"                       # nobody chose: the Settings default
    p.set("u1", {"style": "new", "theme": "dark"})
    p.set("u1", {"start": "ab12cd34", "fold_tabs": True})
    assert p.get("u1", "classic") == {"style": "new", "theme": "dark", "start": "ab12cd34", "fold_tabs": True, "eol_open": False, "uptime_range": "7d", "columns": None, "tab_columns": {}, "chosen": True, "default_style": "classic"}
    assert p.get("u2", "classic")["style"] == "classic"                # someone else is untouched
    again = uiprefs.UiPrefs(tmp_path / "ui_prefs.json")                 # kept across restarts
    assert again.get("u1", "classic")["theme"] == "dark"
    for bad in ({"style": "fancy"}, {"theme": "sepia"}, {"start": "../x"}, {"start": "A" * 40}, {"admin": True}, ["style"], {"fold_tabs": "yes"}, {"eol_open": 1}, {"uptime_range": "1y"}):
        with pytest.raises(ValueError):
            p.set("u1", bad)
    assert p.get("u1", "classic")["style"] == "new"                    # a refused change changes nothing
    (tmp_path / "broken.json").write_text("{not json")
    assert uiprefs.UiPrefs(tmp_path / "broken.json").get("u1", "classic")["style"] == "classic"


def test_a_tab_can_stay_off_the_overview():
    import main
    got = main.clean_views([{"id": "abc", "name": "Printers", "rules": [], "overview": False},
                            {"id": "def", "name": "Servers", "rules": []},
                            {"id": "ghi", "name": "Odd", "rules": [], "overview": "no"}])
    assert got[0]["overview"] is False and "overview" not in got[1] and "overview" not in got[2]


# -- the Overview's charts ---------------------------------------------------------------------------------------
def _monitor():
    import main
    saved = []
    m = types.SimpleNamespace(agent_settings={}, _save_agent_settings=lambda: saved.append(1), RED_LOG_MAX=5)
    m.note_red = types.MethodType(main.Monitor.note_red, m)
    m.reds_24h = types.MethodType(main.Monitor.reds_24h, m)
    return m, saved


def test_red_alerts_are_counted_by_time_only():
    m, saved = _monitor()
    m.note_red("red", "ping_monitor_srv01")
    m.note_red("amber", "ping_monitor_pc01")                            # not red: not counted
    m.note_red("red", None)                                             # nothing to tie it to
    m.note_red("ok", "ping_monitor_pc01")                               # back up, but it was never red here
    assert len(m.reds_24h()) == 1 and m.reds_24h()[0][1] is None
    m.note_red("ok", "ping_monitor_srv01")
    assert m.reds_24h()[0][1] is not None                               # cleared
    assert set(m.agent_settings["red_log"][0]) == {"t", "tag", "cleared"}  # no titles or messages kept
    m.agent_settings["red_log"].append({"t": time.time() - 90000, "tag": "old"})
    assert len(m.reds_24h()) == 1                                       # older than a day: gone
    for i in range(9):
        m.note_red("red", f"ping_monitor_x{i}")
    assert len(m.agent_settings["red_log"]) == 5                        # kept to a limit
    assert saved


def test_a_week_of_uptime_for_every_device_together(tmp_path, monkeypatch):
    import main
    store = main.Store(tmp_path / "h.db")
    now = time.time()
    for t in range(int(now - 3 * 86400), int(now), 300):
        store.add("srv01", t, True, 1.0)
        store.add("pc01", t, not (now - 2 * 86400 < t < now - 2 * 86400 + 3600), 1.0)  # an hour down two days ago
    store.flush()
    m = types.SimpleNamespace(store=store, hosts={"srv01": 1, "pc01": 1}, max_gap=900, WEEK_CACHE=900)
    monkeypatch.setattr(main, "TZ", main.ZoneInfo("UTC"))
    week = main.Monitor.uptime_week(m, now)
    assert len(week) == 7 and [d["pct"] for d in week[:3]] == [None, None, None]   # no history then
    assert week[-1]["pct"] == 100.0
    assert min(d["pct"] for d in week if d["pct"] is not None) < 99.0              # the day with the hour down
    store.add("srv01", now, False, None)
    assert main.Monitor.uptime_week(m, now + 5) == week                             # kept for a while
    store.close()


def test_uptime_over_24_hours_or_30_days(tmp_path, monkeypatch):
    # Owner, 10 Dec: the uptime box can show 24 hours (hour by hour) or 30 days (day by day) as well as 7
    import main
    store = main.Store(tmp_path / "h.db")
    now = time.time()
    top = int(now // 3600) * 3600            # the outage sits inside one clock hour, whatever the time the test runs
    for t in range(int(now - 10 * 86400), int(now), 300):
        store.add("srv01", t, not (top - 5 * 3600 <= t < top - 4.5 * 3600), 1.0)   # down for half an hour, 5 hours ago
    store.flush()
    m = types.SimpleNamespace(store=store, hosts={"srv01": 1}, max_gap=900, WEEK_CACHE=900, UPTIME_RANGES=main.Monitor.UPTIME_RANGES,
                              opts={"history_days": 7}, uptime_range=lambda r, n=None: main.Monitor.uptime_range(m, r, n))
    monkeypatch.setattr(main, "TZ", main.ZoneInfo("UTC"))
    day = main.Monitor.uptime_range(m, "24h", now)
    assert len(day) == 24 and all("T" in d["day"] for d in day)
    worst = min(day, key=lambda d: d["pct"])
    assert 45 <= worst["pct"] <= 60 and day.index(worst) == 18                    # the hour it was down
    month = main.Monitor.uptime_range(m, "30d", now)
    assert len(month) == 30 and month[0]["pct"] is None and month[-1]["pct"] is not None
    # Only the ranges History keeps enough for
    assert main.Monitor.uptime_all(m, now)["ranges"] == ["24h", "7d"]
    m.opts["history_days"] = 30
    got = main.Monitor.uptime_all(m, now)
    assert got["ranges"] == ["24h", "7d", "30d"] and len(got["30d"]) == 30
    store.close()


# -- the add-on itself --------------------------------------------------------------------------------------------
def test_choices_through_the_add_on(tmp_path):
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        st = json.loads(call(addon.ui + "/api/status", headers=UI)[1])
        assert st["ui"]["style"] == "classic" and st["ui"]["chosen"] is False      # classic until chosen
        assert set(st["overview"]) == {"reds", "week", "uptime", "cards"} and len(st["overview"]["week"]) == 7
        # the cards under Needs attention (1.138): nothing to show with no agents
        assert st["overview"]["cards"] == {"disks": {"total": 0, "counts": {}, "licences": 0}, "backups": None,
                                           "certs": {"total": 0, "counts": {}, "licences": 0}, "signins": None,
                                           "order": ["disks", "backups", "signins", "certs"]}   # the cards ticked in Settings (1.139)
        assert st["overview"]["uptime"]["ranges"] == ["24h", "7d"] and len(st["overview"]["uptime"]["24h"]) == 24   # History: 7 days
        code, body = call(addon.ui + "/api/ui", {"uptime_range": "24h"}, UI)
        assert code == 200 and json.loads(body)["uptime_range"] == "24h", body
        assert call(addon.ui + "/api/ui", {"uptime_range": "1y"}, UI)[0] == 400
        other = {"X-Remote-User-Id": "u-someone", "X-Remote-User-Name": "someone"}
        code, body = call(addon.ui + "/api/ui", {"style": "new", "theme": "light"}, UI)
        assert code == 200 and json.loads(body)["style"] == "new", body
        assert call(addon.ui + "/api/ui", {"style": "pink"}, UI)[0] == 400
        assert json.loads(call(addon.ui + "/api/status", headers=UI)[1])["ui"]["theme"] == "light"
        assert json.loads(call(addon.ui + "/api/status", headers=other)[1])["ui"]["style"] == "classic"
        # An admin makes the new look the default: people who haven't chosen get it, the others keep theirs
        assert call(addon.ui + "/api/settings", {"values": {"ui_style": "new"}}, UI)[0] == 200
        assert json.loads(call(addon.ui + "/api/status", headers=other)[1])["ui"]["style"] == "new"
        call(addon.ui + "/api/ui", {"style": "classic"}, other)
        assert json.loads(call(addon.ui + "/api/status", headers=other)[1])["ui"]["style"] == "classic"
        assert json.loads((tmp_path / "addon" / "ui_prefs.json").read_text())["users"]["u-someone"] == {"style": "classic"}
    finally:
        addon.stop()


# -- the dashboard ------------------------------------------------------------------------------------------------
def test_the_dashboard_script_parses():
    if not shutil.which("node"):
        pytest.skip("needs node")
    scripts = re.findall(r"<script>(.*?)</script>", HTML, re.S)
    f = Path(__file__).with_name("_dash_check.js")
    try:
        f.write_text(max(scripts, key=len))
        p = subprocess.run(["node", "--check", str(f)], capture_output=True, text=True)
        assert p.returncode == 0, p.stderr[-2000:]
    finally:
        f.unlink(missing_ok=True)


def test_classic_is_left_as_it_was():
    # The new look only adds: the classic page's own parts are all still there, and the new ones hide in classic
    for part in ('id="tabs"', 'id="summary"', 'id="menuBtn"', 'id="mainMenu"', 'id="home"', '<h1 class="cl-only">'):
        assert part in HTML
    assert "body:not(.ui-new) .nl-only{display:none!important}" in HTML
    for nid in ("qf", "pageTitle", "pageDesc"):
        assert re.search(rf'<[^>]+id="{nid}"[^>]*class="[^"]*nl-only|<[^>]+class="[^"]*nl-only[^"]*"[^>]*id="{nid}"', HTML), nid
    # Forced light or dark only where someone chose it: classic follows the device as before
    assert ":root:not([data-theme=light])" in HTML and ":root[data-theme=dark]" in HTML


def _browser():
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        pytest.skip("needs Playwright")
    exe = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not exe:
        pytest.skip("needs Chrome")
    return exe


def test_both_styles_in_a_browser(tmp_path):
    exe = _browser()
    from playwright.sync_api import sync_playwright
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        for name, host in (("SRV01", "127.0.0.1"), ("PC01", "127.0.0.2")):
            assert call(addon.ui + "/api/hosts", {"name": name, "host": host}, UI)[0] == 201
        call(addon.ui + "/api/views", {"views": [{"name": "Servers", "match": "all", "rules": [{"field": "name", "op": "begins", "value": "SRV"}]},
                                                  {"name": "Hidden", "match": "all", "rules": [{"field": "name", "op": "begins", "value": "PC"}], "overview": False}]}, UI, "PUT")
        with sync_playwright() as p:
            b = p.chromium.launch(executable_path=exe, args=["--no-sandbox"])
            pg = b.new_page(viewport={"width": 1400, "height": 900})
            pg.set_extra_http_headers(UI)
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(addon.ui + "/")
            pg.wait_for_selector("#tabs .tab")
            assert pg.is_visible("#tabs") and not pg.is_visible("#side") and not pg.is_visible("#qf")    # classic
            pg.click("button.cl-only[data-uistyle=new]")
            pg.wait_for_selector("#side .sd-i")
            assert pg.is_visible("#side") and not pg.is_visible("#tabs") and pg.is_visible(".ov-top")
            assert pg.inner_text("#pageTitleTxt") == "Overview"
            tabs = pg.inner_text(".ov-tabs")
            assert "Servers" in tabs and "Hidden" not in tabs                     # left off the Overview
            assert "Up, all clear" in pg.inner_text(".ov-legend")
            att = pg.inner_text(".ov-att")                                        # only kinds with something in them
            assert "Nothing needs attention" in att or "of " not in att
            assert "Disk space" not in att and "Weak TLS" not in att
            pg.click('#side [data-sdtab="all"]')
            assert pg.inner_text("#pageTitleTxt") == "All devices" and pg.is_visible("#qf")
            assert not pg.query_selector('#side [data-proxy="settingsBtn"]')         # Manage isn't listed in the menu...
            pg.click("#menuBtn")                                                  # ...it's one button, as in classic
            pg.click("#settingsBtn")
            pg.wait_for_selector("#stDlg[open]")
            pg.keyboard.press("Escape")
            # Your tabs fold away in the menu, and stay folded for this person
            pg.click('#side [data-sdfold]')
            assert not pg.query_selector('#side [data-sdtab]:has-text("Servers")')
            # A device's page sits beside the menu on a desktop, which still works; Esc goes back
            key = json.loads(call(addon.ui + "/api/status", headers=UI)[1])["hosts"][0]["key"]
            pg.evaluate(f"openDetails({json.dumps(key)})")
            pg.wait_for_selector("#detDlg[open]")
            assert pg.evaluate("!document.getElementById('detDlg').matches(':modal')") and pg.is_visible("#side")
            box = pg.evaluate("document.getElementById('detDlg').getBoundingClientRect().left")
            assert box >= pg.evaluate("document.getElementById('side').getBoundingClientRect().right") - 1
            pg.keyboard.press("Escape")
            assert not pg.is_visible("#detDlg")
            pg.evaluate(f"openDetails({json.dumps(key)})")
            pg.wait_for_selector("#detDlg[open]")
            pg.click('#side [data-sdtab="home"]')                                 # the menu leaves the device page
            assert not pg.is_visible("#detDlg")
            pg.select_option("#sdTheme", "dark")
            assert pg.evaluate("document.documentElement.dataset.theme") == "dark"
            time.sleep(1)
            st = json.loads(call(addon.ui + "/api/status", headers=UI)[1])["ui"]
            assert st["style"] == "new" and st["theme"] == "dark" and st["fold_tabs"] is True   # kept by Rollcall, not just here
            pg.reload()
            pg.wait_for_selector("#side .sd-i")
            assert pg.evaluate("document.body.classList.contains('ui-new')")
            pg.click('.uiseg [data-uistyle=classic]')                              # and back again
            assert pg.is_visible("#tabs") and not pg.is_visible("#side")
            pg.set_viewport_size({"width": 390, "height": 800})                    # a phone: the menu folds away
            pg.click("button.cl-only[data-uistyle=new]")
            assert not pg.evaluate("document.getElementById('side').getBoundingClientRect().right > 0")
            pg.click("#sideBtn")
            pg.wait_for_timeout(300)
            assert pg.evaluate("document.getElementById('side').getBoundingClientRect().left >= 0")
            assert not errors, errors
            b.close()
    finally:
        addon.stop()


def test_a_tab_can_leave_devices_out_by_hand():
    """Owner, 11 Dec: a tab's conditions place devices well, but some need leaving out explicitly."""
    main = pytest.importorskip("main")
    got = main.clean_views([{"id": "abc", "name": "Site 1", "match": "any", "rules": [{"field": "name", "op": "begins", "value": "SRV"}],
                             "exclude": ["srv07", "srv07", " ", "pc01"]},
                            {"id": "def", "name": "All PCs", "rules": [], "exclude": []}])
    assert got[0]["exclude"] == ["pc01", "srv07"] and "exclude" not in got[1]
    with pytest.raises(ValueError):
        main.clean_views([{"name": "Big", "rules": [], "exclude": [f"k{i}" for i in range(501)]}])
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert 'if (t && (t.exclude || []).includes(h.key)) return false;' in page


def test_every_agent_check_has_somewhere_to_go():
    """Owner, 11 Dec: the Updates (MECM) tile didn't open anything. Every agent check's key needs a place in JUMP."""
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    jump = re.search(r"^const JUMP = \{(.*?)\};", page, re.M | re.S).group(1)
    have = set(re.findall(r"(?:^|[{,]\s*)([a-z_]+):\s*\[", jump))
    src = (ROOT / "rollcall" / "app" / "agents.py").read_text() + (ROOT / "rollcall" / "app" / "main.py").read_text()
    keys = set(re.findall(r'_check\("([a-z_]+)"', src)) | set(re.findall(r'"key": "([a-z_]+)", "label"', src))
    assert sorted(keys - have) == []


def test_every_jump_has_a_section_to_land_on():
    """Owner, 12 Dec: the Weak TLS chip opened the Security tab, which had no TLS section. Each JUMP section named must be
    the start of a section heading the page draws."""
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    jump = re.search(r"^const JUMP = \{(.*?)\};", page, re.M | re.S).group(1)
    missing = [(k, sec) for k, tab, sec in re.findall(r'(\w+): \["(\w+)"(?:, "([^"]+)")?\]', jump)
               if sec and not re.search(r'(sect\(|<h3>|>)["`]?' + re.escape(sec), page)]
    assert not missing, missing


# -- the uptime line quickly (1.134, owner 14 Dec: the dashboard took 10-15 s to open) -----------------------------
def test_one_pass_gives_the_same_as_each_range_on_its_own():
    import random
    import main
    rnd = random.Random(7)
    for _ in range(200):
        t, rows = 0.0, []
        for _r in range(rnd.randint(0, 60)):
            t += rnd.choice([5, 30, 60, 400, 2000])
            rows.append((t, rnd.choice([0, 1, 1, 1, main.MAINT_OK])))
        edges = sorted({0.0, t + rnd.choice([0, 100, 5000])} | {rnd.uniform(0, t + 1) for _e in range(rnd.randint(1, 8))})
        bounds = list(zip(edges, edges[1:]))
        got = main.bucket_coverage(rows, bounds, 900)
        for (a, b), (u, dn) in zip(bounds, got):
            want = main.coverage(rows, a, b, 900)
            assert abs(u - want[0]) < 1e-6 and abs(dn - want[1]) < 1e-6


def test_days_that_are_over_are_kept_and_history_cleared_starts_again(tmp_path, monkeypatch):
    import main
    store = main.Store(tmp_path / "h.db")
    now = time.time()
    for t in range(int(now - 10 * 86400), int(now), 300):
        store.add("srv01", t, True, 1.0)
    store.flush()
    m = types.SimpleNamespace(store=store, hosts={"srv01": 1}, max_gap=900, WEEK_CACHE=900)
    monkeypatch.setattr(main, "TZ", main.ZoneInfo("UTC"))
    first = main.Monitor.uptime_range(m, "7d", now)
    asked = []
    real = store.rows
    monkeypatch.setattr(store, "rows", lambda key, since: asked.append(since) or real(key, since))
    m._uptime_cache = {}                                    # as when the 15 minutes are up
    assert main.Monitor.uptime_range(m, "7d", now + 60) == first
    today = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()
    assert asked == [today - 900]                           # only today read again, not the week
    store.clear("srv01")
    m._uptime_cache = {}
    assert all(d["pct"] is None for d in main.Monitor.uptime_range(m, "7d", now + 120))   # cleared: worked out again
    store.close()


def test_dashboards_opening_together_share_one_calculation(tmp_path, monkeypatch):
    import threading
    import main
    store = main.Store(tmp_path / "h.db")
    now = time.time()
    for t in range(int(now - 3 * 86400), int(now), 300):
        store.add("srv01", t, True, 1.0)
    store.flush()
    m = types.SimpleNamespace(store=store, hosts={"srv01": 1}, max_gap=900, WEEK_CACHE=900)
    monkeypatch.setattr(main, "TZ", main.ZoneInfo("UTC"))
    calls = []
    real = main.bucket_coverage
    monkeypatch.setattr(main, "bucket_coverage", lambda *a: calls.append(1) or (time.sleep(0.2), real(*a))[1])
    ts = [threading.Thread(target=main.Monitor.uptime_range, args=(m, "7d", now)) for _ in range(3)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(calls) == 1
    store.close()
