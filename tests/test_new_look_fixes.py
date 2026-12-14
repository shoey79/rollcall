"""The owner's review of the new look (9-10 Dec) and what came with it: Open buttons that open, every device page beside
the menu, boxes folded only on tabs with nothing wrong, the Backups check honouring "Runs by hand", the Services
wording, the end-of-life list folded, tile graphs, the hover text, and the agent service check. Made-up names only."""
import json
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import agents  # noqa: E402

HTML = (APP / "web" / "index.html").read_text()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# -- server side ----------------------------------------------------------------------------------------------------
def test_backups_check_honours_runs_by_hand():
    now = time.time()
    job = {"id": "j1", "name": "PC01 backup", "source": "Veeam Agent", "result": "Success",
           "finished": iso(now - 42 * 3600), "last_success": iso(now - 42 * 3600), "runs": [iso(now - 42 * 3600 - 86400 * i) for i in range(5)]}
    rep = agents.normalize_report({"hostname": "SRV01", "checks": {"backups": {"jobs": [job]}}})
    chk = lambda st: {c["key"]: c for c in agents.evaluate(rep, {}, now, st)["checks"]}["backups"]
    assert chk({})["level"] == agents.WARN                                       # a daily job, 42 h without a run
    manual = {agents.backup_job_key(rep["checks"]["backups"]["jobs"][0]): {"by": "admin", "at": now}}
    assert chk({"backup_manual": manual})["level"] == agents.OK                  # as the Backups table has it
    pol = dict(job, name="Laptops - PC01")
    rep2 = agents.normalize_report({"hostname": "SRV01", "checks": {"backups": {"jobs": [pol]}}})
    got = {c["key"]: c for c in agents.evaluate(rep2, {}, now, {"backup_unscheduled": {"Laptops"}})["checks"]}["backups"]
    assert got["level"] == agents.OK                                             # a policy Veeam says has no schedule


def test_services_amber_says_only_what_is_stopped():
    rep = agents.normalize_report({"hostname": "SRV01", "os_family": "windows", "services": {
        "watched": [{"name": "W3SVC", "display": "World Wide Web Publishing Service", "state": "Running", "start_mode": "Auto"}],
        "stopped_auto": [{"name": "AppA", "display": "App A", "state": "Stopped"}, {"name": "AppB", "display": "App B", "state": "Stopped"}]}})
    c = {c["key"]: c for c in agents.evaluate(rep, {}, time.time(), {})["checks"]}["services"]
    assert c["level"] == agents.WARN and c["detail"] == "Set to start automatically but stopped: App A, App B"


def test_agent_service_check():
    now = time.time()
    assert agents.service_check(None, now) is None and agents.service_check({"on": False}, now) is None
    ok = agents.service_check({"on": True, "running": True, "restarts_24h": 1}, now)
    assert ok["level"] == agents.OK and "restarted 1 time in the last day" in ok["detail"]
    flappy = agents.service_check({"on": True, "running": True, "restarts_24h": 4}, now)
    assert flappy["level"] == agents.WARN and "4 times" in flappy["detail"]
    blocked = agents.service_check({"on": True, "running": False, "asr": {"at": iso(now - 600), "rule": "01443614-cd74-433a-b99e-2ecdc07bfc25"}}, now)
    assert blocked["level"] == agents.WARN and "prevalence, age, or trusted list" in blocked["detail"]
    assert r"C:\ProgramData\Rollcall\RollcallService.exe" in blocked["detail"]
    old = agents.service_check({"on": True, "running": True, "asr": {"at": iso(now - 3 * 86400), "rule": "x"}}, now)
    assert old["level"] == agents.OK                                              # running again since: no longer news
    # The report cleaner keeps the new fields, and only sensible ones
    r = agents.normalize_report({"hostname": "PC01", "service": {"on": True, "running": False, "restarts_24h": 2,
                                 "asr": {"at": iso(now), "rule": "01443614-CD74-433A-B99E-2ECDC07BFC25", "path": "C:\\x"}}})
    assert r["service"]["restarts_24h"] == 2 and r["service"]["asr"]["rule"] == "01443614-cd74-433a-b99e-2ecdc07bfc25"
    r = agents.normalize_report({"hostname": "PC01", "service": {"on": True, "restarts_24h": True, "restarts": "9", "asr": "x"}})
    assert "restarts_24h" not in r["service"] and "restarts" not in r["service"] and "asr" not in r["service"]


def test_every_device_page_opens_the_same_way():
    assert HTML.count("detDlg.showModal()") == 1 and HTML.count("openDetDlg();") >= 12   # one opener, used by all
    assert "c !== j && j.contains(c)" in HTML                                            # a jump button still jumps


# -- in a browser ---------------------------------------------------------------------------------------------------
def _browser():
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
    except ImportError:
        pytest.skip("needs Playwright")
    exe = shutil.which("google-chrome") or shutil.which("chromium") or shutil.which("chromium-browser")
    if not exe:
        pytest.skip("needs Chrome")
    return exe


def test_in_a_browser(tmp_path):
    exe = _browser()
    from playwright.sync_api import sync_playwright
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        assert call(addon.ui + "/api/hosts", {"name": "PRN01", "host": "127.0.0.3"}, UI)[0] == 201
        call(addon.ui + "/api/ui", {"style": "new"}, UI)
        with sync_playwright() as p:
            b = p.chromium.launch(executable_path=exe, args=["--no-sandbox"])
            pg = b.new_page(viewport={"width": 1400, "height": 900})
            pg.set_extra_http_headers(UI)
            errors = []
            pg.on("pageerror", lambda e: errors.append(str(e)))
            pg.goto(addon.ui + "/")
            pg.wait_for_selector("#side .sd-i")
            # The logo and Overview stay at the top of the menu
            assert pg.evaluate("getComputedStyle(document.querySelector('#side .sd-top')).position") == "sticky"
            # A device without an agent opens beside the menu, as one with an agent does
            pg.evaluate("openOverview('prn01')")
            pg.wait_for_selector("#detDlg[open]")
            assert pg.evaluate("!document.getElementById('detDlg').matches(':modal')") and pg.is_visible("#side")
            assert pg.is_visible("#detDlg .dlg-foot button.primary")                # Close, beside Refresh
            pg.click("#detDlg .dlg-foot button.primary")
            assert not pg.is_visible("#detDlg")
            # "Open ..." in Needs attention, and boxes folded only on tabs with nothing wrong
            pg.evaluate("""() => {
              const tabs = document.getElementById('detTabs'), body = document.getElementById('detBody');
              tabs.hidden = false;
              tabs.innerHTML = '<button class="dtab on" data-dtab="overview">Overview</button><button class="dtab" data-dtab="vulns">Vulnerabilities <span class="bad">1</span></button><button class="dtab" data-dtab="storage">Storage</button>';
              body.innerHTML = '<div class="dpane" data-pane="overview"><div class="dv-att"><div class="it"><div class="w"><b>Vulnerabilities</b></div><button type="button" class="linkish" data-jump="vulns">Open Vulnerabilities</button></div></div></div>'
                + '<div class="dpane" data-pane="vulns" hidden><div class="sect"><h3>Programs (1)</h3><table><tr><td>A program</td></tr></table></div></div>'
                + '<div class="dpane" data-pane="storage" hidden><div class="sect"><h3>Disks</h3><p>C: 40% used</p></div></div>';
              document.getElementById('detDlg').show(); foldSections(); }""")
            pg.click("text=Open Vulnerabilities")
            assert pg.evaluate("detTab") == "vulns" and pg.is_visible("text=A program")      # opened, and not folded
            assert pg.evaluate("document.querySelector('[data-pane=storage] .sect').classList.contains('fold')")
            pg.evaluate("detDlg.close()")
            # Rollcall's own hover text: each line on its own, with room
            pg.evaluate("""() => { const b = document.createElement('button'); b.id = 'tipme'; b.textContent = 'x';
                           b.title = 'SRV01: restart needed\\nSRV02: restart needed'; document.querySelector('main').prepend(b); }""")
            pg.hover("#tipme")
            pg.wait_for_selector("#rtip:not([hidden])")
            assert pg.evaluate("document.querySelectorAll('#rtip > div').length") == 2
            assert pg.evaluate("document.getElementById('tipme').getAttribute('title')") is None   # no second, browser tooltip
            pg.mouse.move(5, 890)
            pg.wait_for_selector("#rtip", state="hidden")
            assert pg.evaluate("document.getElementById('tipme').getAttribute('title')").startswith("SRV01")  # put back
            # The end-of-life list, folded under its summary
            html = pg.evaluate("eolFold([{score: 9.8, exploited: true}, {score: 7.5}])")
            assert "2 vulnerabilities" in html and "1 known exploited" in html and "highest score 9.8" in html and "<details" in html
            assert not errors, errors
            # On a phone (owner, 10 Dec): tapping the menu button shows no hover text over the menu
            ph = b.new_context(viewport={"width": 390, "height": 800}, has_touch=True, is_mobile=True,
                               extra_http_headers=UI).new_page()
            ph.on("pageerror", lambda e: errors.append(str(e)))
            ph.goto(addon.ui + "/")
            ph.wait_for_selector("#sideBtn")
            ph.tap("#sideBtn")
            ph.wait_for_timeout(700)
            assert ph.evaluate("document.body.classList.contains('side-open')")
            assert ph.evaluate("document.querySelector('#rtip:not([hidden])') === null")
            assert ph.evaluate("document.getElementById('sideBtn').getAttribute('title')") == "Menu"   # left as it was
            assert not errors, errors
            b.close()
    finally:
        addon.stop()


def test_agent_service_stuck_stopping():
    """Owner, 14 Dec: the service sat in Stop Pending, and every run then failed to stop it to update it."""
    import agents
    now = time.time()
    r = agents.normalize_report({"hostname": "PC01", "service": {"on": True, "running": False, "state": "StopPending",
                                 "stuck": {"at": "2026-12-14T17:00:00Z", "note": "It didn't stop within 20 seconds"}}})
    assert r["service"]["state"] == "StopPending" and r["service"]["stuck"]["note"].startswith("It didn't stop")
    assert "state" not in agents.normalize_report({"hostname": "PC01", "service": {"on": True, "state": "<b>x</b>"}})["service"]
    c = agents.service_check(r["service"], now)
    assert c["level"] == agents.WARN and c["detail"].startswith("Stuck stopping")
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "function Stop-AgentService" in ps and "Stop-Process -Id $procId -Force" in ps
    assert ps.count("Stop-Service -Name $ServiceName") == 1                   # only inside Stop-AgentService
    assert "$note = Stop-AgentService 'to update it'" in ps and "Stop-AgentService 'found stuck stopping'" in ps
    assert "protected override void OnStop() { StopWithin(\"stopped\"); }" in ps and "t.Join(10000)" in ps
    assert "Stuck stopping" in HTML and 'rep.state === "StopPending"' in HTML
