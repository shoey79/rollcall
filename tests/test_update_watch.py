"""An agent update that was fetched but didn't go in (1.147, owner 29 Dec: "Agent update was stopped ... the file contains
a virus or potentially unwanted software"; "I only discovered the agent rollout had stopped as I noticed it had not
gone up a version. So an alert also needs to be triggered"). Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_update_watch.py
"""
import asyncio
import re
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))


def _fake(rollout=None):
    import main
    told, failed = [], []

    async def notify(title, msg, tag=None, critical=False, level=None, cat=None):
        told.append((title, msg, cat))
    f = SimpleNamespace(agent_settings={"update_fetched": {}, "rollout": rollout or {}}, _save_agent_settings=lambda: None,
                        hosts={}, notify=notify, _tag=lambda h: "tag", UPDATE_GRACE=main.Monitor.UPDATE_GRACE,
                        _rollout_failed=lambda os_name, r, why="": failed.append((os_name, why)))
    return main, f, told, failed


def test_a_device_that_didnt_install_it():
    main, f, told, failed = _fake()
    agent = {"id": "a1", "hostname": "PC01", "os_family": "windows"}
    f.agent_settings["update_fetched"]["a1"] = {"version": "2.1.29", "at": 1000.0}

    async def go():
        main.Monitor.update_watch(f, agent, {"agent_version": "2.1.28", "os_family": "windows"}, 1030)   # too soon
        await asyncio.sleep(0)
        assert not told
        main.Monitor.update_watch(f, agent, {"agent_version": "2.1.28", "os_family": "windows", "update_error": {
            "version": "2.1.29", "error": "couldn't swap in the new version (Operation did not complete successfully because the file contains a virus or potentially unwanted software.)"}}, 1400)
        await asyncio.sleep(0)
        main.Monitor.update_watch(f, agent, {"agent_version": "2.1.28", "os_family": "windows"}, 1700)   # once per version
        await asyncio.sleep(0)
    asyncio.run(go())
    assert len(told) == 1 and told[0][0] == "⚠️ PC01: agent update didn't install" and told[0][2] == "updates"
    assert "antivirus (Microsoft Defender, say) blocked the new version" in told[0][1] and "tries again at each report" in told[0][1]
    main.Monitor.update_watch(f, agent, {"agent_version": "2.1.29", "os_family": "windows"}, 2000)        # in at last
    assert "a1" not in f.agent_settings["update_fetched"]


def test_the_first_device_stops_the_rollout_straight_away():
    main, f, told, failed = _fake({"windows": {"state": "testing", "pilot": "a1", "version": "2.1.29"}})
    agent = {"id": "a1", "hostname": "PC01", "os_family": "windows"}
    f.agent_settings["update_fetched"]["a1"] = {"version": "2.1.29", "at": 1000.0}
    main.Monitor.update_watch(f, agent, {"agent_version": "2.1.27", "os_family": "windows"}, 1200)   # an older agent: no reason sent
    assert failed == [("windows", "it still runs 2.1.27, so the new version didn't go in (its agent log says why)")] and not told


def test_wired_in_and_the_agent_says_why():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert "monitor.update_watch(agent, body, time.time())" in src
    assert 'self.agent_settings.setdefault("update_fetched", {})[agent["id"]]' in src
    pat = re.search(r're\.search\(r"(\\\\\(rollcall\|pingmonitor\)[^"]+)", str\(d\.get\("resource"\)', src).group(1)
    assert re.search(pat, r"file:_C:\ProgramData\Rollcall\RollcallAgent.ps1.new", re.I) and not re.search(pat, r"C:\Users\x\Downloads\tool.exe", re.I)
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "$ueFile = Join-Path $DataPath 'update-error.json'" in ps and "$report.update_error = [ordered]@{" in ps
    assert "$AgentVersion = '2.1.44'" in ps and "$ServiceVersion = '1.9.14'" in ps


def test_a_dealt_with_threat_shows_on_the_dashboard(tmp_path):
    """Owner, 29 Dec: "I have just gotten a green notification on the phone about defender ... I never saw it on the
    dashboard": the Defender check is amber for a day after a threat it dealt with, until acknowledged."""
    import secrets
    sys.path.insert(0, str(ROOT / "tests"))
    from test_update_signing_e2e import Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        base = {"hostname": "SRV01", "os": "Windows Server 2022", "os_family": "windows", "ips": ["127.0.0.1"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
        addon.approve_all()
        d = {"mode": "Normal", "antivirus_enabled": True, "realtime": True, "signature_age_days": 0}
        auth = {"Authorization": "Bearer " + tok}
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.29", "checks": {"defender": d}}, auth)

        def defender():
            h = next(x for x in addon.api("/api/status")["hosts"] if x["name"] == "SRV01")
            return next(c for c in h["services"] if c["key"] == "agent_defender")
        assert defender()["status"] == "green"
        det = {"time": "2026-12-29T00:22:52Z", "threat": "HackTool:PowerShell/Example.A", "resource": "file:_C:\\ProgramData\\Rollcall\\RollcallAgent.ps1.new", "action_success": True}
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.29", "checks": {"defender": {**d, "detections": [det]}}}, auth)
        c = defender()
        assert c["status"] == "amber" and "found and dealt with" in c["detail"] and "Rollcall's own agent" in c["detail"]
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.29", "checks": {"defender": d}}, auth)
        assert defender()["status"] == "amber"                     # the next report, with nothing new: still shown
    finally:
        addon.stop()


def test_a_stopped_rollout_shows_across_the_top():
    """Owner, 29 Dec: the "Windows agent update stopped" notification came, "but nothing on the overview dash"."""
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'snap["rollout_stopped"] = [' in src and 'r["state"], r["why"] = "failed", why or' in src
    assert 'id="roStop"' in page and 'document.getElementById("roStop").hidden = !ros.length;' in page and '"roStopGo").addEventListener("click", openAgents)' in page


def test_dealt_with_threats_can_be_acknowledged(tmp_path):
    """Owner, 29 Dec: "I see no option to acknowledge the Defender alerts". Amber (dealt with) can be; a new threat
    after it alerts again; red (not removed) still can't."""
    import secrets
    sys.path.insert(0, str(ROOT / "tests"))
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        base = {"hostname": "SRV01", "os": "Windows Server 2022", "os_family": "windows", "ips": ["127.0.0.1"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        d = {"mode": "Normal", "antivirus_enabled": True, "realtime": True, "signature_age_days": 0}

        def report(dets):
            call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.29", "checks": {"defender": {**d, "detections": dets}}}, auth)

        def host():
            return next(x for x in addon.api("/api/status")["hosts"] if x["name"] == "SRV01")

        def defender():
            return next(c for c in host()["services"] if c["key"] == "agent_defender")
        report([{"time": "2026-12-29T00:22:52Z", "threat": "HackTool:PowerShell/Example.A", "resource": "file:_C:\\Temp\\a.ps1", "action_success": True}])
        assert defender()["status"] == "amber"
        addon.api(f"/api/hosts/{host()['key']}/agent/ack", {"kind": "check", "check": "defender"}, "POST")
        assert defender()["status"] == "green"
        report([])                                                                   # nothing new: stays acknowledged
        assert defender()["status"] == "green"
        report([{"time": "2026-12-29T01:00:00Z", "threat": "Trojan:Win32/Example", "resource": "file:_C:\\Temp\\b.exe", "action_success": True}])
        assert defender()["status"] == "amber"                                       # a new one alerts again
        report([{"time": "2026-12-29T01:05:00Z", "threat": "Trojan:Win32/Example", "resource": "file:_C:\\Temp\\c.exe", "action_success": False}])
        assert defender()["status"] == "red"
        st, raw = call(addon.ui + f"/api/hosts/{host()['key']}/agent/ack", {"kind": "check", "check": "defender"}, UI, "POST")
        assert st == 400 and b"cleared on the device itself" in raw
    finally:
        addon.stop()
