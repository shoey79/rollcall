"""The agent service (Windows agent 1.0.72 on): its connection to Rollcall and what it says about a device.

1. The pure part (agentlive.py): states and verdicts from a connection's messages.
2. The real add-on, with a WebSocket client standing in for the service: the setting reaches the agent in its
   reply, a connection shows as live, Check now asks it to run, a restart it announces holds the device amber
   ("Restarting") until the hold runs out, a connection lost without a word turns an agent-checked device amber and
   then down, a report since means only the service went, and the fallback (a post every minute) works too.
3. On Windows (GitHub's Windows machines, as administrator): the real agent builds the service from the code inside
   it, installs it, and the service connects, answers Check now by starting the agent's task, says goodbye when
   stopped, and is removed when turned off. Made-up names only.
"""
import asyncio
import json
import re
import secrets
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agentlive as L  # noqa: E402


# -- 1. agentlive.py -----------------------------------------------------------------------------------------------
SVC_VER = re.search(r"\$ServiceVersion = '([0-9.]+)'", (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text()).group(1)

def test_states_and_verdicts():
    now = 10_000.0
    assert L.state(None, now) == (None, None) and L.verdict(None, now, None) == (None, None)
    ws = {"via": "ws", "connected": True, "since": now - 500, "seen": now - 20}
    assert L.state(ws, now) == ("live", now - 500) and L.verdict(ws, now, now - 200)[0] == "up"
    assert L.state({**ws, "seen": now - L.FRESH_WS - 1}, now)[0] == "lost"      # a dead connection nobody closed
    post = {"via": "post", "connected": False, "since": now - 500, "seen": now - 50}
    assert L.state(post, now)[0] == "live" and L.state({**post, "seen": now - L.FRESH_POST - 1}, now)[0] == "lost"
    # Said it's restarting: held, then (not back) down
    bye = {**ws, "connected": False, "bye": {"reason": "shutdown", "at": now - 60}}
    assert L.state(bye, now) == ("restarting", now - 60) and L.verdict(bye, now, now - 300) == ("hold", now - 60)
    late = {**bye, "bye": {"reason": "shutdown", "at": now - L.RESTART_HOLD - 1}}
    assert L.verdict(late, now, now - L.RESTART_HOLD - 100)[0] == "down"
    # Asleep or stopped: nothing to add (the usual checks decide)
    assert L.verdict({**bye, "bye": {"reason": "sleep", "at": now - 60}}, now, None) == (None, None)
    assert L.state({**bye, "bye": {"reason": "stopped", "at": now - 60}}, now)[0] == "stopped"
    # Lost without a word: nothing at first, amber, then down; a report since means only the service went
    lost = {**ws, "connected": False, "lost_at": now - 30}
    assert L.verdict(lost, now, now - 200) == (None, None)
    assert L.verdict({**lost, "lost_at": now - L.LOST_AMBER - 1}, now, now - 200)[0] == "amber"
    assert L.verdict({**lost, "lost_at": now - L.LOST_DOWN - 1}, now, now - 600)[0] == "down"
    assert L.verdict({**lost, "lost_at": now - L.LOST_DOWN - 1}, now, now - 10) == (None, None)


def test_what_the_service_listens_for():
    w = L.watch([4740, 4720, 4625, "x"], ["Kernel-Power:41", "6008", "disk:7", "nonsense"],
                [{"log": "Microsoft-Windows-AppLocker/EXE and DLL", "alert": [8004, 8007]}, {"log": "Other", "alert": []},
                 {"log": "security", "alert": [1]}], 20)
    logs = {x["log"]: x for x in w["logs"]}
    assert logs["Security"]["ids"] == [4740, 4720]                     # failed logons are counted, not one each
    assert logs["System"] == {"log": "System", "ids": [41, 6008, 7], "critical": True}
    assert logs["Application"] == {"log": "Application", "ids": [], "critical": True}
    assert logs[L.DEFENDER_LOG]["ids"] == [1116, 1117]
    assert logs["Microsoft-Windows-AppLocker/EXE and DLL"]["ids"] == [8004, 8007] and "Other" not in logs
    assert len(w["logs"]) == 5 and w["logons"] == 20                    # "security" again: not twice
    assert L.watch([], [], [], 0)["logons"] == 0 and "Security" not in {x["log"] for x in L.watch([], [], [], 0)["logs"]}
    assert w["services"] == []
    sv = L.watch([], [], [], 0, ["Print Spooler", "print spooler", "Bad'Name", "DNS Server"])["services"]
    assert sv == ["Print Spooler", "DNS Server"]                       # once each; none that would break the query
    got = L.clean_status({"watching": 6, "last_run": {"why": "Security event 4740", "ago_s": 42}})
    assert got == {"watching": 6, "last_run": {"why": "Security event 4740", "ago_s": 42}}
    assert "last_run" not in L.clean_status({"last_run": {"why": 5}})


def test_status_is_cleaned():
    got = L.clean_status({"type": "status", "cpu": 250, "mem": -3, "up_s": 3600.7, "service": "1.0.0" * 9, "agent": 5,
                          "evil": "x" * 9999, "cpu_extra": True})
    assert got == {"cpu": 100.0, "mem": 0.0, "up_s": 3600, "service": ("1.0.0" * 9)[:20]}
    assert L.clean_status({"cpu": True}) == {}                                 # a bool isn't a number
    assert L.bye_reason({"reason": "shutdown"}) == "shutdown" and L.bye_reason({"reason": "rm -rf"}) == "stopped"


# -- 2. the add-on, with a stand-in service ------------------------------------------------------------------------
def _setup(tmp_path, extra_env=None, https=False):
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon", https=https).start(extra_env={"PM_LIVE_TIMES": "6,3,8", **(extra_env or {})})
    key = addon.enrol_key("windows", addon.agent_url)
    tok = secrets.token_hex(32)
    base = {"hostname": "SRV01", "os": "Microsoft Windows Server 2022 Standard", "os_family": "windows",
            "os_build": "10.0.20348.100", "ips": ["192.168.1.30"]}
    call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
    addon.approve_all()
    auth = {"Authorization": "Bearer " + tok}
    st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {}}, auth)
    assert st == 200, raw
    return addon, tok, base, auth, json.loads(raw), UI, call


def signing_key(addon):
    """Rollcall's public key as an agent has it built in: the service needs it for the checks it's asked (1.7.0)."""
    import re
    from test_update_signing_e2e import UI, call
    script = call(f"{addon.ui}/api/agents/script?os=windows&server={addon.agent_url}", headers=UI)[1].decode("utf-8-sig")
    return re.search(r"\$UpdateKey = '([^']+)'", script).group(1)


def _host(addon, name="SRV01"):
    return next(h for h in addon.api("/api/status")["hosts"] if h["name"] == name)


def _wait(fn, secs=20):
    end = time.time() + secs
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.25)
    return fn()


def test_setting_reaches_the_agent(tmp_path):
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    try:
        assert reply["service"] == {"on": False}                                 # off unless chosen
        hkey = _host(addon)["key"]
        st, raw = call(addon.ui + f"/api/hosts/{hkey}/agent/service", {"mode": "on"}, UI)
        assert st == 200 and json.loads(raw)["service"]["on"] is True, raw
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {}}, auth)
        got = json.loads(raw)["service"]
        assert got["on"] is True and got["watch"]["logons"] == 20, got           # and what to listen for
        sec = next(x for x in got["watch"]["logs"] if x["log"] == "Security")   # 4767 (unlocks) with 4740, 1.149
        assert set(sec["ids"]) == {4740, 4767, 4720, 4726, 4728, 4732, 4756, 1102, 4719}
        det = json.loads(call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)[1])
        assert det["settings"]["service"]["mode"] == "on" and det["settings"]["service"]["default"] == "off"
        assert call(addon.ui + f"/api/hosts/{hkey}/agent/service", {"mode": "sometimes"}, UI)[0] == 400
        # The add-on option: every server (this device back to following it)
        call(addon.ui + f"/api/hosts/{hkey}/agent/service", {"mode": "default"}, UI)
        st, body = call(addon.ui + "/api/settings", {"values": {"agent_service": "servers"}}, UI)
        assert st == 200, body
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {}}, auth)
        assert json.loads(raw)["service"]["on"] is True
        # A stranger can't connect
        assert call(addon.agent_url + "/agent/live", {"type": "status"}, {"Authorization": "Bearer " + "0" * 64})[0] == 401
    finally:
        addon.stop()


def test_connection_check_now_restart_and_loss(tmp_path):
    import aiohttp
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    try:
        hkey = _host(addon)["key"]
        h = _host(addon)
        st, raw = call(addon.ui + f"/api/hosts/{hkey}", {"name": "SRV01", "host": "SRV01", "check_by": "agent"}, UI, "PUT")
        assert st == 200, raw

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.0.0", "agent": "1.0.72", "cpu": 12, "mem": 40, "up_s": 7200})
                live = await asyncio.to_thread(_wait, lambda: (_host(addon)["agent"].get("live") or {}).get("state") == "live")
                assert live, _host(addon)["agent"]
                assert _host(addon)["agent"]["live"]["status"] == {"cpu": 12.0, "mem": 40.0, "up_s": 7200, "service": "1.0.0", "agent": "1.0.72"}
                # Check now: the service is asked to run the checks; once a minute at most
                st, raw = await asyncio.to_thread(call, addon.ui + f"/api/check/{hkey}", {}, UI)
                assert json.loads(raw).get("agent") == "asked", raw
                msg = await ws.receive_json(timeout=5)
                assert msg == {"type": "run"}
                # Windows restarting: amber ("Restarting"), not down, until the hold (6 s here) runs out
                await ws.send_json({"type": "bye", "reason": "shutdown"})
                await ws.close()
                held = await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "amber" and _host(addon)["live_hold"])
                assert held, _host(addon)
                assert _host(addon)["agent"]["live"]["state"] == "restarting"
                down = await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "red", 30)
                assert down, _host(addon)
                # Back: connected again is up
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.0.0"})
                assert await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "green"), _host(addon)
                # Gone without a word, and no report since: amber, then down
                await ws.close()   # a clean close but no goodbye: as good as the network going
                assert await asyncio.to_thread(_wait, lambda: _host(addon)["agent"]["live"]["state"] == "lost")
                assert await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "amber", 30), _host(addon)
                assert await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "red", 30), _host(addon)
                # A report arrives: the computer's there, only the service went
                await asyncio.to_thread(call, addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {}}, auth)
                await asyncio.to_thread(call, addon.ui + f"/api/check/{hkey}", {}, UI)
                assert await asyncio.to_thread(_wait, lambda: _host(addon)["status"] == "green"), _host(addon)
        asyncio.run(scenario())
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "SRV01: agent service connected" in log and "says the computer is shutting down or restarting" in log
        assert "agent service connection lost" in log and tok not in log
    finally:
        addon.stop()


def test_live_figures_for_the_overview_and_graphs(tmp_path):
    """The service's 30-second CPU and memory: the Overview shows the latest, and the next report's graph point is
    their average, with the lowest and highest kept."""
    import aiohttp
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    try:
        hkey = _host(addon)["key"]

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                for cpu, mem in ((10, 40), (50, 44), (30, 42)):
                    await ws.send_json({"type": "status", "service": "1.1.0", "cpu": cpu, "mem": mem})
                assert await asyncio.to_thread(_wait, lambda: (_host(addon)["agent"]["live"] or {}).get("status", {}).get("cpu") == 30)
                det = json.loads((await asyncio.to_thread(call, addon.ui + f"/api/hosts/{hkey}/details", None, UI))[1])
                assert det["live_figures"]["cpu"] == 30 and det["live_figures"]["mem"] == 42
                st, raw = await asyncio.to_thread(call, addon.agent_url + "/agent/report",
                                                  {**base, "agent_version": "1.0.74", "checks": {}, "cpu_pct": 3,
                                                   "mem_total_mb": 8192, "mem_free_mb": 4096}, auth)
                assert st == 200, raw
                await ws.close()
        asyncio.run(scenario())
        m = json.loads(call(addon.ui + f"/api/hosts/{hkey}/metrics?series=cpu,mem&range=24h", None, UI)[1])
        cpu, mem = m["series"]["cpu"][-1], m["series"]["mem"][-1]
        assert cpu[1:] == [30.0, 10.0, 50.0], cpu          # not the report's 3%: the readings' average, lowest, highest
        assert mem[1:] == [42.0, 40.0, 44.0], mem
        det = json.loads(call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)[1])
        assert det["live_figures"] is None                  # disconnected: the report's figures again
    finally:
        addon.stop()


def test_posting_instead_of_a_websocket(tmp_path):
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    try:
        hkey = _host(addon)["key"]
        st, raw = call(addon.agent_url + "/agent/live", {"type": "status", "cpu": 5, "service": "1.0.0"}, auth)
        assert st == 200 and json.loads(raw) == {"ok": True, "run": False}, raw
        lv = _host(addon)["agent"]["live"]
        assert lv["state"] == "live" and lv["via"] == "post"
        # Each post adds to the Live graph rather than starting it again (it only ever had one point)
        for cpu in (7, 9):
            call(addon.agent_url + "/agent/live", {"type": "status", "cpu": cpu, "mem": 50}, auth)
        live = json.loads(call(addon.ui + f"/api/hosts/{hkey}/live", None, UI)[1])
        assert [p[1] for p in live["series"]["cpu"]] == [5.0, 7.0, 9.0], live
        st, raw = call(addon.ui + f"/api/check/{hkey}", {}, UI)
        assert json.loads(raw).get("agent") == "queued"                        # told with its next post
        assert json.loads(call(addon.agent_url + "/agent/live", {"type": "status"}, auth)[1])["run"] is True
        assert json.loads(call(addon.agent_url + "/agent/live", {"type": "status"}, auth)[1])["run"] is False
        call(addon.agent_url + "/agent/live", {"type": "bye", "reason": "stopped"}, auth)
        assert _host(addon)["agent"]["live"]["state"] == "stopped"
        assert call(addon.agent_url + "/agent/live", {"type": "status", "pad": "x" * 20000}, auth)[0] == 413
        # Revoked: gone, and refused
        aid = addon.agent("SRV01")["id"]
        call(addon.ui + f"/api/agents/{aid}", None, UI, "DELETE")
        assert call(addon.agent_url + "/agent/live", {"type": "status"}, auth)[0] == 401
    finally:
        addon.stop()


# -- 3. the service's own code ---------------------------------------------------------------------------------------
AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"


def service_source() -> str:
    text = AGENT.read_text(encoding="utf-8-sig")
    start = text.index("function Get-ServiceSource { return @'\n") + len("function Get-ServiceSource { return @'\n")
    return text[start:text.index("\n'@ }", start)]


def test_the_source_is_plain_csharp_5_and_ascii():
    src = service_source()
    assert src.isascii()
    assert "$\"" not in src and "?." not in src and "nameof(" not in src   # C# 6 and later: the compiler Windows has is C# 5
    assert 'public const string Version = "' in src
    ver = src.split('public const string Version = "')[1].split('"')[0]
    assert f"$ServiceVersion = '{ver}'" in AGENT.read_text(encoding="utf-8-sig")  # the agent reports the same version


def _mono():
    import shutil
    return shutil.which("mcs") and shutil.which("mono")


@pytest.mark.skipif(not _mono(), reason="needs Mono (mcs, mono) to build and run the service's code off Windows")
def test_the_service_code_under_mono(tmp_path):
    """The service's own code, built from the agent's copy with C# 5, run in its troubleshooting mode against the real
    add-on: it connects, sends its status, takes Check now (the task can't start off Windows, and it says so), and its
    goodbye on 'shutdown' turns into Restarting."""
    import subprocess
    (tmp_path / "svc").mkdir()
    (tmp_path / "RollcallService.cs").write_text(service_source())
    exe = tmp_path / "svc" / "RollcallService.exe"
    b = subprocess.run(["mcs", "-langversion:5", "-target:exe", "-r:System.ServiceProcess.dll", "-r:System.Web.Extensions.dll", "-r:System.Drawing.dll", "-r:System.Windows.Forms.dll",
                        "-r:System.Core.dll", "-r:System.Numerics.dll", "-r:Microsoft.CSharp.dll", "-out:" + str(exe), str(tmp_path / "RollcallService.cs"),
                        str(ROOT / "tests" / "stubs" / "EventingStub.cs")], capture_output=True, text=True)
    assert b.returncode == 0, b.stdout + b.stderr
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    proc = None
    try:
        hkey = _host(addon)["key"]
        (tmp_path / "svc" / "service.json").write_text(json.dumps({"token": tok, "servers": ["http://127.0.0.1:9", addon.agent_url],
                                                                    "pin": "", "pin_port": 0, "ignore_cert": False,
                                                                    "task": "Rollcall Agent", "agent": "1.0.73",
                                                                    "watch": {"logs": [{"log": "Security", "ids": [4740]}], "logons": 5}}))
        proc = subprocess.Popen(["mono", str(exe), "--console", str(tmp_path / "svc")], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert _wait(lambda: ((_host(addon)["agent"].get("live") or {}).get("status") or {}).get("service"), 40), \
            (tmp_path / "svc" / "service.log").read_text() if (tmp_path / "svc" / "service.log").exists() else "no log"
        assert _host(addon)["agent"]["live"]["status"].get("service") == SVC_VER
        assert _host(addon)["agent"]["live"]["status"].get("watching") == 0    # no event logs under Mono
        assert json.loads(call(addon.ui + f"/api/check/{hkey}", {}, UI)[1]).get("agent") == "asked"
        log = tmp_path / "svc" / "service.log"
        assert _wait(lambda: "Couldn't start the task 'Rollcall Agent'" in log.read_text(), 10), log.read_text()
        proc.stdin.write("shutdown\n")
        proc.stdin.flush()
        proc.wait(20)
        assert _host(addon)["agent"]["live"]["state"] == "restarting"
        text = log.read_text()
        assert "Connected to " + addon.agent_url in text and "Couldn't keep a connection to http://127.0.0.1:9" in text
        assert "Couldn't watch the Security log" in text
        assert "Windows is shutting down or restarting: told Rollcall" in text and tok not in text
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        addon.stop()


WIN_ADMIN = False
if sys.platform == "win32":
    try:
        import ctypes
        WIN_ADMIN = bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        WIN_ADMIN = False


@pytest.mark.skipif(not WIN_ADMIN, reason="needs Windows PowerShell on Windows, as an administrator (GitHub's Windows tests)")
def test_windows_agent_builds_installs_and_looks_after_the_service(tmp_path):
    import subprocess
    from test_update_signing_e2e import UI, Addon, WindowsAgent, call
    addon = Addon(tmp_path / "addon", https=False).start()
    agent = WindowsAgent(tmp_path)
    task = "Rollcall Agent"

    def svc_state():
        p = subprocess.run(["sc.exe", "query", "RollcallAgent"], capture_output=True, text=True)
        return "missing" if p.returncode else ("running" if "RUNNING" in p.stdout else "stopped" if "STOPPED" in p.stdout else p.stdout)

    def service_log():
        p = agent.data / "service.log"
        return p.read_text(errors="replace") if p.exists() else ""

    def run():
        # One run at a time: a run Check now started may still be finishing, and the agent skips while it is
        for _ in range(24):
            had = len(agent.log())
            agent.run()
            if "Another run is still going; skipped this one" not in agent.log()[had:]:
                return
            time.sleep(5)
        raise AssertionError("the agent kept skipping: " + agent.log()[-2000:])

    try:
        script = call(f"{addon.ui}/api/agents/script?os=windows&server={addon.agent_url}", headers=UI)[1]
        agent.installed.parent.mkdir(parents=True, exist_ok=True)
        agent.installed.write_bytes(script)
        agent.run()
        addon.approve_all()
        agent.run()
        hkey = next(h["key"] for h in addon.api("/api/status")["hosts"] if h.get("agent"))
        # The agent's task, as Install makes it, for Check now to start
        cmdfile = tmp_path / "run.cmd"   # the task's command can't be over 261 characters, and these paths are long
        cmdfile.write_text(f'@powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{agent.installed}" -DataPath "{agent.data}"\r\n')
        r = subprocess.run(["schtasks.exe", "/Create", "/TN", task, "/TR", f'"{cmdfile}"',
                            "/SC", "ONCE", "/ST", "23:59", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr

        # Turned on: built from the agent's own copy, installed, started, connected
        addon.api(f"/api/hosts/{hkey}/agent/service", {"mode": "on"}, "POST")
        run()
        log = agent.log()
        want = re.search(r"\$ServiceVersion = '([\d.]+)'", AGENT.read_text(encoding="utf-8")).group(1)   # whatever this agent builds
        assert f"Built the agent service {want}" in log and "Installed the agent service" in log, log[-3000:]
        assert svc_state() == "running", (svc_state(), log[-2000:])
        assert _wait(lambda: ((next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"].get("live") or {}).get("status") or {}).get("service"), 60), service_log()
        live = next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"]["live"]
        assert live["via"] == "ws" and live["status"].get("service") == SVC_VER and "up_s" in live["status"] and "mem" in live["status"], live
        assert "service.json" in [p.name for p in agent.data.iterdir()]

        # Check now: the service starts the agent's task, and a new report arrives
        before = addon.agent()["last_report"]
        assert json.loads(call(addon.ui + f"/api/check/{hkey}", {}, UI)[1]).get("agent") == "asked"
        assert _wait(lambda: (addon.agent()["last_report"] or 0) > before, 180), service_log() + agent.log()[-2000:]
        assert "Rollcall asked for the checks now: started the task 'Rollcall Agent'" in service_log()
        # The report says how the service is doing
        det = addon.api(f"/api/hosts/{hkey}/details")
        svc = det["report"]["service"]
        assert {k: svc.get(k) for k in ("on", "running", "version", "error")} == {"on": True, "running": True, "version": SVC_VER, "error": ""}, svc
        # 1.0.82: the restart count rides along (0 on a fresh install), and no Defender block is reported
        assert svc.get("restarts_24h") == 0 and not svc.get("asr"), svc
        assert svc.get("state") == "Running" and not svc.get("stuck"), svc   # 1.0.96: Windows' own word for it
        # ...and Windows has been told to restart the service if it ever stops on its own
        q = subprocess.run(["sc.exe", "qfailure", "RollcallAgent"], capture_output=True, text=True).stdout
        assert "RESTART" in q.upper(), q
        f = subprocess.run(["sc.exe", "qfailureflag", "RollcallAgent"], capture_output=True, text=True).stdout
        assert "TRUE" in f.upper(), f

        # Live event watching: a watched System event, and failed logons past the threshold (3 here), each start the
        # agent's run straight away (once the minute since the last one is up)
        st, body = call(addon.ui + "/api/settings", {"values": {"agent_event_watch": ["Kernel-Power:41", "RollcallTest:999"],
                                                                "agent_failed_logons": 3}}, UI)
        assert st == 200, body
        run()   # the reply carries the new list; the agent writes it for the service
        assert _wait(lambda: "(and 3 failed logons in 5 minutes)" in service_log(), 60), service_log()   # the new list, picked up
        assert "Watching for what Rollcall alerts on in: Security, System, Application" in service_log()
        before = addon.agent()["last_report"]
        r = subprocess.run(["eventcreate.exe", "/L", "SYSTEM", "/T", "ERROR", "/SO", "RollcallTest", "/ID", "999",
                            "/D", "A made-up event for Rollcall's tests"], capture_output=True, text=True)
        assert r.returncode == 0, r.stdout + r.stderr
        assert _wait(lambda: "System event 999: started the task 'Rollcall Agent'" in service_log(), 120), service_log()
        assert _wait(lambda: (addon.agent()["last_report"] or 0) > before, 180), agent.log()[-2000:]
        live = next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"]["live"]
        assert live["status"]["watching"] >= 3, live
        assert _wait(lambda: ((next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"]["live"]["status"]
                               .get("last_run") or {}).get("why")) == "System event 999", 60)
        # Failed logons: Windows records them once auditing them is on
        subprocess.run(["auditpol.exe", "/set", "/subcategory:{0CCE9215-69AE-11D9-BED3-505054503030}", "/failure:enable"], capture_output=True)
        import ctypes
        from ctypes import wintypes
        for _ in range(3):
            h = wintypes.HANDLE()
            ctypes.windll.advapi32.LogonUserW("rollcall-nobody", ".", "not-the-password", 2, 0, ctypes.byref(h))
        assert _wait(lambda: "3 failed logons in 5 minutes: started the task 'Rollcall Agent'" in service_log(), 150), service_log()

        # A watched Windows service changing state (the Print Spooler, watched on this device): the agent's run
        # starts straight away. Windows logs it by display name, which Rollcall knows from the agent's service list.
        addon.api(f"/api/hosts/{hkey}/agent/watch", {"name": "Spooler", "watch": True}, "POST")
        for _ in range(3):
            run()
            if "Print Spooler" in (agent.data / "service.json").read_text(encoding="utf-8-sig"):
                break
        assert "Print Spooler" in (agent.data / "service.json").read_text(encoding="utf-8-sig"), (agent.data / "service.json").read_text()
        assert _wait(lambda: "1 watched service)" in service_log(), 60), service_log()
        time.sleep(65)   # the minute since the last early run
        subprocess.run(["sc.exe", "stop", "Spooler"], capture_output=True)
        try:
            assert _wait(lambda: "The service 'Print Spooler' changed state: started the task 'Rollcall Agent'" in service_log(), 120), service_log()
        finally:
            subprocess.run(["sc.exe", "start", "Spooler"], capture_output=True)

        # A relay: a device checked from this computer's agent service (Windows' own ping and port check)
        uiport = int(addon.ui.rsplit(":", 1)[1].split("/")[0])
        st, raw = call(addon.ui + "/api/hosts", {"name": "REMOTE01", "host": "127.0.0.1", "relay": hkey,
                                                "checks": [f"Web=tcp:{uiport}"]}, UI, "POST")
        assert st in (200, 201), raw
        run()   # the reply makes it a relay; the agent writes that for the service
        assert _wait(lambda: '"relay":{"on":true' in (agent.data / "service.json").read_text(encoding="utf-8-sig"), 30)
        def remote():
            return next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "REMOTE01")
        end = time.time() + 120
        while time.time() < end and not (remote()["status"] == "green" and any(x.get("status") == "green" for x in remote().get("services") or [])):
            call(addon.ui + f"/api/check/{remote()['key']}", {}, UI)
            time.sleep(5)
        assert remote()["status"] == "green", (remote(), service_log()[-2000:])
        assert any(x.get("label") == "Web" and x.get("status") == "green" for x in remote().get("services") or []), remote()

        # Stopped: it says goodbye; the next run starts it again
        subprocess.run(["sc.exe", "stop", "RollcallAgent"], capture_output=True)
        assert _wait(lambda: (next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"].get("live") or {}).get("state") == "stopped", 30), service_log()
        assert _wait(lambda: "Stopping: told Rollcall" in service_log(), 20), service_log()   # written just after the goodbye goes
        run()
        assert svc_state() == "running", (svc_state(), agent.log()[-3000:], service_log()[-2000:])
        assert "The agent service wasn't running: started it" in agent.log(), (agent.log()[-3000:], service_log()[-2000:])
        assert _wait(lambda: (next(h for h in addon.api("/api/status")["hosts"] if h["key"] == hkey)["agent"].get("live") or {}).get("state") == "live", 60), service_log()

        # Rollcall's own HTTPS: once the agent has its key, the service connects to it, checking exactly that key
        addon.api("/api/agents/tls", {"https": True}, "POST")
        run()
        run()
        https_url = f"https://127.0.0.1:{addon.https_port}"
        assert _wait(lambda: "Connected to " + https_url in service_log(), 60), service_log()

        # Turned off: removed
        addon.api(f"/api/hosts/{hkey}/agent/service", {"mode": "off"}, "POST")
        run()
        assert "The agent service was turned off in Rollcall: removed it" in agent.log(), agent.log()[-2000:]
        assert svc_state() == "missing" and not (agent.data / "RollcallService.exe").exists()
        token = json.loads((agent.data / "state.json").read_text(encoding="utf-8-sig"))["token"]
        assert token not in service_log() and token not in agent.log()             # the token is never logged
    finally:
        subprocess.run(["sc.exe", "stop", "RollcallAgent"], capture_output=True)
        subprocess.run(["sc.exe", "delete", "RollcallAgent"], capture_output=True)
        subprocess.run(["schtasks.exe", "/Delete", "/TN", task, "/F"], capture_output=True)
        addon.stop()



def test_a_message_goes_out_straight_away(tmp_path):
    # Owner, 10 Dec: on Send, a device running the agent service is asked to run now, so the message shows within a
    # minute, and again a minute later so "shown" comes back then too (2 s here), not at the next report
    import aiohttp
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, {"PM_MSG_ACK_AFTER": "2"})
    try:
        hkey = _host(addon)["key"]
        assert call(addon.ui + "/api/settings", {"values": {"messages": True}}, UI)[0] == 200
        assert call(addon.ui + "/api/messages/included", {"keys": [hkey]}, UI)[0] == 200

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.0.0", "agent": "1.0.72"})
                assert await asyncio.to_thread(_wait, lambda: (_host(addon)["agent"].get("live") or {}).get("state") == "live")
                # Check now first: the next run would otherwise be held back for a minute
                await asyncio.to_thread(call, addon.ui + f"/api/check/{hkey}", {}, UI)
                assert await ws.receive_json(timeout=5) == {"type": "run"}
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/messages", {"text": "Printers are down until 2 pm.", "keys": [hkey], "hours": 4}, UI)
                out = json.loads(raw)
                assert st == 200 and out["to"] == 1 and out["now"] == 1, raw
                assert await ws.receive_json(timeout=5) == {"type": "run"}          # asked to run now, despite the minute
                # The run's report gets the message, and a minute (2 s) later the service is asked to run again
                st, raw = await asyncio.to_thread(call, addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {}}, auth)
                assert [m["text"] for m in json.loads(raw).get("messages") or []] == ["Printers are down until 2 pm."]
                assert await ws.receive_json(timeout=10) == {"type": "run"}
                # That run's report says it was shown: recorded, and the message isn't sent again
                st, raw = await asyncio.to_thread(call, addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.72", "checks": {},
                                                  "messages_shown": [{"id": out["id"], "sessions": 2}]}, auth)
                assert not json.loads(raw).get("messages")
                await ws.close()
        asyncio.run(scenario())
    finally:
        addon.stop()
