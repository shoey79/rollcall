"""Relays (agent service 1.3.0, Windows agent 1.0.74): a device checked from another device's agent service, on its
own network. Rollcall still decides when to check; the relay does the ping, port or web request there, and passes on
syslog it receives. Without its relay connected, the device isn't checked and doesn't alert. Made-up names only."""
import asyncio
import json
import secrets
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
from test_agent_service import _host, _setup, _wait, service_source  # noqa: E402


def _relay_setup(tmp_path):
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    srv = _host(addon)["key"]
    st, raw = call(addon.ui + f"/api/hosts/{srv}/agent/service", {"mode": "on"}, UI)
    assert st == 200, raw
    port = int(addon.ui.rsplit(":", 1)[1].split("/")[0])
    st, raw = call(addon.ui + "/api/hosts", {"name": "REMOTE01", "host": "127.0.0.1", "relay": srv,
                                            "checks": [f"Web=tcp:{port}", "syslog:device"]}, UI, "POST")
    assert st in (200, 201), raw
    return addon, tok, base, auth, UI, call, srv


def test_the_relay_is_asked_and_its_answers_count(tmp_path):
    """With a stand-in service: Rollcall sends it the checks, its answers decide the device's state; without it,
    the device is unknown (not checked, no alert); syslog it passes on is filed under the device."""
    import aiohttp
    addon, tok, base, auth, UI, call, srv = _relay_setup(tmp_path)
    try:
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.74", "checks": {}}, auth)
        assert json.loads(raw)["service"]["relay"] == {"on": True, "syslog": True}
        remote = lambda: _host(addon, "REMOTE01")  # noqa: E731
        assert _wait(lambda: remote()["status"] == "unknown", 20), remote()      # no relay connected: not checked

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.3.0"})
                seen = []
                end = time.time() + 30
                while time.time() < end and remote()["status"] != "green":
                    try:
                        m = await ws.receive_json(timeout=2)
                    except asyncio.TimeoutError:
                        await asyncio.to_thread(call, addon.ui + f"/api/check/{remote()['key']}", {}, UI)
                        continue
                    if m.get("type") != "probe":
                        continue
                    seen.append(m["kind"])
                    await ws.send_json({"type": "probe_result", "id": m["id"], "ok": True, "ms": 1.5,
                                        "detail": "answered", "ip": "192.168.2.10"})
                assert remote()["status"] == "green", (remote(), seen)
                assert "ping" in seen and remote()["ip"] == "192.168.2.10"            # looked up and pinged there
                # Syslog the relay passes on: filed under the device with that address
                await ws.send_json({"type": "syslog", "lines": [{"from": "192.168.2.10", "text": "<11>Jan 1 00:00:00 REMOTE01 app: disk failure"}]})
                det = await asyncio.to_thread(_wait, lambda: json.loads(call(addon.ui + f"/api/hosts/{remote()['key']}/syslog", None, UI)[1]).get("rows"), 10)
                assert det, "relayed syslog not filed"
                # The relay goes: the device isn't checked (unknown), no alert
                await ws.close()
                await asyncio.to_thread(call, addon.ui + f"/api/check/{remote()['key']}", {}, UI)
                assert await asyncio.to_thread(_wait, lambda: remote()["status"] == "unknown", 20), remote()
        asyncio.run(scenario())
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "REMOTE01" in log and "is down" not in log
    finally:
        addon.stop()


def _mono():
    return shutil.which("mcs") and shutil.which("mono")


@pytest.mark.skipif(not _mono(), reason="needs Mono (mcs, mono) to build and run the service's code off Windows")
def test_the_real_service_as_a_relay(tmp_path):
    """The service's own code as a relay: it checks the device's port for real, and passes on syslog sent to it."""
    (tmp_path / "svc").mkdir()
    (tmp_path / "RollcallService.cs").write_text(service_source())
    exe = tmp_path / "svc" / "RollcallService.exe"
    b = subprocess.run(["mcs", "-langversion:5", "-target:exe", "-r:System.ServiceProcess.dll", "-r:System.Web.Extensions.dll",
                        "-r:System.Core.dll", "-r:Microsoft.CSharp.dll", "-out:" + str(exe), str(tmp_path / "RollcallService.cs"),
                        str(ROOT / "tests" / "stubs" / "EventingStub.cs")], capture_output=True, text=True)
    assert b.returncode == 0, b.stdout + b.stderr
    addon, tok, base, auth, UI, call, srv = _relay_setup(tmp_path)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    sport = s.getsockname()[1]
    s.close()
    proc = None
    try:
        (tmp_path / "svc" / "service.json").write_text(json.dumps({
            "token": tok, "servers": [addon.agent_url], "pin": "", "pin_port": 0, "ignore_cert": False, "task": "Rollcall Agent",
            "agent": "1.0.74", "relay": {"on": True, "syslog": True, "port": sport}}))
        proc = subprocess.Popen(["mono", str(exe), "--console", str(tmp_path / "svc")], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        log = tmp_path / "svc" / "service.log"
        remote = lambda: _host(addon, "REMOTE01")  # noqa: E731
        assert _wait(lambda: log.exists() and "Receiving syslog (UDP %d)" % sport in log.read_text(), 30), log.read_text() if log.exists() else ""
        end = time.time() + 60
        while time.time() < end:
            web = next((x for x in remote().get("services") or [] if x.get("label") == "Web"), {})
            if web.get("status") == "green":
                break
            call(addon.ui + f"/api/check/{remote()['key']}", {}, UI)
            time.sleep(3)
        web = next((x for x in remote().get("services") or [] if x.get("label") == "Web"), {})
        assert web.get("status") == "green", (remote(), log.read_text())   # the relay connected to the port for real
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<11>Jan 1 00:00:00 REMOTE01 app: disk failure", ("127.0.0.1", sport))
        u.close()
        assert _wait(lambda: json.loads(call(addon.ui + f"/api/hosts/{remote()['key']}/syslog", None, UI)[1]).get("rows"), 15), log.read_text()
        proc.stdin.write("stop\n")
        proc.stdin.flush()
        proc.wait(20)
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        addon.stop()
