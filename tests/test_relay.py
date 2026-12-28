"""Relays (agent service 1.4.0, Windows agent 1.0.74): a device checked from another device's agent service, on its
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
from test_agent_service import signing_key, _host, _setup, _wait, service_source  # noqa: E402
import snmp as snmplib  # noqa: E402
import threading  # noqa: E402
import base64  # noqa: E402


class FakeSnmp:
    """A made-up SNMP v2c device on 127.0.0.1: answers every request with a GetResponse for the same OIDs (sysName
    filled in), counting what it was asked."""

    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.5)
        self.port = self.sock.getsockname()[1]
        self.asked = 0
        self.stop = False
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                continue
            try:
                _, msg, _ = snmplib._read(data, 0)
                i = 0
                _, _ver, i = snmplib._read(msg, i)
                _, comm, i = snmplib._read(msg, i)
                _, pdu, _ = snmplib._read(msg, i)
                rid, _err, binds = snmplib._binds(pdu)
                self.asked += 1
                reply = snmplib._request(comm.decode(), 0xA2, rid, [o for o, _v in binds], 0, 0, 2)
                self.sock.sendto(reply, addr)
            except Exception:  # noqa: BLE001
                continue

    def close(self):
        self.stop = True
        self.sock.close()


def _relay_setup(tmp_path, env=None, snmp=False):
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, env)
    srv = _host(addon)["key"]
    st, raw = call(addon.ui + f"/api/hosts/{srv}/agent/service", {"mode": "on"}, UI)
    assert st == 200, raw
    port = int(addon.ui.rsplit(":", 1)[1].split("/")[0])
    st, raw = call(addon.ui + "/api/hosts", {"name": "REMOTE01", "host": "127.0.0.1", "relay": srv,
                                            "checks": [f"Web=tcp:{port}", "syslog:device"] + (["snmp:device"] if snmp else [])}, UI, "POST")
    assert st in (200, 201), raw
    return addon, tok, base, auth, UI, call, srv


def test_the_relay_is_asked_and_its_answers_count(tmp_path):
    """With a stand-in service: Rollcall sends it the checks, its answers decide the device's state; without it,
    the device is unknown (not checked, no alert); syslog it passes on is filed under the device."""
    import aiohttp
    addon, tok, base, auth, UI, call, srv = _relay_setup(tmp_path)
    try:
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.74", "checks": {}}, auth)
        assert json.loads(raw)["service"]["relay"] == {"on": True, "syslog": True, "udp_ports": [], "tcp_ports": []}   # no SNMP check: no UDP
        remote = lambda: _host(addon, "REMOTE01")  # noqa: E731
        assert _wait(lambda: remote()["status"] == "unknown", 20), remote()      # no relay connected: not checked

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.5.0"})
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
                # From an address no device here has: not filed, but said (Rollcall's log, and the relay's details)
                await ws.send_json({"type": "syslog", "lines": [{"from": "192.168.2.99", "text": "<14>Jan 1 00:00:00 PRN01 printer: hello"}]})
                await ws.send_json({"type": "status", "service": "1.5.0", "syslog": {"listening": True, "in": 2}})
                await asyncio.sleep(1)
                sv = json.loads((await asyncio.to_thread(call, addon.ui + f"/api/hosts/{srv}/details", None, UI))[1])["settings"]["service"]
                assert sv["relay_syslog"]["in"] == 2 and sv["relay_syslog"]["filed"] == 1, sv["relay_syslog"]
                assert sv["relay_syslog"]["unmatched"] == [{"ip": "192.168.2.99", "count": 1}]
                assert sv["live"]["status"]["syslog_listening"] is True and sv["live"]["status"]["syslog_in"] == 2
                # The relay goes: the device isn't checked (unknown), no alert
                await ws.close()
                await asyncio.to_thread(call, addon.ui + f"/api/check/{remote()['key']}", {}, UI)
                assert await asyncio.to_thread(_wait, lambda: remote()["status"] == "unknown", 20), remote()
        asyncio.run(scenario())
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "REMOTE01" in log and "is down" not in log
        assert "(relay): syslog from 192.168.2.99, but no device checked from this relay has that address" in log
    finally:
        addon.stop()


def test_the_same_address_at_two_sites(tmp_path):
    """A printer on 192.168.1.100 here and another on 192.168.1.100 behind the relay: syslog the relay passes on is
    filed under its own device, and syslog arriving here under the local one; a new agent with that address isn't
    linked to either by address alone."""
    import aiohttp
    addon, tok, base, auth, UI, call, srv = _relay_setup(tmp_path)
    try:
        for name, extra in (("PRN-HERE", {}), ("PRN-THERE", {"relay": srv})):
            st, raw = call(addon.ui + "/api/hosts", {"name": name, "host": "192.168.1.100", "checks": ["syslog:device"], **extra}, UI, "POST")
            assert st in (200, 201), raw
        key = lambda n: _host(addon, n)["key"]  # noqa: E731
        rows = lambda n: json.loads(call(addon.ui + f"/api/hosts/{key(n)}/syslog", None, UI)[1]).get("rows") or []  # noqa: E731

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.5.0"})
                await ws.send_json({"type": "syslog", "lines": [{"from": "192.168.1.100", "text": "<11>Jan 1 00:00:00 PRN app: paper jam there"}]})
                assert await asyncio.to_thread(_wait, lambda: rows("PRN-THERE"), 10)
                await ws.close()
        asyncio.run(scenario())
        assert rows("PRN-HERE") == []
        assert "paper jam there" in json.dumps(rows("PRN-THERE"))
    finally:
        addon.stop()


def test_snmp_through_the_relay(tmp_path):
    """SNMP for a device checked from a relay: each request goes to the relay (as UDP to the SNMP port), which sends
    it on its network and passes the reply back; Rollcall's SNMP code is otherwise unchanged."""
    import aiohttp
    from test_update_signing_e2e import UI, Addon, call
    dev = FakeSnmp()
    addon = Addon(tmp_path / "addon").start(extra_env={"PM_SNMP_PORT": str(dev.port)})
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        base = {"hostname": "SRV01", "os": "Microsoft Windows Server 2022 Standard", "os_family": "windows", "os_build": "10.0.20348.100", "ips": ["192.168.1.30"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.76", "checks": {}}, auth)
        srv = _host(addon)["key"]
        call(addon.ui + f"/api/hosts/{srv}/agent/service", {"mode": "on"}, UI)
        st, raw = call(addon.ui + "/api/hosts", {"name": "SWITCH01", "host": "127.0.0.1", "relay": srv, "checks": ["snmp:device"]}, UI, "POST")
        assert st in (200, 201), raw
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.76", "checks": {}}, auth)
        assert json.loads(raw)["service"]["relay"]["udp_ports"] == [dev.port]     # SNMP only, to its port
        sw = lambda: _host(addon, "SWITCH01")  # noqa: E731

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await ws.send_json({"type": "hello", "service": "1.5.0"})
                kinds = []
                end = time.time() + 40
                while time.time() < end:
                    snmp = next((x for x in sw().get("services") or [] if x.get("label") == "SNMP"), {})
                    if snmp.get("status") == "green":
                        break
                    try:
                        m = await ws.receive_json(timeout=2)
                    except asyncio.TimeoutError:
                        await asyncio.to_thread(call, addon.ui + f"/api/check/{sw()['key']}", {}, UI)
                        continue
                    if m.get("type") != "probe":
                        continue
                    kinds.append(m["kind"])
                    if m["kind"] == "udp":   # what a relay does: send it on, pass the reply back
                        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                        u.settimeout(2)
                        u.sendto(base64.b64decode(m["data"]), ("127.0.0.1", m["port"]))
                        got = u.recvfrom(65535)[0]
                        u.close()
                        await ws.send_json({"type": "probe_result", "id": m["id"], "ok": True, "data": base64.b64encode(got).decode(), "ms": 1})
                    else:
                        await ws.send_json({"type": "probe_result", "id": m["id"], "ok": True, "ms": 1, "ip": "127.0.0.1"})
                snmp = next((x for x in sw().get("services") or [] if x.get("label") == "SNMP"), {})
                assert snmp.get("status") == "green", (sw(), kinds)
                assert "udp" in kinds and dev.asked > 0
                await ws.close()
        asyncio.run(scenario())
    finally:
        addon.stop()
        dev.close()


def _mono():
    return shutil.which("mcs") and shutil.which("mono")


@pytest.mark.skipif(not _mono(), reason="needs Mono (mcs, mono) to build and run the service's code off Windows")
def test_the_real_service_as_a_relay(tmp_path):
    """The service's own code as a relay: it checks the device's port for real, and passes on syslog sent to it."""
    (tmp_path / "svc").mkdir()
    (tmp_path / "RollcallService.cs").write_text(service_source())
    exe = tmp_path / "svc" / "RollcallService.exe"
    b = subprocess.run(["mcs", "-langversion:5", "-target:exe", "-r:System.ServiceProcess.dll", "-r:System.Web.Extensions.dll", "-r:System.Drawing.dll", "-r:System.Windows.Forms.dll",
                        "-r:System.Core.dll", "-r:System.Numerics.dll", "-r:Microsoft.CSharp.dll", "-out:" + str(exe), str(tmp_path / "RollcallService.cs"),
                        str(ROOT / "tests" / "stubs" / "EventingStub.cs")], capture_output=True, text=True)
    assert b.returncode == 0, b.stdout + b.stderr
    dev = FakeSnmp()
    addon, tok, base, auth, UI, call, srv = _relay_setup(tmp_path, {"PM_SNMP_PORT": str(dev.port)}, snmp=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    sport = s.getsockname()[1]
    s.close()
    proc = None
    try:
        (tmp_path / "svc" / "service.json").write_text(json.dumps({
            "token": tok, "servers": [addon.agent_url], "pin": "", "pin_port": 0, "ignore_cert": False, "task": "Rollcall Agent",
            "agent": "1.0.76", "relay": {"on": True, "syslog": True, "port": sport, "udp_ports": [dev.port]}, "key": signing_key(addon)}))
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
        assert "Syslog: the first message from 127.0.0.1, passed on to Rollcall" in log.read_text()
        # SNMP, sent on by the real service to the (made-up) device's SNMP port
        end = time.time() + 60
        snmp = {}
        while time.time() < end:
            snmp = next((x for x in remote().get("services") or [] if x.get("label") == "SNMP"), {})
            if snmp.get("status") == "green":
                break
            call(addon.ui + f"/api/check/{remote()['key']}", {}, UI)
            time.sleep(3)
        assert snmp.get("status") == "green" and dev.asked > 0, (remote(), log.read_text())
        proc.stdin.write("stop\n")
        proc.stdin.flush()
        proc.wait(20)
    finally:
        if proc and proc.poll() is None:
            proc.kill()
        addon.stop()
        dev.close()
