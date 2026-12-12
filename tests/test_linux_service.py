"""The agent service on Linux (agent 1.0.29): the agent's own script, run by a second systemd unit with --live. The
same connection, Restarting/Stopped, Check now, journal watching and relaying as the Windows service. Made-up names
only (SRV01, REMOTE01, 127.0.0.1)."""
import importlib.util
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
LINUX = ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py"
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
from test_agent_service import _host, _wait  # noqa: E402
from test_relay import FakeSnmp  # noqa: E402


def _agent(tmp_path, server, key, update_key=None):
    prefix = tmp_path / "root"
    path = prefix / "usr/local/lib/rollcall/rollcall-agent.py"
    path.parent.mkdir(parents=True)
    text = LINUX.read_text().replace('SERVER = "__PM_SERVER__"', f'SERVER = "{server}"', 1)
    if update_key:   # Rollcall's key, as a download has it: relaying needs Rollcall's signature (1.132)
        text = text.replace('UPDATE_KEY = "__PM_UPDATE_KEY__"', f'UPDATE_KEY = "{update_key}"', 1)
    path.write_text(text.replace('ENROL_KEY = "__PM_ENROL_KEY__"', f'ENROL_KEY = "{key}"', 1))
    return prefix, path


def _run(prefix, path, *args, env=None):
    p = subprocess.run([sys.executable, str(path), *args], env={**os.environ, "PM_PREFIX": str(prefix), **(env or {})},
                       capture_output=True, text=True, timeout=300)
    return p


def _log(prefix):
    p = prefix / "var/lib/rollcall/agent.log"
    return p.read_text(errors="replace") if p.exists() else ""


@pytest.mark.skipif(not shutil.which("ping"), reason="the relay's ping uses the ping command")
def test_the_linux_service_end_to_end(tmp_path):
    from test_update_signing_e2e import UI, Addon, call
    dev = FakeSnmp()
    addon = Addon(tmp_path / "addon").start(extra_env={"PM_LIVE_TIMES": "6,3,8", "PM_SNMP_PORT": str(dev.port)})
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    sport = s.getsockname()[1]
    s.close()
    from test_agent_service import signing_key
    prefix, path = _agent(tmp_path, addon.agent_url, addon.enrol_key("linux", addon.agent_url), signing_key(addon))
    live = None
    # A TLS service on REMOTE01's network that still accepts TLS 1.0 (1.121: its certificate, read through the relay)
    import ssl
    import threading
    from test_tlsscan import _cert
    _cert(tmp_path)
    tctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    tctx.minimum_version = ssl.TLSVersion.TLSv1
    tctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    tsock = socket.socket()
    tsock.bind(("127.0.0.1", 0))
    tsock.listen(8)
    tport = tsock.getsockname()[1]

    def serve():
        while True:
            try:
                c, _ = tsock.accept()
            except OSError:
                return
            try:
                with tctx.wrap_socket(c, server_side=True) as sc:
                    sc.settimeout(2)
                    sc.recv(10)
            except (OSError, ssl.SSLError):
                c.close()
    threading.Thread(target=serve, daemon=True).start()
    try:
        _run(prefix, path)                                         # asks to join
        addon.approve_all()
        r = _run(prefix, path)
        assert "Report sent" in _log(prefix), _log(prefix) + r.stderr
        h = next(x for x in addon.api("/api/status")["hosts"] if x.get("agent"))
        hkey, name = h["key"], h["name"]
        unit = prefix / "etc/systemd/system/rollcall-agent-live.service"
        assert not unit.exists()                                   # off unless chosen
        det = json.loads(call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)[1])
        assert det["settings"]["service"]["on"] is False and det["settings"]["service"]["mode"] == "default"
        st, raw = call(addon.ui + f"/api/hosts/{hkey}/agent/service", {"mode": "on"}, UI)
        assert st == 200 and json.loads(raw)["service"]["on"] is True, raw
        port = int(addon.ui.rsplit(":", 1)[1].split("/")[0])
        st, raw = call(addon.ui + "/api/hosts", {"name": "REMOTE01", "host": "127.0.0.1", "relay": hkey,
                                                "checks": [f"Web=tcp:{port}", "syslog:device", "snmp:device", f"cert:{tport}"]}, UI, "POST")
        assert st in (200, 201), raw
        _run(prefix, path)
        assert unit.exists() and "--live" in unit.read_text() and "Restart=always" in unit.read_text()
        conf = json.loads((prefix / "var/lib/rollcall/live.json").read_text())
        assert conf["relay"]["on"] and conf["relay"]["syslog"] and conf["relay"]["udp_ports"] == [dev.port], (conf, _log(prefix)[-1500:])
        assert conf["relay"]["tcp_ports"] == [tport], conf
        assert conf["watch"]["logons"] == 20 and conf["task"] == "rollcall-agent.service", conf
        assert "Installed the agent service" in _log(prefix)
        rep = json.loads(call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)[1])
        _run(prefix, path)                                         # how the service is goes with the next report
        # The service itself
        live = subprocess.Popen([sys.executable, str(path), "--live"], env={**os.environ, "PM_PREFIX": str(prefix),
                                "PM_SYSLOG_PORT": str(sport)}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert _wait(lambda: "Connected to " + addon.agent_url in _log(prefix), 30), _log(prefix)
        assert "Receiving syslog (UDP %d)" % sport in _log(prefix)
        det = lambda: json.loads(call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)[1])  # noqa: E731
        assert _wait(lambda: ((det()["settings"]["service"].get("live") or {}).get("state") == "live"), 20), det()["settings"]["service"]
        assert _wait(lambda: (det()["settings"]["service"]["live"].get("status") or {}).get("service"), 40)
        rep = det()
        assert rep["settings"]["service"]["relay_for"] == ["REMOTE01"]
        # The graphs' Live view (1.120): the readings as they arrive
        lv = json.loads(call(addon.ui + f"/api/hosts/{hkey}/live", None, UI)[1])
        assert lv["live"] is True and lv["step"] == 30 and lv["series"]["mem"], lv
        # Check now: Rollcall asks; the service starts the agent's unit
        call(addon.ui + f"/api/check/{hkey}", {}, UI)
        assert _wait(lambda: "Rollcall asked for the checks now: started rollcall-agent.service" in _log(prefix), 30), _log(prefix)
        # Relaying: the port, for real, from here
        remote = lambda: _host(addon, "REMOTE01")  # noqa: E731
        for label in ("Web", "SNMP"):
            end, got = time.time() + 60, {}
            while time.time() < end:
                got = next((x for x in remote().get("services") or [] if x.get("label") == label), {})
                if got.get("status") == "green":
                    break
                call(addon.ui + f"/api/check/{remote()['key']}", {}, UI)
                time.sleep(3)
            assert got.get("status") == "green", (label, remote(), _log(prefix))
        assert dev.asked > 0
        # The certificate, read from the relay; and the old TLS it accepts, asked from there too (1.121)
        end, cert = time.time() + 60, {}
        while time.time() < end:
            cert = next((x for x in remote().get("services") or [] if x.get("label", "").startswith("Cert")), {})
            if "valid until" in (cert.get("detail") or ""):
                break
            call(addon.ui + f"/api/check/{remote()['key']}", {}, UI)
            time.sleep(3)
        assert "srv01.contoso.local" in cert.get("detail", "") and "still accepts TLS 1.0" in cert["detail"], (cert, _log(prefix))
        assert cert["status"] == "amber"
        assert remote()["status"] == "green", remote()                # its ping, from the relay
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.sendto(b"<11>Jan 1 00:00:00 REMOTE01 app: disk failure", ("127.0.0.1", sport))
        u.close()
        assert _wait(lambda: json.loads(call(addon.ui + f"/api/hosts/{remote()['key']}/syslog", None, UI)[1]).get("rows"), 15), _log(prefix)
        assert "Syslog: the first message from 127.0.0.1, passed on to Rollcall" in _log(prefix)
        # Stopped: it says goodbye; Rollcall shows it stopped, not lost
        live.send_signal(signal.SIGTERM)
        live.wait(20)
        assert "Stopping: told Rollcall" in _log(prefix), _log(prefix)
        assert _wait(lambda: (det()["settings"]["service"].get("live") or {}).get("state") == "stopped", 20), det()["settings"]["service"]
        # Turned off: the unit and its settings go
        call(addon.ui + f"/api/hosts/{hkey}/agent/service", {"mode": "off"}, UI)
        _run(prefix, path)
        assert not unit.exists() and not (prefix / "var/lib/rollcall/live.json").exists()
        assert "The agent service was turned off in Rollcall: removed it" in _log(prefix)
        assert name
    finally:
        if live and live.poll() is None:
            live.kill()
        addon.stop()
        dev.close()
        tsock.close()


def _load(tmp_path):
    spec = importlib.util.spec_from_file_location("live_agent", LINUX)
    mod = importlib.util.module_from_spec(spec)
    os.environ["PM_PREFIX"] = str(tmp_path)
    try:
        spec.loader.exec_module(mod)
    finally:
        os.environ.pop("PM_PREFIX", None)
    return mod


def test_what_in_the_journal_starts_a_run(tmp_path):
    """journalctl -f -o json lines: what Rollcall alerts on starts the agent's run (no more than 12 an hour early);
    anything else doesn't."""
    mod = _load(tmp_path)
    lv = mod.Live()
    lv.units, lv.logon_threshold = {"nginx.service"}, 3
    asked = []
    lv.request_run = lambda why, early: asked.append(why)
    lines = [
        {"_TRANSPORT": "kernel", "PRIORITY": "3", "MESSAGE": "EXT4-fs error (device sda1): bad block"},
        {"_TRANSPORT": "kernel", "PRIORITY": "3", "MESSAGE": "Buffer I/O error on dev sr0, logical block 0"},   # empty CD drive
        {"_TRANSPORT": "kernel", "PRIORITY": "6", "MESSAGE": "eth0: link up"},
        {"_PID": "1", "UNIT": "nginx.service", "MESSAGE": "Stopped nginx.service - A web server."},
        {"_PID": "1", "UNIT": "cron.service", "MESSAGE": "Started cron.service."},
        {"_PID": "1", "UNIT": "backup.service", "MESSAGE": "backup.service: Failed with result 'exit-code'."},
    ] + [{"SYSLOG_IDENTIFIER": "sshd", "MESSAGE": "Failed password for invalid user admin from 192.168.1.50 port 2222 ssh2"}] * 4
    proc = type("P", (), {"stdout": io.StringIO("".join(json.dumps(x) + "\n" for x in lines) + "not json\n")})()
    lv.journal = proc
    lv.follow(proc)
    assert asked == ["The kernel: EXT4-fs error (device sda1): bad block", "The service 'nginx.service' changed state",
                     "The service 'backup.service' failed", "3 failed logins in 5 minutes"], asked


def test_early_runs_are_limited_and_spaced(tmp_path):
    mod = _load(tmp_path)
    lv = mod.Live()
    for i in range(20):
        lv.request_run("x", True)
        lv.run_due = 0.0
    assert len(lv.early) == 12                         # no more than 12 early runs an hour
    lv.early, lv.last_run = [], time.time()
    lv.request_run("y", True)
    assert lv.run_due >= lv.last_run + 59              # and a minute apart


def test_unit_written_and_removed_by_what_rollcall_says(tmp_path):
    mod = _load(tmp_path)
    state = {"token": "t" * 64}
    mod.sync_live(state, {"on": True, "watch": {"logons": 5, "services": ["nginx"]}, "relay": {"on": False}}, {"server": "http://192.168.1.5:8100"})
    unit = tmp_path / "etc/systemd/system/rollcall-agent-live.service"
    assert state["service"] == {"on": True, "running": True, "version": mod.AGENT_VERSION}
    assert "ExecStart=/usr/bin/env python3 /usr/local/lib/rollcall/rollcall-agent.py --live" in unit.read_text()
    assert json.loads((tmp_path / "var/lib/rollcall/live.json").read_text())["watch"]["services"] == ["nginx"]
    mod.sync_live(state, {"on": False}, {})
    assert not unit.exists() and "service" not in state


def test_a_relay_does_only_signed_checks_for_itself(tmp_path):
    """Security review R2 (1.132): each check asked of a relay is signed by Rollcall for that one computer, with an
    expiry. Unsigned, signed for another computer, changed, or expired: not done."""
    pytest.importorskip("cryptography")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
    import updatesign
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "k.pem").write_bytes(pem)
    signer = updatesign.SigningKey(tmp_path / "k.pem")
    mod = _load(tmp_path)
    mod.UPDATE_KEY = signer.public()
    lv = mod.Live()
    lv.state = {"token": "t" * 64}
    me = mod.device_tag("t" * 64)

    def probe(device=me, expires=None, tamper=False):
        p = json.dumps({"kind": "tcp", "host": "192.168.1.20", "port": 22, "id": 7, "device": device,
                        "expires": int(expires if expires is not None else time.time() + 60)})
        sig = signer.sign(b"rollcall-probe/1\n" + p.encode())
        return {"type": "probe", "id": 7, "p": p.replace("22", "23") if tamper else p, "sig": sig}
    assert lv.signed_probe(probe())[0]["port"] == 22
    assert lv.signed_probe({"type": "probe", "id": 7, "kind": "tcp", "host": "192.168.1.20", "port": 22})[1] == "it wasn't signed by Rollcall"
    assert lv.signed_probe(probe(tamper=True))[1] == "its signature isn't Rollcall's"
    assert lv.signed_probe(probe(device="0" * 16))[1] == "it was for another computer"
    assert lv.signed_probe(probe(expires=time.time() - 5))[1] == "it had expired"
