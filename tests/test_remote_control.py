"""Remote control (1.147, owner 28 Dec: "the ability to remote control the device ... Some protections built in such as
notifying any active users"; "an option that needs to be turned on in the settings"): an admin's command line or screen
through the agent's own connection, each session signed by Rollcall for that one device. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_remote_control.py
"""
import asyncio
import json
import secrets
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import remote as R  # noqa: E402


def test_what_may_pass():
    sh = R.new_session("k", "a", "shell", "Admin", "u1", "ws")
    dk = R.new_session("k", "a", "desktop", "Admin", "u1", "ws")
    assert R.clean_in(sh, {"text": "Get-Service\n"})["text"] == "Get-Service\n" and R.clean_in(sh, {"ctrl": "c"})["ctrl"] == "c"
    assert R.clean_in(sh, {"t": "m", "x": 0.5, "y": 0.5}) is None                    # no mouse on a command line
    assert R.clean_in(dk, {"text": "x"}) is None
    assert R.clean_in(dk, {"t": "m", "x": 0.25, "y": 1, "b": 0, "d": True})["ev"] == {"t": "m", "x": 0.25, "y": 1.0, "b": 0, "d": True}
    for bad in ({"t": "m", "x": 2, "y": 0}, {"t": "k", "vk": 300, "d": True}, {"t": "k", "vk": 65}, {"t": "w", "dy": 500}, {"t": "run", "cmd": "x"}):
        assert R.clean_in(dk, bad) is None, bad
    assert R.clean_out(dk, {"type": "remote_frame", "jpg": "AAAA", "w": 1920, "h": 1080})["t"] == "frame"
    assert R.clean_out(dk, {"type": "remote_out", "text": "x"}) is None and R.clean_out(sh, {"type": "remote_frame", "jpg": "A", "w": 1, "h": 1}) is None
    assert R.clean_out(dk, {"type": "remote_frame", "jpg": "A" * (R.FRAME_MAX + 1), "w": 1, "h": 1}) is None
    assert R.clean_in(dk, {"t": "cad"})["ev"] == {"t": "cad"} and R.clean_in(sh, {"t": "cad"}) is None   # Ctrl+Alt+Del: the screen only
    assert R.can("windows", "2.1.27") == "its agent needs 2.1.28 or later" and R.can("linux", "2.0.8") == "" and R.can("openwrt", "9") != ""


def _signer(tmp_path):
    pytest.importorskip("cryptography")
    import updatesign
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "k.pem").write_bytes(pem)
    return updatesign.SigningKey(tmp_path / "k.pem")


def test_linux_agent_shell(tmp_path, monkeypatch):
    from test_linux_service import _load
    signer = _signer(tmp_path)
    mod = _load(tmp_path)
    mod.UPDATE_KEY = signer.public()
    told = []
    monkeypatch.setattr(mod, "send_to_terminals", lambda text: told.append(text) or 0)
    monkeypatch.setattr(mod, "rc_x_session", lambda: (None, "Nobody is signed in to a desktop (X11) on it: the command line works"))
    lv = mod.Live()
    lv.state = {"token": "t" * 64}
    sent = []
    lv.send = lambda m: sent.append(m)
    sid = secrets.token_hex(16)
    lv.tls = True   # connected over Rollcall's HTTPS (2.0.10, review S1): see the end for plain HTTP

    def opener(kind="shell", prefix=b"rollcall-remote/1\n", device=None, sid=sid):
        s = {"sid": sid, "kind": kind, "by": "Admin", "device": device or mod.device_tag("t" * 64), "expires": int(time.time() + 60)}
        return R.open_message(s, s["device"], lambda b: signer.sign(prefix + b[len(b"rollcall-remote/1\n"):]))
    # Signed as a relay check, or for another computer: nothing opened
    lv.handle(json.dumps(opener(prefix=b"rollcall-probe/1\n")))
    lv.handle(json.dumps(opener(device="0" * 16)))
    assert not lv.remote and [m["why"] for m in sent] == ["Not opened: its signature isn't Rollcall's", "Not opened: it was for another computer"]
    sent.clear()
    lv.handle(json.dumps(opener()))
    assert sid in lv.remote and sent[0] == {"type": "remote_ready", "note": "a shell as root", "sid": sid}
    lv.handle(json.dumps({"type": "remote_in", "sid": sid, "text": "echo rc-$((40+2))\n"}))

    def out():
        return "".join(m.get("text", "") for m in sent if m["type"] == "remote_out")
    end = time.time() + 10
    while "rc-42" not in out() and time.time() < end:
        time.sleep(0.1)
    assert "rc-42" in out() and "echo rc-" not in out()            # run, and not echoed back
    lv.handle(json.dumps({"type": "remote_in", "sid": "f" * 32, "text": "echo nope\n"}))   # another session's id: ignored
    lv.handle(json.dumps({"type": "remote_close", "sid": sid}))
    assert sid not in lv.remote
    assert told == []   # a command line isn't shown to whoever is signed in (owner, 29 Dec): only the screen is
    sent.clear()
    lv.handle(json.dumps(opener()))                                            # the same signed session again: not opened
    assert sid not in lv.remote and not sent
    # The screen with no desktop says why
    sent.clear()
    sid2 = secrets.token_hex(16)
    lv.handle(json.dumps(opener("desktop", sid=sid2)))
    assert sent == [{"type": "remote_end", "why": "Nobody is signed in to a desktop (X11) on it: the command line works", "sid": sid2}] and not lv.remote
    assert mod.rc_keysym(65) == "a" and mod.rc_keysym(13) == "Return" and mod.rc_keysym(113) == "F2"
    # Over plain HTTP: not opened
    sent.clear()
    lv.tls = False
    sid3 = secrets.token_hex(16)
    lv.handle(json.dumps(opener(sid=sid3)))
    assert not lv.remote and sent and "plain HTTP" in sent[0]["why"]


def test_through_the_add_on(tmp_path):
    import aiohttp
    from test_agent_service import _setup, signing_key
    from test_linux_service import _load
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, https=True)
    try:
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.28", "checks": {}}, auth)
        hkey = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "SRV01")["key"]
        st, raw = call(addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
        assert st == 400 and b"turned off" in raw                                         # off by default
        addon.api("/api/settings", {"values": {"remote_control": True}}, "POST")
        st, raw = call(addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
        assert st == 400 and b"isn't connected" in raw                                    # its service must be connected
        mod = _load(tmp_path)
        mod.UPDATE_KEY = signing_key(addon)
        lv = mod.Live()
        lv.state = {"token": tok}

        async def scenario():
            async with aiohttp.ClientSession() as s:
                # (review S1) its service on plain HTTP: no session
                plain = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
                await plain.send_json({"type": "hello", "service": "1.9.0", "agent": "2.1.28"})
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
                assert st == 400 and b"plain HTTP" in raw, raw
                await plain.close()
                ws = await s.ws_connect(f"wss://127.0.0.1:{addon.https_port}/agent/live", headers=auth, ssl=False)
                await ws.send_json({"type": "hello", "service": "1.9.0", "agent": "2.1.28"})
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
                assert st == 200, raw
                sid = json.loads(raw)["sid"]
                opened = await ws.receive_json(timeout=5)
                assert opened["type"] == "remote_open"
                pm, why = lv.signed_probe(opened, b"rollcall-remote/1\n")                 # as the agent checks it
                assert why == "" and pm["sid"] == sid and pm["kind"] == "shell" and pm["by"] == "admin"
                # Only the admin who opened it can watch it
                other = {"X-Remote-User-Id": "u-other", "X-Remote-User-Name": "other"}
                with pytest.raises(aiohttp.WSServerHandshakeError):
                    await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=other)
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI)
                await ws.send_json({"type": "remote_ready", "sid": sid, "note": "PowerShell"})
                await ws.send_json({"type": "remote_out", "sid": sid, "text": "PS C:\\> "})
                got = [await page.receive_json(timeout=5), await page.receive_json(timeout=5)]
                assert got == [{"t": "ready", "note": "PowerShell"}, {"t": "out", "text": "PS C:\\> "}]
                await page.send_json({"text": "hostname\n"})
                await page.send_json({"t": "m", "x": 0.5, "y": 0.5})                        # not for a command line: dropped
                await page.send_json({"ctrl": "c"})
                assert await ws.receive_json(timeout=5) == {"type": "remote_in", "sid": sid, "text": "hostname\n"}
                assert await ws.receive_json(timeout=5) == {"type": "remote_in", "sid": sid, "ctrl": "c"}
                await page.send_json({"t": "close"})
                assert await ws.receive_json(timeout=5) == {"type": "remote_close", "sid": sid}
                assert (await page.receive_json(timeout=5))["t"] == "end"
                state = await asyncio.to_thread(addon.api, f"/api/remote?key={hkey}")
                assert state["open"] == [] and state["log"][0]["kind"] == "shell" and state["log"][0]["by"] == "admin"
                assert [c["cmd"] for c in state["log"][0]["cmds"]] == ["hostname"]    # (review S4) on record
                await ws.close()
        asyncio.run(scenario())
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "admin opened a remote command line on SRV01" in log and "Remote command line on SRV01 by admin ended" in log
    finally:
        addon.stop()


def test_a_mac_polls(tmp_path):
    """A Mac's service has no WebSocket: the session is named in the reply to its status, and then it polls."""
    import aiohttp
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon", https=True).start()
    try:
        tls = f"https://127.0.0.1:{addon.https_port}"
        key = addon.enrol_key("linux", addon.agent_url)
        tok = secrets.token_hex(32)
        mac = {"hostname": "MAC01", "os": "macOS 15.1 (24B83)", "os_family": "linux", "agent_kind": "sh", "platform": "macos", "ips": ["127.0.0.1"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **mac})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        call(addon.agent_url + "/agent/report", {**mac, "agent_version": "1.2.3", "checks": {}}, auth)
        addon.api("/api/settings", {"values": {"remote_control": True}}, "POST")
        hkey = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "MAC01")["key"]
        st, raw = call(addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
        assert st == 400 and b"hasn't been heard from" in raw
        call(addon.agent_url + "/agent/live", {"type": "status", "cpu": 5, "mem": 30, "up_s": 100, "service": "1.2.3"}, auth)
        st, raw = call(addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
        assert st == 400 and b"plain HTTP" in raw                                        # (review S1) its status on plain HTTP
        call(tls + "/agent/live", {"type": "status", "cpu": 5, "mem": 30, "up_s": 100, "service": "1.2.3"}, auth)
        r = addon.api("/api/remote", {"key": hkey, "kind": "shell"}, "POST")
        assert r["via"] == "poll"
        sid = r["sid"]
        st, raw = call(tls + "/agent/live", {"type": "status", "cpu": 5, "mem": 30, "up_s": 130, "service": "1.2.3"}, auth)
        opened = json.loads(raw)["remote"]
        assert len(opened) == 1 and json.loads(opened[0]["p"])["sid"] == sid and opened[0]["sig"]
        # Another agent can't poll this session
        st, raw = call(tls + "/agent/remote", {"sid": sid, "out": []}, {"Authorization": "Bearer " + "0" * 64})
        assert st == 401
        st, raw = call(addon.agent_url + "/agent/remote", {"sid": sid, "out": []}, auth)   # its own, but on plain HTTP
        assert st == 200 and json.loads(raw)["open"] is False

        async def scenario():
            async with aiohttp.ClientSession() as s:
                await asyncio.to_thread(call, tls + "/agent/remote", {"sid": sid, "out": [{"type": "remote_ready", "note": "zsh, as root"}]}, auth)
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI)
                assert (await page.receive_json(timeout=5))["t"] == "ready"
                await page.send_json({"text": "sw_vers\n"})
                await asyncio.sleep(0.3)
                st, raw = await asyncio.to_thread(call, tls + "/agent/remote", {"sid": sid, "out": [{"type": "remote_out", "text": "ProductName: macOS\n"}]}, auth)
                got = json.loads(raw)
                assert got["open"] is True and got["in"] == [{"type": "remote_in", "sid": sid, "text": "sw_vers\n"}]
                assert await page.receive_json(timeout=5) == {"t": "out", "text": "ProductName: macOS\n"}
                await page.send_json({"t": "close"})
                await asyncio.sleep(0.3)
                st, raw = await asyncio.to_thread(call, tls + "/agent/remote", {"sid": sid, "out": []}, auth)
                got = json.loads(raw)
                assert got["open"] is False and got["in"] == [{"type": "remote_close", "sid": sid}]
        asyncio.run(scenario())
    finally:
        addon.stop()


def test_windows_and_mac_agents():
    app = ROOT / "rollcall" / "app" / "agent"
    ps = (app / "RollcallAgent.ps1").read_text(encoding="utf-8")
    ps.encode("ascii")
    assert "$ServiceVersion = '1.9.13'" in ps and 'SignedFor(c, m, out why, "rollcall-remote/1\\n")' in ps
    assert '"--screen" && args[1].StartsWith("RollcallScreen-")' in ps and "WellKnownSidType.LocalSystemSid" in ps   # the pipe: SYSTEM only
    assert 'if (rs.Kind == "desktop") TellUsers(' not in ps and "the red bar at the top says who's connected" in ps and "has connected to this computer's command line" not in ps
    assert "RemoteEndAll();" in ps and "'System.Drawing.dll', 'System.Windows.Forms.dll'" in ps
    mac = (app / "rollcall-agent-macos.sh").read_text(encoding="utf-8")
    assert 'AGENT_VERSION="1.3.1"' in mac
    assert "signed \"$TMP.rs\" \"$sig\"" in mac and "it was for another computer" in mac and "it had expired" in mac
    assert '--remote) [ "$(id -u)" = 0 ] && [ -e "$DIR/remote/$2" ]' in mac      # only a session the service checked
    assert 'rm -f "${d:?}/${sid:?}"' in mac


def test_windows_service_compiles(tmp_path):
    """The service's C# with mono's compiler, where there is one (Windows' own compiler builds it in CI)."""
    import shutil
    import subprocess
    if not shutil.which("mcs"):
        pytest.skip("no mono C# compiler here")
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    i = ps.index("function Get-ServiceSource { return @'") + len("function Get-ServiceSource { return @'") + 1
    (tmp_path / "svc.cs").write_text(ps[i:ps.index("\n'@ }", i)])
    (tmp_path / "stub.cs").write_text("""namespace System.Diagnostics.Eventing.Reader {
  public enum PathType { LogName = 1, FilePath = 2 }
  public class EventLogQuery { public EventLogQuery(string p, PathType t, string q) {} }
  public class EventRecord { public int Id; public string LogName; public string ProviderName; public System.DateTime? TimeCreated; public string FormatDescription() { return ""; }
    public System.Collections.Generic.IList<EventProperty> Properties { get { return null; } } public byte? Level; public long? RecordId; public string MachineName;
    public System.Security.Principal.SecurityIdentifier UserId; public void Dispose() {} }
  public class EventProperty { public object Value; }
  public class EventRecordWrittenEventArgs : System.EventArgs { public EventRecord EventRecord; public System.Exception EventException; }
  public class EventLogNotFoundException : System.Exception {}
  public class EventLogWatcher : System.IDisposable { public EventLogWatcher(EventLogQuery q) {} public event System.EventHandler<EventRecordWrittenEventArgs> EventRecordWritten; public bool Enabled; public void Dispose() {} }
}""")
    refs = [f"-r:{r}" for r in ("System.dll", "System.Core.dll", "System.Numerics.dll", "System.ServiceProcess.dll", "System.Web.Extensions.dll",
                                "Microsoft.CSharp.dll", "System.Drawing.dll", "System.Windows.Forms.dll")]
    p = subprocess.run(["mcs", "-nologo", "-optimize", f"-out:{tmp_path / 'svc.exe'}", *refs, str(tmp_path / "svc.cs"), str(tmp_path / "stub.cs")],
                       capture_output=True, text=True, timeout=300)
    errors = [ln for ln in p.stdout.splitlines() if "error" in ln]
    assert p.returncode == 0 and not errors, errors[:5]


def test_keyboard_calls_keylogger_signatures_look_for():
    """Owner, 29 Dec: Defender quarantined agent 2.1.28 as HackTool:PowerShell/PoshKeylogger.A. Sending keys needs only
    SendInput with the virtual key; the calls PowerShell keyloggers are known by aren't in the agent."""
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    for call in ("MapVirtualKey", "GetAsyncKeyState", "GetKeyState", "ToUnicode", "SetWindowsHookEx", "GetKeyboardState", "keybd_event"):
        assert call not in ps, call


def test_a_screen_picture_reaches_the_page(tmp_path):
    """Owner, 29 Dec: "Remote screen is a little...blank": a picture and a note from the agent get through to the page."""
    import aiohttp
    import base64
    from test_agent_service import _setup
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, https=True)
    try:
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.30", "checks": {}}, auth)
        hkey = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "SRV01")["key"]
        addon.api("/api/settings", {"values": {"remote_control": True}}, "POST")

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(f"wss://127.0.0.1:{addon.https_port}/agent/live", headers=auth, ssl=False)
                await ws.send_json({"type": "hello", "service": "1.9.2", "agent": "2.1.30"})
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/remote", {"key": hkey, "kind": "desktop"}, UI, "POST")
                assert st == 200, raw
                sid = json.loads(raw)["sid"]
                assert (await ws.receive_json(timeout=5))["type"] == "remote_open"
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI, max_msg_size=4 * 1024 * 1024)
                jpg = base64.b64encode(b"\xff\xd8" + b"x" * 400_000 + b"\xff\xd9").decode()   # a big picture, as a busy screen makes
                await ws.send_json({"type": "remote_ready", "sid": sid, "note": "the Remote Desktop session (2) someone is signed in to"})
                await ws.send_json({"type": "remote_frame", "sid": sid, "w": 1920, "h": 1080, "jpg": jpg})
                await ws.send_json({"type": "remote_note", "sid": sid, "note": "The picture is blank: this session may be locked"})
                got = [await page.receive_json(timeout=5) for _ in range(3)]
                assert got[0]["t"] == "ready" and got[1] == {"t": "frame", "jpg": jpg, "w": 1920, "h": 1080}
                assert got[2] == {"t": "note", "note": "The picture is blank: this session may be locked"}
                await page.send_json({"t": "m", "x": 0.5, "y": 0.25, "b": 0, "d": True})
                assert await ws.receive_json(timeout=5) == {"type": "remote_in", "sid": sid, "ev": {"t": "m", "x": 0.5, "y": 0.25, "b": 0, "d": True}}
                await ws.close()
        asyncio.run(scenario())
    finally:
        addon.stop()


def test_ctrl_alt_del_puts_the_policy_back():
    """Owner, 29 Dec: "at the login screen, the inability to press CTRL/ALT/DEL makes it impossible to do anything"."""
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    i = ps.index("public static string SendCtrlAltDel()")
    fn = ps[i:ps.index("        // The console session if someone's using it", i)]
    assert 'SendSAS(false);' in fn and fn.index('k.SetValue("SoftwareSASGeneration", 1') < fn.index("SendSAS(false);") < fn.index("finally")
    assert 'if (had) k.SetValue("SoftwareSASGeneration", before' in fn and 'else k.DeleteValue("SoftwareSASGeneration", false);' in fn
    assert "SetThreadExecutionState(0x80000000 | 0x00000002);" in ps   # the display woken and kept on


def test_mac_input_through_its_own_app():
    """Owner, 29 Dec: on a Mac "I can see the desktop ... but have no mouse or keyboard movement"; Accessibility for
    /bin/sh would let any script control the Mac, so the mouse and keys come from a small app of Rollcall's own
    (osacompile), which asks for Accessibility itself; files reach it by rename, and what it leaves is read only if plain."""
    mac = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent-macos.sh").read_text(encoding="utf-8")
    assert 'RC_APP="$DIR/Rollcall Remote.app"' in mac and "osacompile -l JavaScript" in mac and "AXIsProcessTrustedWithOptions" in mac
    assert 'mv -f "$d/.rc.$$" "$rcd/$1"' in mac and '[ -f "$rcd/$1" ] && [ ! -L "$rcd/$1" ]' in mac
    assert 'case "$name" in ""|*[!A-Za-z0-9._-]*)' in mac and 'mkdir -m 700 "$rcd"' in mac
    assert "The mouse and keyboard need Accessibility for Rollcall Remote" in mac


def test_agents_open_sessions_only_over_https():
    """(review S1) each agent refuses a signed session that reaches it over plain HTTP, and a Mac's session posts only
    over checked HTTPS."""
    ps = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    mac = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent-macos.sh").read_text(encoding="utf-8")
    assert 'liveTls = u.Scheme == "https";' in ps and "if (pm != null && !liveTls) { pm = null;" in ps
    assert "if ! live_tls; then log \"WARN A remote session wasn't opened" in mac
    assert 'RC_TLS_ONLY=1 remote_session' in mac and '[ -n "$RC_TLS_ONLY" ] && ! live_tls && continue' in mac
