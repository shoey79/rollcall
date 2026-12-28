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
    monkeypatch.setattr(mod, "send_to_terminals", lambda text: 0)
    monkeypatch.setattr(mod, "rc_x_session", lambda: (None, "Nobody is signed in to a desktop (X11) on it: the command line works"))
    lv = mod.Live()
    lv.state = {"token": "t" * 64}
    sent = []
    lv.send = lambda m: sent.append(m)
    sid = secrets.token_hex(16)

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
    # The screen with no desktop says why
    sent.clear()
    sid2 = secrets.token_hex(16)
    lv.handle(json.dumps(opener("desktop", sid=sid2)))
    assert sent == [{"type": "remote_end", "why": "Nobody is signed in to a desktop (X11) on it: the command line works", "sid": sid2}] and not lv.remote
    assert mod.rc_keysym(65) == "a" and mod.rc_keysym(13) == "Return" and mod.rc_keysym(113) == "F2"


def test_through_the_add_on(tmp_path):
    import aiohttp
    from test_agent_service import _setup, signing_key
    from test_linux_service import _load
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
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
                ws = await s.ws_connect(addon.agent_url.replace("http", "ws") + "/agent/live", headers=auth)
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
                await ws.close()
        asyncio.run(scenario())
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "admin opened a remote command line on SRV01" in log and "Remote command line on SRV01 by admin ended" in log
    finally:
        addon.stop()
