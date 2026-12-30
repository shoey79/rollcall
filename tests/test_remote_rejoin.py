"""Rejoining a remote session (1.149, owner 30 Dec: minimised a session, left Rollcall, came back, and couldn't open it:
"Someone is already on its screen"). The page that comes back is told the session is its opener's own and rejoins it;
a minimised one waits 5 minutes for that, not 30 seconds. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_remote_rejoin.py
"""
import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import remote as R  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
MAIN = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")


def test_grace():
    assert R.MIN_GRACE == 300
    assert '(rclib.MIN_GRACE if s.get("min") else 30)' in MAIN


def test_page():
    assert 'data-rcjoin="${esc(m.sid)}"' in PAGE and "function rcAttach(kind, j)" in PAGE
    assert 'rcSend({t: "min", v: true})' in PAGE and 'rcSend({t: "min", v: false})' in PAGE


def test_rejoin_through_the_add_on(tmp_path):
    import aiohttp
    from test_agent_service import _setup
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path, https=True)
    try:
        call(addon.agent_url + "/agent/report", {**base, "agent_version": "2.1.28", "checks": {}}, auth)
        hkey = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "SRV01")["key"]
        addon.api("/api/settings", {"values": {"remote_control": True}}, "POST")

        async def scenario():
            async with aiohttp.ClientSession() as s:
                ws = await s.ws_connect(f"wss://127.0.0.1:{addon.https_port}/agent/live", headers=auth, ssl=False)
                await ws.send_json({"type": "hello", "service": "1.9.0", "agent": "2.1.28"})
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + "/api/remote", {"key": hkey, "kind": "shell"}, UI, "POST")
                assert st == 200, raw
                sid = json.loads(raw)["sid"]
                assert (await ws.receive_json(timeout=5))["type"] == "remote_open"
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI)
                await ws.send_json({"type": "remote_ready", "sid": sid, "note": "PowerShell"})
                await ws.send_json({"type": "remote_out", "sid": sid, "text": "PS C:\\> "})
                assert (await page.receive_json(timeout=5))["t"] == "ready"
                await page.receive_json(timeout=5)
                await page.send_json({"t": "min", "v": True})      # minimised, then the page goes
                await asyncio.sleep(0.3)
                await page.close()
                await asyncio.sleep(0.5)
                st, raw = await asyncio.to_thread(call, addon.ui + f"/api/remote?key={hkey}", None, UI)
                state = json.loads(raw)
                assert st == 200 and [(x["sid"], x["mine"], x["kind"]) for x in state["open"]] == [(sid, True, "shell")]
                # Back on the page: it rejoins, and gets what was on the command line so far
                page = await s.ws_connect(addon.ui.replace("http", "ws") + f"/api/remote/{sid}/ws", headers=UI)
                got = [await page.receive_json(timeout=5), await page.receive_json(timeout=5)]
                assert {"t": "out", "text": "PS C:\\> "} in got and {"t": "ready", "note": ""} in got
                await page.send_json({"text": "hostname\n"})
                assert await ws.receive_json(timeout=5) == {"type": "remote_in", "sid": sid, "text": "hostname\n"}
                await page.send_json({"t": "close"})
                assert await ws.receive_json(timeout=5) == {"type": "remote_close", "sid": sid}
                await ws.close()
        asyncio.run(scenario())
    finally:
        addon.stop()
