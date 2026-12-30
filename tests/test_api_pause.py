"""Pausing from the API (#26, 1.138, thanks to Tom): read and pause keys, devices named the way a patching tool
names them, a pause that holds through restarts, and who paused it and why. Made-up devices only."""
import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import apiv1  # noqa: E402
import main  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
HOSTS = [{"id": "srv01", "name": "SRV01", "host": "srv01.contoso.local", "checks": [], "group": "Servers"},
         {"id": "srv02", "name": "SRV02", "host": "10.0.1.6", "checks": [], "group": "Servers"},
         {"id": "pc01", "name": "PC01", "host": "192.168.1.20", "checks": []}]


@pytest.fixture(autouse=True)
def _over_https(monkeypatch):
    """The API answers only over Rollcall's HTTPS (review S5): these talk to it as if they'd come in on that port."""
    monkeypatch.setattr(main, "_arrived_via", lambda req: "https")


@pytest.fixture
def mon(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "PAUSES_PATH", tmp_path / "pauses.json")
    m, _ = monitor(tmp_path, monkeypatch, [dict(h) for h in HOSTS])
    return m


def test_devices_are_found_the_way_a_patching_tool_names_them():
    hs = [{"key": "srv01", "name": "SRV01", "host": "srv01.contoso.local", "ip": "10.0.1.5"},
          {"key": "pc01", "name": "PC01", "host": "192.168.1.20", "ip": "192.168.1.20"}]
    found, unknown = apiv1.match(hs, ["srv01.CONTOSO.local", "PC01", "10.0.1.5", "nope", ""])
    assert [h["key"] for h in found] == ["srv01", "pc01"] and unknown == ["nope"]
    assert apiv1.match(hs, ["192.168"])[0] == []          # an address is matched whole, not by its start


def run_api(m, calls):
    from aiohttp.test_utils import TestClient, TestServer
    app = main.build_agent_app(m)

    async def go():
        out = []
        async with TestClient(TestServer(app)) as c:
            for method, path, key, body in calls:
                r = await c.request(method, path, headers={"Authorization": f"Bearer {key}"},
                                    data=None if body is None else json.dumps(body))
                txt = await r.text()
                out.append((r.status, json.loads(txt) if txt[:1] in "{[" else txt))
        return out
    return asyncio.run(go())


def test_only_a_read_and_pause_key_can_pause(mon):
    m = mon
    m.opts["api_enabled"] = True
    ro, ro_h = apiv1.new_key()
    rw, rw_h = apiv1.new_key()
    m.agent_settings["api_keys"] = [{"id": "k1", "name": "Grafana", "hash": ro_h, "made": 1},
                                    {"id": "k2", "name": "WSUS", "hash": rw_h, "made": 1, "can": "pause"}]
    o = run_api(m, [
        ("POST", "/api/v1/devices/SRV01/pause", ro, {"minutes": 90}),
        ("POST", "/api/v1/devices/srv01.contoso.local/pause", rw, {"minutes": 90, "reason": "patching"}),
        ("POST", "/api/v1/pause", rw, {"devices": ["PC01", "FS99"], "minutes": 60, "hold": False}),
        ("POST", "/api/v1/pause", rw, {"devices": ["PC01"], "minutes": 5000}),
        ("POST", "/api/v1/pause", rw, {}),
        ("GET", "/api/v1/devices/SRV01", ro, None),
        ("POST", "/api/v1/resume", rw, {"group": "servers"}),
        ("POST", "/api/v1/devices/pc01/resume", rw, None),
        ("POST", "/api/v1/devices/pc01/resume", ro, None),
    ])
    assert o[0][0] == 403 and "read only" in o[0][1]
    assert o[1][0] == 200 and o[1][1]["key"] == "srv01" and o[1][1]["hold"] is True     # the API holds by default
    assert o[2][0] == 200 and [d["key"] for d in o[2][1]["paused"]] == ["pc01"] and o[2][1]["not_found"] == ["FS99"]
    assert o[3][0] == 400 and o[4][0] == 400                                               # over a day; nothing named
    dev = o[5][1]
    assert dev["maint_by"] == "WSUS" and dev["maint_reason"] == "patching" and dev["maint_hold"] is True
    assert [d["key"] for d in o[6][1]["resumed"]] == ["srv01"]                              # SRV02 wasn't paused
    assert o[7][1] == {"resumed": True} and o[8][0] == 403
    assert not m.hosts["srv01"].maint_until and not m.hosts["pc01"].maint_until
    notes = m.pauses_for("srv01")
    assert [n["what"] for n in notes] == ["resumed", "paused"] and notes[0]["by"] == "WSUS" and notes[1]["reason"] == "patching"
    assert "pause" in json.dumps(apiv1.openapi("http://x")["paths"])


def test_a_held_pause_stays_through_restarts(mon, monkeypatch):
    m = mon
    answers = {}

    async def fake_ping(ip, *a, **k):
        return answers.get(ip, True), 1.0

    async def fake_resolve(h):
        return h
    monkeypatch.setattr(main, "ping", fake_ping)
    monkeypatch.setattr(main, "resolve", fake_resolve)
    for key in ("srv02", "pc01"):
        h = m.hosts[key]
        h.ip = h.host
        asyncio.run(m.check(h))
    held, plain = m.hosts["srv02"], m.hosts["pc01"]
    asyncio.run(m.start_maintenance(held, 120, hold=True, by="WSUS", reason="patching"))
    asyncio.run(m.start_maintenance(plain, 120, by="admin"))
    for up in (False, True, False, True):          # two restarts
        answers["10.0.1.6"] = answers["192.168.1.20"] = up
        asyncio.run(m.check(held))
        asyncio.run(m.check(plain))
    assert held.status == main.MAINT and held.maint_until                     # still paused after both
    assert not plain.maint_until                                              # ended at its first restart
    assert [n["what"] for n in m.pauses_for("pc01")] == ["back up", "paused"]
    # and it survives an add-on restart
    saved = json.loads(main.MAINT_PATH.read_text())["srv02"]
    assert saved["hold"] is True and saved["by"] == "WSUS" and saved["reason"] == "patching"
    held.maint_until = time.time() - 1                                        # time limit reached
    asyncio.run(m.check(held))
    assert not held.maint_until and held.maint_by == "" and m.pauses_for("srv02")[0]["what"] == "time limit"


def test_the_page_has_the_pause_window_and_key_permission():
    assert '<dialog id="pauseDlg">' in PAGE and "Stay paused through restarts until I resume it" in PAGE
    assert 'id="apiKeyCan"' in PAGE and "Read and pause" in PAGE
    assert 'sect("Pauses"' in PAGE and "maint_by" in PAGE


def test_cancel_always_closes_a_window():
    # #27 (thanks to Tom): 0 in the Pause window's time limit stopped Cancel, as the browser checked the form first.
    # Every window's form skips the browser's checks; each window checks its own values before acting.
    import re
    assert PAGE.count('<form method="dialog"') == PAGE.count('<form method="dialog" novalidate') + PAGE.count('<form method="dialog" id="stForm" novalidate')
    assert not re.search(r'<form method="dialog">', PAGE)


def test_a_pause_with_no_time_limit(mon, monkeypatch):
    m = mon
    answers = {}

    async def fake_ping(ip, *a, **k):
        return answers.get(ip, True), 1.0

    async def fake_resolve(h):
        return h
    monkeypatch.setattr(main, "ping", fake_ping)
    monkeypatch.setattr(main, "resolve", fake_resolve)
    h = m.hosts["srv02"]
    h.ip = h.host
    asyncio.run(m.check(h))
    asyncio.run(m.start_maintenance(h, 0, by="admin", reason="decommissioning", open_ended=True))
    assert h.maint_open and h.maint_hold and h.maint_until > time.time() + 365 * 86400
    for up in (False, True, False, True):
        answers["10.0.1.6"] = up
        asyncio.run(m.check(h))
    assert h.status == main.MAINT and h.maint_open
    assert json.loads(main.MAINT_PATH.read_text())["srv02"]["open"] is True
    assert m.pauses_for("srv02")[0] == {**m.pauses_for("srv02")[0], "what": "paused", "open": True, "reason": "decommissioning"}
    asyncio.run(m.resume(h, "admin"))
    assert not h.maint_open and not h.maint_until
    assert "No time limit: paused until I resume it" in PAGE and "Paused with no time limit" in PAGE


def test_the_api_can_pause_until_resumed(mon):
    m = mon
    m.opts["api_enabled"] = True
    rw, rw_h = apiv1.new_key()
    m.agent_settings["api_keys"] = [{"id": "k2", "name": "WSUS", "hash": rw_h, "made": 1, "can": "pause"}]
    o = run_api(m, [("POST", "/api/v1/devices/SRV01/pause", rw, {"until_resumed": True, "reason": "rebuild"}),
                    ("GET", "/api/v1/devices/SRV01", rw, None)])
    assert o[0][0] == 200 and o[0][1]["until"] is None and o[0][1]["hold"] is True
    assert o[1][1]["maint_open"] is True and m.hosts["srv01"].maint_open
    assert "until_resumed" in json.dumps(apiv1.openapi("http://x"))


def test_big_or_open_ended_pauses_alert(mon):
    """(review S5) a pause with no time limit, of a group or all, or of BIG_PAUSE devices or more, alerts; a short
    pause of one device doesn't."""
    m = mon
    m.opts["api_enabled"] = True
    told = []

    async def notify(title, msg, tag=None, **kw):
        told.append((title, msg))
    m.notify = notify
    rw, rw_h = apiv1.new_key()
    m.agent_settings["api_keys"] = [{"id": "k3", "name": "PatchTool", "hash": rw_h, "made": 1, "can": "pause"}]
    o = run_api(m, [("POST", "/api/v1/devices/SRV01/pause", rw, {"minutes": 30})])
    assert o[0][0] == 200 and told == []
    o = run_api(m, [("POST", "/api/v1/devices/SRV01/pause", rw, {"until_resumed": True})])
    assert o[0][0] == 200 and len(told) == 1 and "PatchTool paused 1 device" in told[0][0] and "no time limit" in told[0][1]
    o = run_api(m, [("POST", "/api/v1/pause", rw, {"all": True, "minutes": 60})])
    assert o[0][0] == 200 and len(told) == 2 and "Remove the key" in told[1][1]
