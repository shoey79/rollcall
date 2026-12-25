"""Download and request apps read with their API keys (owner, 25 Dec: "SABnzbd, Sonarr, Radarr etc." and "Ombi").
Each app's API stood in by a small server answering as the real one does. Names, addresses and keys are made up.

Run from the repository root:  python3 -m pytest tests/test_media_apps.py
"""
import asyncio
import sys
import time
from pathlib import Path

import pytest
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402
import mediaapps as M  # noqa: E402

KEY = "0123456789abcdef0123456789abcdef"
NOW = time.time()


def arr_routes(app: str, api: str, *, health=(), queue=None, disks=(), updates=()):
    def need_key(req):
        if req.headers.get("X-Api-Key") != KEY:
            raise web.HTTPUnauthorized()
    async def status(req):
        need_key(req)
        return web.json_response({"appName": M.name(app), "version": "4.0.11.2680", "branch": "main"})
    async def h(req):
        need_key(req)
        return web.json_response(list(health))
    async def q(req):
        need_key(req)
        return web.json_response(queue or {"totalCount": 0, "errors": False, "warnings": False, "unknownErrors": False})
    async def d(req):
        need_key(req)
        return web.json_response(list(disks))
    async def u(req):
        need_key(req)
        return web.json_response(list(updates))
    return [web.get(f"{api}/system/status", status), web.get(f"{api}/health", h), web.get(f"{api}/queue/status", q),
            web.get(f"{api}/diskspace", d), web.get(f"{api}/update", u)]


async def serve(routes, fn):
    app = web.Application()
    app.add_routes(routes)
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = site._server.sockets[0].getsockname()[1]
    try:
        return await fn(f"http://127.0.0.1:{port}")
    finally:
        await runner.cleanup()


def run(routes, app, key=KEY):
    return asyncio.run(serve(routes, lambda base: M.poll(app, base, key, None, timeout=5)))


def test_sonarr_health_queue_disks_and_update():
    d = run(arr_routes("sonarr", "/api/v3",
                       health=[{"source": "IndexerStatusCheck", "type": "warning", "message": "Indexers unavailable due to failures: NZBgeek"},
                               {"source": "UpdateCheck", "type": "notice", "message": "notice only"}],
                       queue={"totalCount": 3, "errors": True, "warnings": False},
                       disks=[{"path": "/tv", "freeSpace": 4e9, "totalSpace": 4e12}, {"path": "/downloads", "freeSpace": 2e12, "totalSpace": 4e12}],
                       updates=[{"version": "4.0.12.2700", "installed": False, "installable": True},
                                {"version": "4.0.11.2680", "installed": True}]), "sonarr")
    assert d["version"] == "4.0.11.2680" and d["update"] == "4.0.12.2700"
    assert d["issues"] == [{"level": "warning", "text": "Indexers unavailable due to failures: NZBgeek", "source": "IndexerStatusCheck"}]
    assert d["queue"] == {"total": 3, "errors": True, "warnings": False} and d["disks"][0]["free_pct"] == 0.1
    ok, ms, detail, level = M.evaluate(d)
    assert ok and level == "warn" and "1 warning: Indexers unavailable" in detail and "queue has downloads with errors" in detail
    assert "/tv nearly full (4.0 GB free)" in detail and "update available (4.0.12.2700)" in detail


def test_a_healthy_radarr_is_green_and_prowlarr_has_no_queue():
    d = run(arr_routes("radarr", "/api/v3"), "radarr")
    assert M.evaluate(d)[:3] == (True, d["ms"], "Radarr 4.0.11.2680") and len(M.evaluate(d)) == 3
    p = run(arr_routes("prowlarr", "/api/v1"), "prowlarr")
    assert "queue" not in p and "disks" not in p


def test_wrong_key_and_wrong_app():
    with pytest.raises(M.AppError) as e:
        run(arr_routes("sonarr", "/api/v3"), "sonarr", key="f" * 32)
    assert e.value.login and "Settings > General" in str(e.value)
    with pytest.raises(M.AppError, match="that's Radarr, not Sonarr"):   # Radarr's port given for Sonarr
        run(arr_routes("radarr", "/api/v3"), "sonarr")


def test_sabnzbd_paused_with_a_failed_download():
    async def api(req):
        if req.query.get("apikey") != KEY:
            return web.json_response({"status": False, "error": "API Key Incorrect"})
        mode = req.query.get("mode")
        if mode == "version":
            return web.json_response({"version": "4.5.1"})
        if mode == "queue":
            return web.json_response({"queue": {"status": "Paused", "paused": True, "kbpersec": "0.00", "mbleft": "2048.0",
                                                "noofslots_total": 2, "diskspace1": "161.16", "diskspacetotal1": "465.21", "have_warnings": "1"}})
        return web.json_response({"history": {"slots": [{"name": "Some.Show.S01E01", "status": "Failed", "fail_message": "Out of retention",
                                                         "completed": int(NOW - 3600)}]}})
    d = run([web.get("/api", api)], "sabnzbd")
    assert d["paused"] and d["queue"]["total"] == 2 and d["disks"][0]["free_gb"] == 161.2 and d["failed"][0]["why"] == "Out of retention"
    ok, _, detail, level = M.evaluate(d, NOW)
    assert level == "warn" and "paused" in detail and "1 failed in the last day: Some.Show.S01E01" in detail and "1 warning(s) in SABnzbd" in detail
    with pytest.raises(M.AppError) as e:
        run([web.get("/api", api)], "sabnzbd", key="f" * 32)
    assert "API Key Incorrect" in str(e.value) and e.value.login


def test_ombi_and_overseerr_requests():
    async def count(req):
        if req.headers.get("ApiKey") != KEY:
            raise web.HTTPUnauthorized()
        return web.json_response({"pending": 4, "approved": 10, "available": 30})
    async def about(req):
        return web.json_response({"version": "4.47.1"})
    d = run([web.get("/api/v1/Request/count", count), web.get("/api/v1/Settings/about", about)], "ombi")
    assert d["pending"] == 4 and d["version"] == "4.47.1"
    assert M.evaluate(d)[2] == "Ombi 4.47.1; 4 requests waiting for approval"
    d = run([web.get("/api/v1/Request/count", count)], "ombi")        # no about page: still read
    assert d["version"] == "" and M.evaluate(d)[2].startswith("Ombi; 4 requests")

    async def st(req):
        if req.headers.get("X-Api-Key") != KEY:
            raise web.HTTPUnauthorized()
        return web.json_response({"version": "2.1.0", "updateAvailable": True, "restartRequired": True})
    async def rc(req):
        return web.json_response({"pending": 1, "approved": 2})
    d = run([web.get("/api/v1/status", st), web.get("/api/v1/request/count", rc)], "overseerr")
    ok, _, detail, level = M.evaluate(d)
    assert level == "warn" and "restart is needed" in detail and "1 request waiting for approval" in detail and "update available" in detail


def test_bazarr():
    async def st(req):
        if req.headers.get("X-API-KEY") != KEY:
            raise web.HTTPUnauthorized()
        return web.json_response({"data": {"bazarr_version": "1.5.1"}})
    async def hl(req):
        return web.json_response({"data": [{"object": "Sonarr", "issue": "Could not connect"}]})
    d = run([web.get("/api/system/status", st), web.get("/api/system/health", hl)], "bazarr")
    assert d["version"] == "1.5.1" and M.evaluate(d)[3] == "warn" and "Sonarr: Could not connect" in M.evaluate(d)[2]


def test_device_wiring(tmp_path, monkeypatch):
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'if s.kind == "media":' in src and '*(f"{a}_key" for a in malib.APPS)' in src
    assert all(f"{a}_key" in main.HOST_SECRETS for a in M.APPS)            # sealed in backups, never in the plain export
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'out.push(["media", "Apps"])' in page and "function openMedia(key)" in page and 'id="mediaBox"' in page
    assert M.clean_url("http://srv01.example.local:8989/sonarr/", "sonarr") == "http://srv01.example.local:8989/sonarr"
    with pytest.raises(ValueError):
        M.clean_url("http://user:pw@srv01:8989", "sonarr")
    assert M.default_url("192.168.1.20", "sabnzbd") == "http://192.168.1.20:8080"


def test_a_device_with_sonarr_and_sabnzbd(tmp_path, monkeypatch):
    """Two apps on one device, each with its own address and key: read, never shown, kept when saved."""
    import json
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.20",
                                           "checks": ["Sonarr=media:sonarr", "SABnzbd=media:sabnzbd"],
                                           "sonarr_key": KEY, "sabnzbd_url": "http://10.0.1.20:8090", "sabnzbd_key": KEY[::-1]}])
    h = m.hosts["srv01"]
    assert sorted(s.desc for s in h.services) == ["media sabnzbd", "media sonarr"]
    assert h.ma_key == {"sonarr": KEY, "sabnzbd": KEY[::-1]} and h.ma_url == {"sabnzbd": "http://10.0.1.20:8090"}
    seen = []

    async def fake_poll(app, base, key, tls, timeout=15):
        seen.append((app, base, key))
        return {"app": app, "version": "4.0", "ms": 3.0, "issues": [], "queue": {"total": 1}}
    monkeypatch.setattr(M, "poll", fake_poll)
    assert asyncio.run(m.media_check(h, "sonarr"))[2] == "Sonarr 4.0; 1 in the queue"
    asyncio.run(m.media_check(h, "sabnzbd"))
    assert seen == [("sonarr", "http://10.0.1.20:8989", KEY), ("sabnzbd", "http://10.0.1.20:8090", KEY[::-1])]
    snap = {x["key"]: x for x in m.snapshot()["hosts"]}["srv01"]
    assert snap["media"]["sonarr"] == {"url": "", "key_set": True, "data": h.ma_data["sonarr"]}
    assert KEY not in json.dumps(snap) and KEY[::-1] not in json.dumps(snap)
    saved = m._entry(h)   # as hosts.json keeps it (the keys only there, and sealed in a backup)
    assert saved["sonarr_key"] == KEY and saved["sabnzbd_url"] == "http://10.0.1.20:8090" and "sonarr_url" not in saved
    clean, secrets = main.split_host_secrets([saved])
    assert "sonarr_key" not in clean[0] and secrets["srv01"]["sonarr_key"] == KEY
    h.ma_key.pop("sonarr")
    assert asyncio.run(m.media_check(h, "sonarr")) == (False, None, "enter the Sonarr API key under Edit", "warn")


def test_the_apps_tab_finds_each_reading_and_lines_fit():
    """Owner, 25 Dec: the Apps tab said "Couldn't read it: <the reading>", and the line was cut off."""
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'String(s.target || s.desc || "")' in page                    # the page gets "target", not "desc"
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert '"target": s.desc' in src
    long = "Multiple root folders are missing: " + ", ".join(f"/mnt/media/folder{i}" for i in range(20))
    d = {"app": "radarr", "version": "6.4.4.10685", "issues": [{"level": "error", "text": long, "source": ""}] * 2
         + [{"level": "warning", "text": "x", "source": ""}], "update": "6.5.0.11000"}
    detail = M.evaluate(d)[2]
    assert len(detail) <= 240 and detail.endswith("update available (6.5.0.11000)") and "..." in detail
