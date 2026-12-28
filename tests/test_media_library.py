"""The media library (1.147, owner 28 Dec: "a sort of DML (Digital Media Library) ... to store ISO images in a central
location, which then can be used by the agents"; "navigating away stopped the upload"; "have a cancel button too").

Run from the repository root:  python3 -m pytest tests/test_media_library.py
"""
import asyncio
import hashlib
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
main = pytest.importorskip("main")
from aiohttp.test_utils import TestClient, TestServer  # noqa: E402
from test_roles import AS, app  # noqa: E402,F401

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
ADMIN = AS["admin"]


def _iso(n=3 * 1024 * 1024 + 5):
    b = bytearray(n)
    b[0x8001:0x8006] = b"CD001"
    return bytes(b)


@pytest.fixture
def pk(tmp_path, monkeypatch):
    d = tmp_path / "packages"
    monkeypatch.setattr(main, "PACKAGES_DIR", d)
    return d


def test_upload_in_pieces_carry_on_finish_and_remove(app, pk):  # noqa: F811
    data = _iso()

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/media/uploads", json={"name": "Win11_26H2_EnglishInternational_x64.iso", "size": len(data)}, headers=ADMIN)
            tok = (await r.json())["upload"]
            # without a library upload, an ISO piece is refused
            r = await c.post("/api/deploy/upload?kind=iso&offset=0&upload=" + "a" * 24, data=data[:1024 * 1024], headers=ADMIN)
            assert r.status == 400
            r = await c.post(f"/api/deploy/upload?kind=iso&offset=0&upload={tok}", data=data[:1024 * 1024], headers=ADMIN)
            assert (await r.json())["size"] == 1024 * 1024
            # the page closed: listed as unfinished, with how far it got
            j = await (await c.get("/api/media", headers=ADMIN)).json()
            assert j["items"] == [] and j["uploads"][0]["have"] == 1024 * 1024 and j["uploads"][0]["token"] == tok
            r = await c.post("/api/media", json={"upload": tok}, headers=ADMIN)
            assert r.status == 400 and "isn't all there yet" in (await r.json())["error"]
            # carried on from where it stopped (a wrong offset says where the server is)
            r = await c.post(f"/api/deploy/upload?kind=iso&offset=0&upload={tok}", data=b"x", headers=ADMIN)
            assert r.status == 409 and (await r.json())["size"] == 1024 * 1024
            off = 1024 * 1024
            while off < len(data):
                r = await c.post(f"/api/deploy/upload?kind=iso&offset={off}&upload={tok}", data=data[off:off + 1024 * 1024], headers=ADMIN)
                off = (await r.json())["size"]
            r = await c.post(f"/api/deploy/upload?kind=iso&offset={off}&upload={tok}", data=b"more", headers=ADMIN)
            assert r.status == 400   # never past the file's size
            r = await c.post("/api/media", json={"upload": tok}, headers=ADMIN)
            assert r.status == 200
            j = await (await c.get("/api/media", headers=ADMIN)).json()
            it = j["items"][0]
            assert j["uploads"] == [] and it["sha256"] == hashlib.sha256(data).hexdigest().upper() and it["size"] == len(data)
            assert (pk / "media" / f"{it['id']}.iso").read_bytes() == data
            r = await c.delete(f"/api/media/{it['id']}", headers=ADMIN)
            assert r.status == 200 and not (pk / "media" / f"{it['id']}.iso").exists()
    asyncio.run(go())


def test_cancel_discards(app, pk):  # noqa: F811
    async def go():
        async with TestClient(TestServer(app)) as c:
            tok = (await (await c.post("/api/media/uploads", json={"name": "a.iso", "size": 5 * 1024 * 1024}, headers=ADMIN)).json())["upload"]
            await c.post(f"/api/deploy/upload?kind=iso&offset=0&upload={tok}", data=_iso(1024 * 1024), headers=ADMIN)
            assert (pk / "incoming" / tok).exists()
            r = await c.delete(f"/api/media/uploads/{tok}", headers=ADMIN)
            assert r.status == 200 and not (pk / "incoming" / tok).exists()
            assert (await (await c.get("/api/media", headers=ADMIN)).json())["uploads"] == []
            r = await c.post("/api/media/uploads", json={"name": "notes.txt", "size": 5}, headers=ADMIN)
            assert r.status == 400
    asyncio.run(go())


def test_old_single_iso_moves_into_the_library(tmp_path, monkeypatch, pk):
    from test_roles import HA
    for name, fn in (("HOSTS_PATH", "hosts.json"), ("IMPORT_MARK", "imported.json"), ("MAINT_PATH", "maint.json"),
                     ("AGENT_SETTINGS", "agent_settings.json"), ("DISCOVERY_PATH", "discovery.json"),
                     ("DB_HEALTH_PATH", "db_health.json"), ("CLAUDE_HINTS_PATH", "claude_hints.json"),
                     ("MESSAGES_PATH", "messages.json")):
        monkeypatch.setattr(main, name, tmp_path / fn)
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    monkeypatch.setattr(main, "SUPERVISOR_TOKEN", "test-token")
    opts = {**main.DEFAULTS, "editors": ["helper"]}
    ha = HA()
    m = main.Monitor(opts, main.Store(tmp_path / "db.sqlite"), ha)
    a = main.build_app(m, main.Access(opts, ha), None)
    (pk / "windows-iso").mkdir(parents=True)
    (pk / "windows-iso" / "windows.iso").write_bytes(b"iso")
    m.agent_settings["fu_iso"] = {"name": "Win11.iso", "size": 3, "sha256": "C" * 64, "by": "owner", "at": 1}

    async def go():
        async with TestClient(TestServer(a)) as c:
            return await (await c.get("/api/media", headers=ADMIN)).json()
    j = asyncio.run(go())
    it = j["items"][0]
    assert it["name"] == "Win11.iso" and it["sha256"] == "C" * 64 and "fu_iso" not in m.agent_settings
    assert (pk / "media" / f"{it['id']}.iso").read_bytes() == b"iso" and not (pk / "windows-iso" / "windows.iso").exists()
    assert m.media_lookup("C" * 64)["id"] == it["id"] and m.media_lookup("D" * 64) is None


def test_agent_download_and_page():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    i = src.index("    async def fu_iso_file(req):")
    route = src[i:src.index("    async def router_update(req):", i)]
    assert "monitor.media_lookup(live[0].get(\"sha256\"))" in route and 'PACKAGES_DIR / "media" / f"{item[\'id\']}.iso"' in route
    assert 'body.get("media")' in src and "Add a Windows 11 ISO to the media library first" in src
    assert 'old.name not in keep' in src   # unfinished library uploads aren't cleared after 6 hours
    assert 'id="mlDlg"' in PAGE and 'id="mlBtn"' in PAGE and "data-mlcancel" in PAGE and "data-mlresume" in PAGE
    assert 'window.addEventListener("beforeunload"' in PAGE and '{media: (document.getElementById("actMedia") || {}).value || fuIsoPick || ""}' in PAGE


def test_long_microsoft_iso_names(app, pk):  # noqa: F811
    """Owner, 28 Dec: a 9 GB Windows 11 ISO was refused as "not an .iso file": its name ran past 80 characters and
    shortening it first cut off ".iso"."""
    long = "en-gb_windows_11_business_editions_version_26h2_updated_dec_2026_x64_dvd_0a1b2c3d.iso"
    assert len(long) > 80

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/media/uploads", json={"name": long, "size": 9 * 1024 ** 3}, headers=ADMIN)
            assert r.status == 200
            u = (await (await c.get("/api/media", headers=ADMIN)).json())["uploads"][0]
            assert u["name"] == long[:76] + ".iso" and len(u["name"]) == 80
            r = await c.post("/api/media/uploads", json={"name": "big.iso", "size": 13 * 1024 ** 3}, headers=ADMIN)
            assert r.status == 400 and "13.0 GB" in (await r.json())["error"]
    asyncio.run(go())
    assert "nm.slice(0, 76) + nm.slice(-4)" in PAGE
