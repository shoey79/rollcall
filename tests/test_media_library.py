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
    """Pieces in any order, several at once (owner, 28 Dec: "only getting 50mbps"); carrying on sends just the missing."""
    import base64
    P = 1024 * 1024
    data = _iso(3 * P + 5)   # 4 pieces, the last 5 bytes

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/media/uploads", json={"name": "Win11_26H2_EnglishInternational_x64.iso", "size": len(data)}, headers=ADMIN)
            tok = (await r.json())["upload"]
            piece = lambda n: c.post(f"/api/media/uploads/{tok}/piece?n={n}", data=data[n * P:(n + 1) * P], headers=ADMIN)  # noqa: E731
            # an unknown upload, a piece past the end, or a wrong length is refused
            r = await c.post(f"/api/media/uploads/{'a' * 24}/piece?n=0", data=data[:P], headers=ADMIN)
            assert r.status == 400
            assert (await c.post(f"/api/media/uploads/{tok}/piece?n=4", data=b"x", headers=ADMIN)).status == 400
            assert (await c.post(f"/api/media/uploads/{tok}/piece?n=1", data=b"short", headers=ADMIN)).status == 400
            # out of order, two at once
            r1, r3 = await asyncio.gather(piece(3), piece(1))
            assert r1.status == 200 and r3.status == 200
            j = await (await c.get("/api/media", headers=ADMIN)).json()
            assert j["items"] == [] and j["uploads"][0]["have"] == P + 5
            st = await (await c.get(f"/api/media/uploads/{tok}", headers=ADMIN)).json()
            assert list(base64.b64decode(st["got"])) == [0, 1, 0, 1] and st["piece"] == P
            r = await c.post("/api/media", json={"upload": tok}, headers=ADMIN)
            assert r.status == 400 and "isn't all there yet" in (await r.json())["error"]
            # carried on: just the missing ones
            for n in (0, 2):
                assert (await piece(n)).status == 200
            r = await c.post("/api/media", json={"upload": tok}, headers=ADMIN)
            assert r.status == 200
            j = await (await c.get("/api/media", headers=ADMIN)).json()
            it = j["items"][0]
            assert j["uploads"] == [] and it["sha256"] == hashlib.sha256(data).hexdigest().upper() and it["size"] == len(data)
            assert (pk / "media" / f"{it['id']}.iso").read_bytes() == data and not (pk / "incoming" / f"{tok}.got").exists()
            r = await c.delete(f"/api/media/{it['id']}", headers=ADMIN)
            assert r.status == 200 and not (pk / "media" / f"{it['id']}.iso").exists()
    asyncio.run(go())


def test_first_piece_must_be_an_iso(app, pk):  # noqa: F811
    async def go():
        async with TestClient(TestServer(app)) as c:
            tok = (await (await c.post("/api/media/uploads", json={"name": "a.iso", "size": 1024 * 1024}, headers=ADMIN)).json())["upload"]
            r = await c.post(f"/api/media/uploads/{tok}/piece?n=0", data=bytes(1024 * 1024), headers=ADMIN)
            assert r.status == 400 and "isn't an ISO" in (await r.json())["error"]
    asyncio.run(go())


def test_cancel_discards(app, pk):  # noqa: F811
    async def go():
        async with TestClient(TestServer(app)) as c:
            tok = (await (await c.post("/api/media/uploads", json={"name": "a.iso", "size": 5 * 1024 * 1024}, headers=ADMIN)).json())["upload"]
            await c.post(f"/api/media/uploads/{tok}/piece?n=0", data=_iso(1024 * 1024), headers=ADMIN)
            assert (pk / "incoming" / tok).exists() and (pk / "incoming" / f"{tok}.got").exists()
            r = await c.delete(f"/api/media/uploads/{tok}", headers=ADMIN)
            assert r.status == 200 and not (pk / "incoming" / tok).exists() and not (pk / "incoming" / f"{tok}.got").exists()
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
    assert 'old.name not in keep' in src and 'f"{t}.got"' in src   # unfinished library uploads aren't cleared after 6 hours
    assert "const PIECE = 1024 * 1024, WORKERS = 12" in PAGE and "Mbit/s now" in PAGE and "tried again" in PAGE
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


def test_an_upload_begun_in_order_carries_on(app, pk):  # noqa: F811
    """Owner, 28 Dec: 2.7 GB of 8.8 GB sent by test.7's in-order uploader, then "Failed to fetch". Its whole pieces so far
    count as arrived, so carrying on doesn't start again."""
    import base64
    P = 1024 * 1024
    data = _iso(4 * P + 7)

    async def go():
        async with TestClient(TestServer(app)) as c:
            tok = (await (await c.post("/api/media/uploads", json={"name": "Win11.iso", "size": len(data)}, headers=ADMIN)).json())["upload"]
            (pk / "incoming").mkdir(parents=True, exist_ok=True)
            (pk / "incoming" / tok).write_bytes(data[:2 * P + 300])   # as the old uploader left it: no .got
            (pk / "incoming" / f"{tok}.got").unlink()
            st = await (await c.get(f"/api/media/uploads/{tok}", headers=ADMIN)).json()
            assert list(base64.b64decode(st["got"])) == [1, 1, 0, 0, 0]
            for n in (4, 2, 3):
                assert (await c.post(f"/api/media/uploads/{tok}/piece?n={n}", data=data[n * P:(n + 1) * P], headers=ADMIN)).status == 200
            assert (await c.post("/api/media", json={"upload": tok}, headers=ADMIN)).status == 200
            it = (await (await c.get("/api/media", headers=ADMIN)).json())["items"][0]
            assert (pk / "media" / f"{it['id']}.iso").read_bytes() == data
    asyncio.run(go())
    assert "setTimeout(() => ac.abort(), 120000)" in PAGE


def test_cancel_stops_pieces_in_flight():
    """Owner, 28 Dec: "clicking cancel doesn't work": it waited for a hung piece. Now the pieces in flight are aborted."""
    i = PAGE.index("async function mlUpload(file, token) {")
    up = PAGE[i:PAGE.index("function mlPick(then) {", i)]
    assert "acs: new Set()" in up and "ML.up.acs.add(ac)" in up and "if (ML.up.stop) return;" in up
    assert "for (const ac of up.acs || []) ac.abort();" in PAGE and 'document.getElementById("mlBar").hidden = true;' in PAGE
