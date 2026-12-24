"""Review P1 (23 Dec): the dashboard's refresh (/api/status) is about 8 KB a device every 10 s. It's compressed for a
client that asks; through Home Assistant's ingress, which doesn't ask, Home Assistant compresses it at the border."""
import asyncio
import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
from test_logsearch import ui  # noqa: E402,F401


def test_compressed_only_when_asked(ui, monkeypatch):
    import main
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui
    monkeypatch.setattr(main, "COMPRESS_MIN", 10)   # the fixture's answers are small

    async def go():
        async with TestClient(TestServer(app), auto_decompress=False) as c:
            r = await c.get("/api/changelog", headers={**AS["admin"], "Accept-Encoding": "gzip, deflate"})
            raw = await r.read()
            assert r.status == 200 and r.headers.get("Content-Encoding") == "gzip", dict(r.headers)
            plain = gzip.decompress(raw)
            assert json.loads(plain) is not None
            r = await c.get("/api/changelog", headers={**AS["admin"], "Accept-Encoding": "identity"})
            assert "Content-Encoding" not in r.headers and json.loads(await r.read()) is not None
            r = await c.get("/api/changelog", headers=AS["admin"], skip_auto_headers=["Accept-Encoding"])   # as ingress asks
            assert "Content-Encoding" not in r.headers
    asyncio.run(go())


def test_small_answers_are_left_alone():
    import main
    assert main.COMPRESS_MIN == 2048
