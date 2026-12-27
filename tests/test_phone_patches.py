"""A phone's newest patch (1.144, owner 26 Dec: "the phone itself reports an update...whilst the sensors report
nothing... can Rollcall put 2&2 together... for the specific phone model"): Samsung's release notes for the model and
region, else Google's monthly bulletin. Made-up builds only."""
import asyncio
import sys
from datetime import date
from pathlib import Path

import pytest
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import firmware  # noqa: E402
import phone  # noqa: E402

NOTES = """<html><body><div class="lang">English</div>
<div class="row"><h3>Build Number : S921BXXS9ZZL1/S921BOXM9ZZL1/S921BXXS9ZZL1</h3>
<p>Android version : C(Android 17)</p><p>Release Date : 2026-12-21</p><p>Security patch level : 2026-12-05</p>
<ul><li>Security</li></ul></div>
<div class="row"><h3>Build Number : S921BXXS9ZZK1/S921BOXM9ZZK1/S921BXXS9ZZK1</h3>
<p>Android version : C(Android 17)</p><p>Release Date : 2026-11-23</p><p>Security patch level : 2026-11-05</p></div>
</body></html>"""
DOC = """<html><a href="../../SM-S921B/012345678901/kor.html">한국어</a><a href="../../SM-S921B/012345678901/eng.html">English</a></html>"""


def test_reading_the_release_notes():
    r = firmware.samsung_releases(NOTES)
    assert r[0] == {"build": "S921BXXS9ZZL1", "patch": "2026-12-05", "date": "2026-12-21", "android": "17"}
    assert r[1]["patch"] == "2026-11-05" and firmware.samsung_releases("<p>nothing here</p>") == []
    page = "… 2026-10-01 2026-10-05 … 2026-12-01 2026-12-05 … 2026-11-05 … 2027-01-05 (planned)"
    assert firmware.newest_bulletin(page, date(2026, 12, 26)) == "2026-12-05"          # never a future month
    assert firmware.behind("2026-10-05", {"patch": "2026-11-05"}) and not firmware.behind("2026-12-05", {"patch": "2026-12-05"})


def test_samsung_by_model_and_region(monkeypatch):
    app = web.Application()
    asked = []

    async def doc(req):
        asked.append(req.match_info["csc"])
        if req.match_info["csc"] in ("XEU", "EUX"):
            return web.Response(text=DOC, content_type="text/html")
        return web.Response(status=404)

    async def notes(req):
        return web.Response(text=NOTES, content_type="text/html")
    app.router.add_get("/{model}/{csc}/doc.html", doc)
    app.router.add_get("/{model}/{id}/eng.html", notes)

    async def go():
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        monkeypatch.setattr(firmware, "SAMSUNG", f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}")
        import aiohttp
        try:
            async with aiohttp.ClientSession() as s:
                a = await firmware.samsung(s, "SM-S921B", "XEU")
                b = await firmware.samsung(s, "sm-s921b")                  # no region: the usual ones in turn
                with pytest.raises(firmware.FirmwareError, match="in region XXX"):
                    await firmware.samsung(s, "SM-S921B", "XXX")
                with pytest.raises(firmware.FirmwareError, match="isn't a Samsung model"):
                    await firmware.samsung(s, "Pixel 9")
                look = firmware.Lookups()
                c = await look.newest(s, "samsung", "SM-S921B", "XEU")
                n = len(asked)
                await look.newest(s, "samsung", "SM-S921B", "XEU")       # read twice a day, not every check
                return a, b, c, n, len(asked)
        finally:
            await runner.cleanup()
    a, b, c, n, n2 = asyncio.run(go())
    assert a["patch"] == "2026-12-05" and a["build"] == "S921BXXS9ZZL1" and a["csc"] == "XEU" and a["source"] == "Samsung"
    assert b["csc"] == "EUX" and asked[1:3] == ["BTU", "EUX"]
    assert c[0]["patch"] == "2026-12-05" and n == n2


def test_the_phone_page():
    def d(patch):
        return {"tiles": [{"label": "Security patch", "value": patch}], "items": []}
    sam = {"patch": "2026-12-05", "build": "S921BXXS9ZZL1", "date": "2026-12-01", "source": "Samsung", "url": "https://doc.samsungmobile.com/SM-S921B/XEU/doc.html"}
    x = d("2026-10-05")
    phone.updates(x, sam, today=date(2026, 12, 26))
    assert x["tiles"][1]["label"] == "Update available" and x["tiles"][1]["level"] == "warn" and x["tiles"][1]["url"].startswith("https://")
    assert x["items"][0]["level"] == "warn" and "Samsung released 2026-12-05 for this model" in x["items"][0]["detail"]
    y = d("2026-10-05")
    phone.updates(y, {**sam, "date": "2026-12-24"}, today=date(2026, 12, 26))   # released 2 days ago: not amber yet
    assert y["items"][0]["level"] == "info" and y["tiles"][1]["level"] == ""
    z = d("2026-12-05")
    phone.updates(z, sam, today=date(2026, 12, 26))
    assert z["items"] == [] and z["tiles"][1]["sub"].startswith("✓ installed")
    g = d("2026-09-05")
    phone.updates(g, {"patch": "2026-12-05", "source": "Android security bulletin"}, today=date(2026, 12, 26))
    assert g["items"][0]["level"] == "warn" and "newest Android security patch is 2026-12-05" in g["items"][0]["detail"]
    h = d("2026-11-05")
    phone.updates(h, {"patch": "2026-12-05", "source": "Android security bulletin"}, today=date(2026, 12, 26))
    assert h["items"][0]["level"] == "info"                                    # a month behind the bulletin: normal
    e = d("2026-10-05")
    phone.updates(e, None, "Samsung has no release notes", today=date(2026, 12, 26))
    assert e["items"][0]["level"] == "info" and "couldn't check" in e["items"][0]["detail"]


def test_wired_in():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert "phone.updates(d, newest, err)" in src and 'entry["fw_region"] = csc' in src
    assert 'id="fFwRegion"' in page and "body.fw_region = " in page and "function haTileLink(t)" in page


def test_firewall_store_untouched():
    """self.fw is the Sophos firewall's event store; the phone patch lookups are self.patches (a clash broke Settings)."""
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert "self.patches = fwlib.Lookups()" in src and "self.fw = fwlib" not in src


def test_the_phones_check_never_waits(monkeypatch):
    """Found making the guide's screenshots: with Samsung's site out of reach (no internet, an air-gapped network), the
    phone's own check waited on every try. Now it uses what's known and reads the rest in the background."""
    import time as _t
    calls = []

    async def slow(session, maker, model, csc=""):
        calls.append(model)
        await asyncio.sleep(0.2)
        look.cache[look.key(maker, model, csc)] = (_t.time(), {"patch": "2026-12-05", "source": "Samsung"}, "")
        return look.cache[look.key(maker, model, csc)][1], ""
    look = firmware.Lookups()
    monkeypatch.setattr(look, "newest", slow)

    async def go():
        t0 = _t.monotonic()
        first = look.peek("samsung", "SM-S921B", "BTU")
        again = look.peek("samsung", "SM-S921B", "BTU")                 # already being read: not twice
        took = _t.monotonic() - t0
        await asyncio.sleep(0.4)
        return first, again, took, look.peek("samsung", "SM-S921B", "BTU")
    first, again, took, later = asyncio.run(go())
    assert first == (None, "") and again == (None, "") and took < 0.05 and calls == ["SM-S921B"]
    assert later[0]["patch"] == "2026-12-05"
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert "newest, err = self.patches.peek(" in src and "await self.patches.newest(" not in src
