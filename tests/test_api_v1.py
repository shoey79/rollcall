"""The read-only API (#25, 1.135): keys, read only, no secrets, rate limit, Swagger's page."""
import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import apiv1  # noqa: E402


def test_api(tmp_path):
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.5", "checks": [],
                                   "snmp": {"community": "s3cret"}}])
    key, digest = apiv1.new_key()
    m.agent_settings["api_keys"] = [{"id": "k1", "name": "Grafana", "hash": digest, "made": 1}]
    app = web_app = main.build_agent_app(m)
    real = main._arrived_via

    async def go():
        out = {}
        async with TestClient(TestServer(web_app)) as c:
            m.opts["api_enabled"] = True
            r = await c.get("/api/v1/devices", headers={"Authorization": f"Bearer {key}"})   # (review S5) plain HTTP
            out["plain"] = (r.status, await r.text())
            m.opts["api_enabled"] = False
            mp.setattr(main, "_arrived_via", lambda req: "https")   # as over Rollcall's HTTPS port from here on
            out["off"] = (await c.get("/api/v1/devices", headers={"Authorization": f"Bearer {key}"})).status
            m.opts["api_enabled"] = True
            out["nokey"] = (await c.get("/api/v1/devices")).status
            out["bad"] = (await c.get("/api/v1/devices", headers={"Authorization": "Bearer rc_nope"})).status
            r = await c.get("/api/v1/devices", headers={"Authorization": f"Bearer {key}"})
            out["devices"] = (r.status, await r.text())
            out["one"] = (await c.get("/api/v1/devices/srv01", headers={"X-API-Key": key})).status
            out["post"] = (await c.post("/api/v1/devices", headers={"Authorization": f"Bearer {key}"})).status
            out["spec"] = (await (await c.get("/api/v1/openapi.json")).json())["openapi"]
            out["docs"] = (await c.get("/api/v1/docs")).status
            for _ in range(apiv1.RATE):
                last = await c.get("/api/v1/alerts", headers={"Authorization": f"Bearer {key}"})
            out["limit"] = last.status
        return out
    o = asyncio.run(go())
    mp.undo()
    assert main._arrived_via is real
    assert o["plain"][0] == 403 and "only over HTTPS" in o["plain"][1]
    assert o["off"] == 401 and o["nokey"] == 401 and o["bad"] == 401
    assert o["devices"][0] == 200 and '"SRV01"' in o["devices"][1] and "s3cret" not in o["devices"][1] and "community" not in o["devices"][1]
    assert o["one"] == 200 and o["post"] == 405 and o["spec"] == "3.0.3" and o["docs"] == 200
    assert o["limit"] == 429
    assert m.agent_settings["api_keys"][0]["last_used"] > 0 and "key" not in m.agent_settings["api_keys"][0]


def test_keys_are_kept_only_as_hashes():
    k, h = apiv1.new_key()
    assert k.startswith("rc_") and len(k) > 40 and h != k and len(h) == 64
