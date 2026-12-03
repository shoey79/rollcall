"""Action1 as an update source (owner's request, 30 Nov): its endpoints are read from its API with a key, matched to
Rollcall's devices by name or address, and each matched device gets an "Updates (Action1)" check. Made-up
organisations, endpoints and keys; no real Action1 account is used."""
import asyncio
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import action1 as a1  # noqa: E402
import main  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402
from test_logsearch import ui  # noqa: E402,F401

iso = lambda ts: time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))  # noqa: E731
BASE = a1.REGIONS["eu"]


class Resp:
    def __init__(self, status, body):
        self.status, self.body = status, body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def json(self, content_type=None):
        return self.body


class FakeA1:
    """Action1's API: a token for the right key, two organisations, and one of them with two pages of endpoints."""
    def __init__(self, now, critical=2):
        self.now, self.critical, self.asked = now, critical, []

    def post(self, url, data=None, **kw):
        self.asked.append(("POST", url, dict(data or {}), None))
        assert url == BASE + "/oauth2/token"
        if data != {"client_id": "id-123", "client_secret": "s3cret"}:
            return Resp(401, {"error": "invalid_client"})
        return Resp(200, {"access_token": "tok", "expires_in": 3600})

    def get(self, url, headers=None, params=None, **kw):
        self.asked.append(("GET", url, params, headers))
        if headers.get("Authorization") != "Bearer tok":
            return Resp(401, {})
        if url == BASE + "/organizations":
            return Resp(200, {"items": [{"id": "org-a", "name": "Contoso"}, {"id": "org-b", "name": "Fabrikam"}]})
        if url == BASE + "/endpoints/managed/org-a":
            return Resp(200, {"items": [{"id": "e1", "device_name": "SRV01", "OS": "Windows Server 2022", "status": "Connected",
                                         "last_seen": iso(self.now - 3600), "address": "10.0.1.10",
                                         "missing_critical_updates": self.critical, "missing_other_updates": 3}],
                              "next_page": BASE + "/endpoints/managed/org-a?from=1&limit=100"})
        if url.endswith("org-a?from=1&limit=100"):
            return Resp(200, {"items": [{"id": "e2", "device_name": "PC01.contoso.local", "OS": "Windows 11", "status": "Disconnected",
                                         "last_seen": iso(self.now - 20 * 86400), "address": "10.0.1.50",
                                         "missing_critical_updates": 0, "missing_other_updates": 0}]})
        if url == BASE + "/endpoints/managed/org-b":
            return Resp(200, {"items": [{"id": "e3", "device_name": "LAPTOP07", "last_seen": iso(self.now), "missing_critical_updates": 0},
                                        {"id": "bad"}]})
        return Resp(404, {})


def test_read_pages_every_organisation():
    now = time.time()
    s = FakeA1(now)
    d = asyncio.run(a1.read(s, "eu", "id-123", "s3cret"))
    assert [e["name"] for e in d["endpoints"]] == ["SRV01", "PC01.contoso.local", "LAPTOP07"] and d["orgs"] == 2
    e = d["endpoints"][0]
    assert e["org"] == "org-a" and e["critical"] == 2 and e["other"] == 3 and abs(e["seen"] - (now - 3600)) < 2 and e["os"] == "Windows Server 2022"
    assert all(m != "POST" or u.endswith("/oauth2/token") for m, u, _, _ in s.asked)     # read only: nothing else is ever posted
    # One organisation: the list of them isn't asked for
    s = FakeA1(now)
    d = asyncio.run(a1.read(s, "eu", "id-123", "s3cret", "org-b"))
    assert [e["name"] for e in d["endpoints"]] == ["LAPTOP07"] and not any(u.endswith("/organizations") for _, u, _, _ in s.asked)
    # A wrong key says so
    try:
        asyncio.run(a1.read(FakeA1(now), "eu", "id-123", "wrong"))
        raise AssertionError("should have failed")
    except a1.Action1Error as err:
        assert "didn't accept the API key" in str(err)


def test_when_and_check():
    assert a1.when("2026-12-01 10:00:00") == a1.when("2026-12-01T10:00:00Z") == a1.when(1796119200) == a1.when(1796119200000)
    assert a1.when("") is None and a1.when("soon") is None
    now = time.time()
    e = a1.clean_endpoint({"id": "e1", "device_name": "SRV01", "last_seen": now - 60, "missing_critical_updates": "2",
                           "missing_other_updates": 1, "reboot_required": "yes"})
    c = a1.check(e, now)
    assert c["level"] == "warn" and c["detail"] == "2 critical update(s) waiting; 1 other update(s); restart needed"
    assert c["ids"] == ["critical|1", "critical|2"]
    e.update(critical=0, seen=now - 20 * 86400)
    c = a1.check(e, now)
    assert c["level"] == "warn" and c["detail"].startswith("Action1 hasn't heard from it for 20 days") and c["ids"] == ["stale"]
    e.update(seen=now, other=0, reboot=False)
    assert a1.check(e, now)["detail"] == "up to date" and a1.check(e, now)["level"] == "ok"
    assert a1.clean_endpoint({"id": "x"}) is None


def test_match_by_name_then_address():
    eps = [{"name": "SRV01.contoso.local", "address": "10.0.1.10"}, {"name": "PC01", "address": "10.0.1.50"}, {"name": "PC02", "address": "10.0.1.60"}]
    got = a1.match(eps, [("k1", "File server", "10.0.1.99", "srv01"),       # its agent's name
                         ("k2", "pc01", "", ""),                             # its own name
                         ("k3", "Reception", "10.0.1.60", ""),               # its address
                         ("k4", "Printer", "10.0.1.70", "")])
    assert {k: v["name"] for k, v in got.items()} == {"k1": "SRV01.contoso.local", "k2": "PC01", "k3": "PC02"}


def setup(tmp_path, monkeypatch, critical=2):
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "pc09", "name": "PC09", "host": "10.0.1.90", "checks": []}])
    for k, aid in (("srv01", "a1"), ("pc09", "a2")):
        h = m.hosts[k]
        h.agent_id, h.agent_seen = aid, time.time()
        h.agent_report = {"hostname": h.name, "os_family": "windows", "checks": {}}
    m.agents = SimpleNamespace(agents={"a1": {"id": "a1", "host_key": "srv01", "hostname": "SRV01", "os_family": "windows"},
                                       "a2": {"id": "a2", "host_key": "pc09", "hostname": "PC09", "os_family": "windows"}}, pending={})
    m.opts.update(action1_region="eu", action1_client_id="id-123", action1_client_secret="s3cret", action1_org="")
    fake = FakeA1(time.time(), critical)

    class CS:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return fake

        async def __aexit__(self, *a):
            return False
    monkeypatch.setattr(main, "ClientSession", CS)
    return m, fake


def test_device_check_ack_and_coverage(tmp_path, monkeypatch):
    m, fake = setup(tmp_path, monkeypatch)
    h = m.hosts["srv01"]
    assert asyncio.run(m.a1_read()) is True and not m.a1["error"]
    assert json.loads((tmp_path / "vulns" / "action1.json").read_text())["endpoints"][0]["name"] == "SRV01"   # kept over a restart
    assert asyncio.run(m.a1_read()) is False                                                    # nothing new

    def sv():
        asyncio.run(m.reevaluate(h))
        return next(s for s in h.agent_checks if s.key == "agent_action1")
    s = sv()
    assert s.status == main.AMBER and s.label == "Updates (Action1)" and s.detail.startswith("2 critical update(s) waiting")
    assert not any(x.key == "agent_action1" for x in m.hosts["pc09"].agent_checks)              # not in Action1: no check
    st = m.action1_status()
    assert st["on"] and st["endpoints"] == 3 and st["matched"] == 1 and st["critical"] == 1
    assert st["not_in_action1"] == ["PC09"] and st["not_in_rollcall"] == ["LAPTOP07", "PC01.contoso.local"]
    # Acknowledged: stays so, until another critical update comes along
    asyncio.run(m.acknowledge_check(h, "action1", "admin"))
    assert sv().acked
    assert m.agent_settings["hosts"]["srv01"]["check_acks"]["action1"]["ids"] == ["critical|1", "critical|2"]
    fake.critical = 1
    assert asyncio.run(m.a1_read()) is True and sv().acked                                     # fewer: still fine
    fake.critical = 3
    asyncio.run(m.a1_read())
    s = sv()
    assert s.status == main.AMBER and not s.acked
    # The details show what Action1 says
    assert m.details(h, True)["action1"]["critical"] == 3
    # Turned off: the check goes
    m.opts["action1_region"] = "off"
    assert m.action1_check(h) is None and m.action1_status()["endpoints"] == 0
    asyncio.run(m.reevaluate(h))
    assert not any(x.key == "agent_action1" for x in h.agent_checks)


def test_wrong_key_is_shown(tmp_path, monkeypatch):
    m, _ = setup(tmp_path, monkeypatch)
    m.opts["action1_client_secret"] = "wrong"
    assert asyncio.run(m.a1_read()) is False
    assert "didn't accept the API key" in m.action1_status()["error"]


def test_api_is_for_editors(ui):  # noqa: F811
    m, app, AS = ui
    from aiohttp.test_utils import TestClient, TestServer

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.get("/api/action1", headers=AS["user"])
            assert r.status == 403
            r = await c.get("/api/action1", headers=AS["editor"])
            assert r.status == 200 and (await r.json())["on"] is False
            r = await c.post("/api/action1/check", headers=AS["editor"])
            assert r.status == 400
    asyncio.run(go())


def test_settings_secret_is_a_password():
    import settingslib
    assert settingslib._SPEC["action1_client_secret"][1] == "password"
    assert settingslib.values({"action1_client_secret": "s3cret"})["action1_client_secret"] == settingslib.MASK
    cfg = (ROOT / "rollcall" / "config.yaml").read_text()
    assert "action1_client_secret: password?" in cfg and 'action1_region: "off"' in cfg
