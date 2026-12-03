"""Extra services to watch, picked from a list (owner's request, 2 Dec): agents send every service their computer has
(only when the list changes); Settings offers them to tick for every server, and a device's details to watch one on
just that server. Made-up services and servers."""
import asyncio
import importlib.util
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import main  # noqa: E402

spec = importlib.util.spec_from_file_location("rollcall_agent_linux_svc", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)

UNITS = """apache2.service                        enabled         enabled
cron.service                           enabled         enabled
getty@.service                         enabled         enabled
nginx.service                          disabled        enabled
rescue.service                         static          -
systemd-timesyncd.service              masked          enabled
dbus-org.freedesktop.timesync1.service alias           -
"""


def test_linux_service_list():
    got = AG.service_list(UNITS)
    assert got == [{"n": "apache2.service", "d": "apache2", "m": "Auto"}, {"n": "cron.service", "d": "cron", "m": "Auto"},
                   {"n": "nginx.service", "d": "nginx", "m": "Manual"}, {"n": "rescue.service", "d": "rescue", "m": "Manual"},
                   {"n": "systemd-timesyncd.service", "d": "systemd-timesyncd", "m": "Disabled"}]   # no templates or aliases


def test_windows_agent_sends_its_list_on_change():
    src = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text()
    assert "$report.svc_list = $sl" in src and "$state.svc_sent = $report.svc_hash" in src and "$res.body.send_services" in src


def test_stored_listed_and_watched(tmp_path, monkeypatch):
    from test_wordpress import monitor
    monkeypatch.setattr(main, "SOFTWARE_DIR", tmp_path / "software")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "srv02", "name": "SRV02", "host": "10.0.1.12", "checks": []}])
    m.agents = SimpleNamespace(agents={"a1": {"id": "a1", "host_key": "srv01", "os_family": "windows"},
                                       "a2": {"id": "a2", "host_key": "srv02", "os_family": "windows"},
                                       "a3": {"id": "a3", "host_key": "", "os_family": "linux"}}, pending={})
    now = time.time()
    m._store_services({"id": "a1", "hostname": "SRV01"}, [{"n": "Spooler", "d": "Print Spooler", "m": "Auto"}, {"n": "W3SVC", "d": "World Wide Web Publishing Service", "m": "Auto"},
                                                          {"n": "", "d": "junk"}, "junk"], "h1", now)
    m._store_services({"id": "a2", "hostname": "SRV02"}, [{"n": "Spooler", "d": "Print Spooler", "m": "Manual"}], "h2", now)
    m._store_services({"id": "a3", "hostname": "WEB01"}, [{"n": "nginx.service", "d": "nginx", "m": "Auto"}], "h3", now)
    m._svc.clear()
    assert len(m.service_list("a1")["list"]) == 2 and m.service_list("a1")["hash"] == "h1"   # read back from disk
    seen = m.services_seen()
    assert seen[0] == {"name": "Spooler", "display": "Print Spooler", "os": "windows", "devices": 2}
    assert {x["name"] for x in seen} == {"Spooler", "W3SVC", "nginx.service"}
    # Settings' list for every server, then each device's own
    m.opts["agent_watch_services"] = ["Spooler"]
    asyncio.run(m.set_watch(m.hosts["srv01"], "W3SVC", True, "admin"))
    asyncio.run(m.set_watch(m.hosts["srv01"], "spooler", True, "admin"))
    assert m.watch_for({"host_key": "srv01"}) == ["Spooler", "W3SVC"] and m.watch_for({"host_key": "srv02"}) == ["Spooler"]
    asyncio.run(m.set_watch(m.hosts["srv01"], "W3SVC", False, "admin"))
    asyncio.run(m.set_watch(m.hosts["srv01"], "SPOOLER", False, "admin"))
    assert "watch" not in m.agent_settings["hosts"]["srv01"] and m.watch_for({"host_key": "srv01"}) == ["Spooler"]


from test_logsearch import ui  # noqa: E402,F401  (the fixture: a Monitor and its web app)


def test_over_the_web(ui):
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            url = "/api/hosts/k-rds01/agent/watch"
            assert (await c.post(url, json={"name": "Spooler"}, headers=AS["user"])).status in (401, 403)
            assert (await c.post(url, json={"name": "a\nb"}, headers=AS["editor"])).status == 400
            r = await c.post(url, json={"name": "Spooler"}, headers=AS["editor"])
            assert r.status == 200 and (await r.json())["watch"] == ["Spooler"]
            r = await c.post(url, json={"name": "Spooler", "watch": False}, headers=AS["editor"])
            assert (await r.json())["watch"] == []
    asyncio.run(go())


def test_unwatched_service_stops_alerting_now(tmp_path, monkeypatch):
    """Ticked, then unticked: the agent only hears at the reply to its next report, so that report still lists the
    service. It stops alerting the moment it's unticked, and stays gone from that report; a service the computer was
    told to watch at install (still "Requested" after that) is shown again."""
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    h = m.hosts["srv01"]
    agent = {"id": "a1", "host_key": "srv01", "hostname": "SRV01", "os_family": "windows"}
    m.agents = SimpleNamespace(agents={"a1": agent}, pending={})
    h.agent_id = "a1"

    def report(*names):
        return {"hostname": "SRV01", "os_family": "windows", "checks": {}, "services": {"watched": [
            {"name": "Spooler", "display": "Print Spooler", "role": "Print server", "state": "Running"}] + [
            {"name": n, "display": n, "role": "Requested", "state": "Stopped"} for n in names]}}

    def svc():
        return next(s for s in h.agent_checks if s.key == "agent_services")
    t = time.time()
    asyncio.run(m.set_watch(h, "SITE_BACKUP", True, "admin"))
    asyncio.run(m._apply(h, agent, report("SITE_BACKUP", "LOCALSVC"), t))
    assert svc().status != main.GREEN and "SITE_BACKUP" in svc().detail
    asyncio.run(m.set_watch(h, "SITE_BACKUP", False, "admin"))        # unticked: judged again straight away
    assert "SITE_BACKUP" not in svc().detail and "LOCALSVC" in svc().detail
    assert [x["name"] for x in m.details(h, True)["report"]["services"]["watched"]] == ["Spooler", "LOCALSVC"]
    # The next report still has it (the agent hears in the reply): left out
    asyncio.run(m._apply(h, agent, report("SITE_BACKUP", "LOCALSVC"), time.time() + 1))
    assert "SITE_BACKUP" not in svc().detail
    # The one after doesn't; the note goes
    asyncio.run(m._apply(h, agent, report("LOCALSVC"), time.time() + 2))
    assert "unwatched" not in m.agent_settings["hosts"]["srv01"]
    # If it does turn up again, it was asked for on the computer itself, so it's shown
    asyncio.run(m._apply(h, agent, report("SITE_BACKUP"), time.time() + 3))
    assert "SITE_BACKUP" in svc().detail
    # Ticking it again clears a pending note
    asyncio.run(m.set_watch(h, "OTHER", True, "admin"))
    asyncio.run(m.set_watch(h, "OTHER", False, "admin"))
    asyncio.run(m.set_watch(h, "OTHER", True, "admin"))
    assert not m.agent_settings["hosts"]["srv01"].get("unwatched")


def test_taken_off_the_list_for_every_server(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    h = m.hosts["srv01"]
    agent = {"id": "a1", "host_key": "srv01", "hostname": "SRV01", "os_family": "windows"}
    m.agents = SimpleNamespace(agents={"a1": agent}, pending={})
    h.agent_id = "a1"
    m.opts["agent_watch_services"] = ["SITE_BACKUP", "Spooler"]
    rep = {"hostname": "SRV01", "os_family": "windows", "checks": {}, "services": {"watched": [
        {"name": "SITE_BACKUP", "display": "SITE_BACKUP", "role": "Requested", "state": "Stopped"}]}}
    asyncio.run(m._apply(h, agent, rep, time.time()))
    assert next(s for s in h.agent_checks if s.key == "agent_services").status != main.GREEN

    async def go():
        m.apply_options({"agent_watch_services": ["spooler"]})
        await asyncio.sleep(0.05)
    asyncio.run(go())
    assert next(s for s in h.agent_checks if s.key == "agent_services").status == main.GREEN
    assert list(m.agent_settings["hosts"]["srv01"]["unwatched"]) == ["site_backup"]
