"""The ignores and exceptions report (owner's request, 2 Dec): everything switched off, ignored or acknowledged,
add-on wide and per device, with who and when where Rollcall recorded it. Made-up devices."""
import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import main  # noqa: E402
from test_wordpress import monitor  # noqa: E402


def test_everything_listed(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "pc01", "name": "PC01", "host": "10.0.1.20", "checks": []}])
    m.agents = SimpleNamespace(agents={}, pending={})

    async def reeval(h):
        pass
    m.reevaluate = reeval
    now = time.time()
    s, p = m.hosts["srv01"], m.hosts["pc01"]
    # Settings
    m.opts.update(agent_ignore=["service:Spooler"], agent_sfc_ignore=["tls_branding_config.xml"], vuln_skip_os=["Windows 10"],
                  secret_ignore_folders=["C:\\Install"])
    # Per device, with who and when recorded now
    asyncio.run(m.set_ignore(s, "disk:D:", "host", False, "admin"))
    asyncio.run(m.set_ignore(s, "service:W3SVC", "all", False, "jsmith"))
    asyncio.run(m.set_sfc(s, None, None, False, "admin", ignore="scesrv.dll"))
    asyncio.run(m.set_vuln_quiet(s, ".NET", True, "admin"))
    hs = m.agent_settings["hosts"].setdefault("srv01", {})
    hs["check_acks"] = {"reboot": {"status": "amber", "at": now - 40 * 86400, "by": "jsmith", "detail": "Reboot pending"}}
    hs["disks"] = {"e:": {"warn": 0, "crit": 0}}
    hs["vuln_skip"] = True
    p.no_alerts, p.maint_until = True, now + 3600
    s.snmp_ignore, s.snmp_acks = ["Server"], {"Fan3": "warn"}
    rows = m.exceptions_report(now)
    got = {(r["kind"], r["scope"], r["what"]) for r in rows}
    for want in [("Ignored check", "all", "Service Spooler"), ("Ignored check", "all", "Service W3SVC"), ("System file that doesn't count", "all", "tls_branding_config.xml"),
                 ("Vulnerabilities not alerted", "all", "Windows 10"), ("Password scan: folder not scanned", "all", "C:\\Install"),
                 ("Ignored check", "SRV01", "Disk D:"), ("System file that doesn't count", "SRV01", "scesrv.dll"), ("Vulnerabilities not alerted", "SRV01", ".NET"),
                 ("Acknowledged", "SRV01", "Reboot"), ("Check turned off", "SRV01", "Disk e:"), ("Vulnerabilities not alerted", "SRV01", "This device"),
                 ("Ignored check", "SRV01", "SNMP: Server"), ("Acknowledged", "SRV01", "SNMP: Fan3"),
                 ("Notifications off", "PC01", "Never alerts"), ("Paused", "PC01", "Paused for maintenance")]:
        assert want in got, want
    by = {(r["scope"], r["what"]): r for r in rows}
    assert by[("SRV01", "Disk D:")]["by"] == "admin" and by[("SRV01", "Disk D:")]["at"] and by[("SRV01", "Disk D:")]["age_days"] == 0
    assert by[("all", "Service W3SVC")]["by"] == "jsmith"
    assert by[("SRV01", "Reboot")]["age_days"] == 40 and by[("SRV01", "Reboot")]["by"] == "jsmith"
    assert by[("SRV01", "SNMP: Server")]["by"] == "" and by[("SRV01", "SNMP: Server")]["at"] is None   # not recorded (set before)
    assert by[("PC01", "Paused for maintenance")]["until"] == p.maint_until
    # Undone: gone, and so is its who-and-when
    asyncio.run(m.set_ignore(s, "disk:D:", "host", True, "admin"))
    assert ("SRV01", "Disk D:") not in {(r["scope"], r["what"]) for r in m.exceptions_report(now)}
    assert not m.exc_meta("ignore|srv01|disk:D:")


def test_who_and_when_from_the_web(ui):
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            assert (await c.get("/api/exceptions", headers=AS["user"])).status in (401, 403)
            r = await c.post("/api/hosts/k-dc01/snmp/ignore", json={"what": "Server", "ignore": True}, headers=AS["editor"])
            assert r.status == 200
            rows = (await (await c.get("/api/exceptions", headers=AS["editor"])).json())["rows"]
            row = next(x for x in rows if x["what"] == "SNMP: Server")
            assert row["by"] and row["at"]
    asyncio.run(go())


from test_logsearch import ui  # noqa: E402,F401  (the fixture)
