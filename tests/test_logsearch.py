"""Manage > Search logs: one search over what agents report, other event logs, syslog and the firewall.
Made-up values only."""
import json
import secrets
import sqlite3
import sys
import time
from pathlib import Path
from urllib.parse import urlencode

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import eventlogs  # noqa: E402
import logsearch as L  # noqa: E402
import sophoslog  # noqa: E402
import syslogrx  # noqa: E402
import test_sophoslog as ts  # noqa: E402

AL = "Microsoft-Windows-AppLocker/EXE and DLL"
NAMES = {"k-dc01": "DC01", "k-rds01": "RDS01", "k-pc01": "PC01", "k-fw01": "FW01"}


def iso(ago, now):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - ago))


def seeded(now):
    db = sqlite3.connect(":memory:")
    ag, el, sl, fw = L.AgentLog(db), eventlogs.LogStore(db), syslogrx.LogStore(db), sophoslog.EventStore(db)
    ag.add("k-dc01", "events", [{"time": iso(900, now), "log": "System", "level": "Error", "id": 7031, "source": "Service Control Manager",
                                 "message": "The DFS Replication service terminated unexpectedly.", "alert": True}], now)
    ag.add("k-dc01", "security", [{"time": iso(4000, now), "id": 4740, "what": "Account locked out", "account": "user1", "source": "PC07"},
                                  {"time": iso(3000, now), "id": 4732, "what": "Added to a local group", "account": "CONTOSO\\svc_reports",
                                   "group": "Builtin\\Administrators", "by": "CONTOSO\\admin", "_rx": now}], now)
    ag.add("k-dc01", "failed_logons", [{"count": 37, "top": [{"account": "CONTOSO\\user1", "source": "192.168.1.77", "count": 31, "reason": "bad password"}]}], now)
    ag.add("k-pc01", "detections", [{"time": iso(2500, now), "threat": "Trojan:Win32/Test", "resource": "C:\\Users\\user1\\Downloads\\bad.exe", "action_success": False}], now)
    ag.add("k-pc01", "events", [{"time": iso(60, now), "log": "AppLocker: EXE and DLL", "id": 8004, "message": "x", "alert": True, "elog": True}], now)  # alert copy: not kept twice
    ag.add("k-rds01", "events", [{"time": iso(10 * 86400, now), "log": "System", "level": "Warning", "id": 51, "source": "disk", "message": "old"}], now)
    el.add("k-rds01", [{"log": AL, "time": iso(300 + i * 60, now), "id": 8003, "level": "Warning", "source": "Microsoft-Windows-AppLocker",
                        "message": r"%OSDRIVE%\USERS\USER1\ZOOM.EXE was allowed to run but would have been prevented", "user": "CONTOSO\\user1",
                        "fields": {"FilePath": r"%OSDRIVE%\USERS\USER1\ZOOM.EXE"}} for i in range(5)]
           + [{"log": AL, "time": iso(200, now), "id": 8004, "level": "Error", "source": "Microsoft-Windows-AppLocker",
               "message": r"%OSDRIVE%\USERS\USER2\BAD.EXE was prevented from running.", "user": "CONTOSO\\user2"}])
    for msg, sev, app in (("Failed password for invalid user admin from 203.0.113.50", 4, "sshd"), ("eth1: link down", 3, "kernel"),
                          (ts.SPAM, 6, "")):
        sl.add("k-fw01", now - 100, {"sev": sev, "fac": 1, "app": app, "msg": msg})
    fw.add("k-fw01", now - 100, ts.SPAM)
    fw.add("k-fw01", now - 90, ts.IPS)
    sl.add("k-gone", now - 50, {"sev": 3, "fac": 1, "app": "x", "msg": "a device since removed"})
    for s in (ag, el, sl, fw):
        s.flush()
    return db


def test_the_search_box():
    f = L.parse('id:4625,4740 device:dc user:user1 level:error -svc_backup "link down" log:applocker source:syslog id:x level:loud')
    assert f["ids"] == {4625, 4740} and f["devices"] == ["dc"] and f["users"] == ["user1"]
    assert f["levels"] == {"error", "critical"} and f["logs"] == ["applocker"] and f["sources"] == {"syslog"}
    assert f["words"] == ["link down"] and f["not"] == ["svc_backup"]
    assert f["bad"] == ["x isn't an event ID", "loud isn't a level (critical, error, warning, information)"]
    assert L.parse('"unclosed quote')["words"] == ["unclosed quote"]           # a phrase to the end
    assert L.parse(r'contoso\user1 user:"CONTOSO\a b"')["words"] == ["contoso\\user1"]  # backslashes kept
    assert L.parse(r'user:"CONTOSO\a b"')["users"] == ["contoso\\a b"]
    assert L.parse("http://example.local/x")["words"] == ["http://example.local/x"]   # not a key: just text


def test_search_across_every_source():
    now = time.time()
    db = seeded(now)
    r = L.search(db, NAMES, "", now - 86400, now, admin=True, now=now)
    assert r["sources"] == {"events": 1, "security": 3, "defender": 1, "eventlogs": 6, "syslog": 2, "firewall": 2}
    assert r["total"] == 15 and [x["ts"] for x in r["rows"]] == sorted((x["ts"] for x in r["rows"]), reverse=True)
    assert all(x["host"] != "k-gone" for x in r["rows"])                 # a removed device's leftovers aren't shown
    assert not any("log_type=" in x["message"] for x in r["rows"])     # a Sophos line once, under Firewall, not syslog too
    assert r["devices"][0] == ("RDS01", "k-rds01", 6) and r["ids"][0] == ("AppLocker: EXE and DLL 8003", 5)
    assert r["users"][0] == ("CONTOSO\\user1", 6)                       # 5 AppLocker events and the failed-logon burst
    s = lambda q, **k: L.search(db, NAMES, q, now - 86400, now, admin=True, now=now, **k)  # noqa: E731
    assert [x["id"] for x in s("id:4740,4732")["rows"]] == [4732, 4740]
    assert s("device:rds")["total"] == 6 and s("device:nothing")["bad"] == ["No device matches nothing"]
    assert s('"link down"')["total"] == 1 and s("link down -eth1")["total"] == 0
    assert s("contoso\\svc_reports")["total"] == 1                      # a backslash, as JSON stores it
    assert s("user:user2")["total"] == 1 and s("user:user1")["total"] == 8   # the account, or in an event's details
    assert {x["level"] for x in s("level:error")["rows"]} <= {"error", "critical"} and s("level:error")["total"] == 4
    assert s("", levels={"error"})["total"] == 4 and s("level:warning", levels={"error"})["total"] == 0   # both: what's in both
    assert s("log:security")["total"] == 2 and s("log:failed")["total"] == 1 and s("log:mail")["total"] == 1
    assert s("log:applocker")["total"] == 6 and s("source:syslog")["total"] == 3   # syslog alone: the Sophos line too, as it came
    assert s("", sources={"firewall"})["total"] == 2 and s("id:8003", sources={"syslog"})["total"] == 0
    blocked = s("id:8004")["rows"]
    assert len(blocked) == 1 and blocked[0]["src"] == "eventlogs"       # the alert copy wasn't kept twice
    assert s("old")["total"] == 0 and L.search(db, NAMES, "old", 0, now, admin=True, now=now)["total"] == 1   # 10 days ago: only with a longer range


def test_editors_dont_get_security_events():
    now = time.time()
    db = seeded(now)
    r = L.search(db, NAMES, "", now - 86400, now, admin=False, now=now)
    assert "security" not in r["sources"] and r["hidden"] == ["security"] and r["total"] == 12
    assert L.search(db, NAMES, "source:security", now - 86400, now, admin=False, now=now)["total"] == 0


def test_capped_and_csv(monkeypatch):
    now = time.time()
    db = seeded(now)
    monkeypatch.setattr(L, "SCAN", 3)
    r = L.search(db, NAMES, "", now - 86400, now, admin=True, now=now)
    assert r["capped"] is True
    monkeypatch.setattr(L, "SCAN", 20000)
    rows = L.search(db, NAMES, "id:4732", now - 86400, now, admin=True, now=now)["rows"]
    rows[0]["message"] = "=HYPERLINK(\"http://example.local\")"
    text = L.to_csv(rows)
    assert text.splitlines()[0].startswith("Time (UTC),Device,Source,Log,Event ID,Level,User,Message")
    assert "\"'=HYPERLINK" in text and "DC01,Security,Security,4732" in text   # no formulas when opened in Excel


def test_speed():
    """Tens of thousands of events in each store: a search still comes back quickly."""
    now = time.time()
    db = sqlite3.connect(":memory:")
    ag, el, sl = L.AgentLog(db), eventlogs.LogStore(db), syslogrx.LogStore(db, per_host=10 ** 9)
    names = {f"k{i}": f"PC{i:02d}" for i in range(50)}
    for i in range(60000):
        h = f"k{i % 50}"
        ag.pending.append((h, now - i * 10, "events", 7036 + i % 5, json.dumps({"log": "System", "level": "Information", "id": 7036, "message": f"service {i} entered the running state"})))
        sl.add(h, now - i * 10, {"sev": 6, "fac": 1, "app": "app", "msg": f"message {i}"})
        el.pending.append((h, now - i * 10, AL, 8003, json.dumps({"log": AL, "id": 8003, "level": "Warning", "message": f"file{i}.exe would have been prevented", "user": f"CONTOSO\\user{i % 30}"})))
    for s in (ag, el, sl):
        s.flush()
    t0 = time.time()
    r = L.search(db, names, "", now - 7 * 86400, now, admin=True, now=now)
    took = time.time() - t0
    assert r["total"] > 50000 and r["capped"] and took < 5, took
    t0 = time.time()
    r = L.search(db, names, "user:user7 file12", now - 7 * 86400, now, admin=True, now=now)
    assert r["total"] >= 1 and time.time() - t0 < 3
    # one user's events however far back they are, not just among the newest 20,000 read
    r = L.search(db, names, "user:user7", now - 7 * 86400, now, admin=True, now=now)
    assert r["total"] == 2000 and not r["capped"]


def test_end_to_end(tmp_path):
    """An agent's events and security events reach the search through a real add-on, kept beyond its 24 hours."""
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        base = {"hostname": "PC01", "os": "Microsoft Windows 11 Enterprise", "os_family": "windows", "os_build": "10.0.26100.100", "ips": ["192.168.1.20"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
        addon.approve_all()
        now = time.time()
        rep = {**base, "agent_version": "1.0.66", "checks": {},
               "events": {"recent": [{"time": iso(600, now), "log": "System", "level": "Error", "id": 7031, "source": "Service Control Manager",
                                      "message": "The Example service terminated unexpectedly."}]},
               "security": {"items": [{"time": iso(300, now), "id": 4740, "what": "Account locked out", "account": "user1", "source": "PC07"}]}}
        st, _ = call(addon.agent_url + "/agent/report", rep, {"Authorization": "Bearer " + tok})
        assert st == 200
        get = lambda **k: json.loads(call(addon.ui + "/api/logs/search?" + urlencode(k), None, UI)[1])  # noqa: E731
        r = get(q="terminated")
        assert r["total"] == 1 and r["rows"][0]["device"] == "PC01" and r["rows"][0]["id"] == 7031 and r["admin"] is True
        assert get(q="id:4740")["rows"][0]["message"] == "Account locked out user1 from PC07"
        st, raw = call(addon.ui + "/api/logs/search?" + urlencode({"q": "id:7031", "format": "csv"}), None, UI)
        assert st == 200 and b"PC01,Windows events,System,7031,error" in raw
        st, raw = call(addon.ui + "/api/logs/search?since=x", None, UI)
        assert st == 400
    finally:
        addon.stop()


# -- tick boxes, saved searches, hide rules and asking an AI ------------------------------------------------------

def test_tick_boxes():
    now = time.time()
    db = seeded(now)
    s = lambda **k: L.search(db, NAMES, "", now - 86400, now, admin=True, now=now, **k)  # noqa: E731
    r = s()
    fa = {k: {v: n for v, _, n in r["facets"][k]} for k in L.FACETS}
    assert fa["devices"] == {"k-rds01": 6, "k-dc01": 4, "k-fw01": 4, "k-pc01": 1}
    assert fa["levels"] == {"warning": 8, "error": 4, "information": 3} and fa["ids"]["8003"] == 5 and fa["users"]["CONTOSO\\user1"] == 6
    labels = {v: lb for v, lb, _ in r["facets"]["logs"]}
    assert labels["eventlogs|" + AL] == "Other event logs: AppLocker: EXE and DLL" and labels["defender|Defender"] == "Defender"
    # unticked: everything but; "only": just those; both kinds at once
    assert s(pick={"exc": {"devices": ["k-fw01"]}})["total"] == 11
    assert s(pick={"inc": {"devices": ["k-rds01"], "ids": ["8004"]}})["total"] == 1
    assert s(pick={"inc": {"levels": ["warning"]}, "exc": {"users": ["CONTOSO\\user1"]}})["total"] == 2
    # what's there to tick still shows everything the search found, so a box can be ticked back
    assert {v for v, _, _ in s(pick={"exc": {"devices": ["k-fw01"]}})["facets"]["devices"]} >= {"k-fw01"}
    assert L.clean_pick({"inc": {"devices": ["a"], "nosuch": ["b"], "ids": "x"}, "exc": []}) == {"inc": {"devices": ["a"]}, "exc": {}}
    assert L.clean_pick({"inc": {}, "exc": {}}) is None and L.clean_pick("x") is None


def test_hide_rules():
    now = time.time()
    db = seeded(now)
    zoom = {**L.clean_rule({"src": "eventlogs", "ids": ["8003"], "text": "zoom.exe", "note": "Zoom is allowed"}, NAMES), "id": "r1"}
    assert zoom["hosts"] == [] and zoom["ids"] == [8003]
    r = L.search(db, NAMES, "", now - 86400, now, admin=True, now=now, rules=[zoom])
    assert r["total"] == 10 and r["hidden_by_rules"] == 5 and r["by_rule"] == {"r1": 5}
    shown = L.search(db, NAMES, "", now - 86400, now, admin=True, now=now, rules=[zoom], show_hidden=True)
    assert shown["total"] == 15 and sum(1 for x in shown["rows"] if x.get("hidden_by") == "Zoom is allowed") == 5
    # one device only; and the rule's text found in an event's details, not just its message
    other = {**L.clean_rule({"hosts": ["k-dc01", "k-nosuch"], "text": "zoom"}, NAMES), "id": "r2"}
    assert other["hosts"] == ["k-dc01"]
    assert L.search(db, NAMES, "", now - 86400, now, admin=True, now=now, rules=[other])["hidden_by_rules"] == 0
    assert L.rule_hits({"text": "user1\\zoom"}, L.row_for("eventlogs", "k", AL, 8003, "x", {"FilePath": r"C:\USER1\ZOOM.EXE"}))
    assert L.rule_text(zoom, NAMES) == 'Other event logs, event 8003, containing "zoom.exe" on every device'
    assert L.rule_text(other, NAMES).endswith("on DC01")
    for bad, why in (({"hosts": ["k-dc01"]}, "Say what to hide"), ({"src": "nosuch"}, "Unknown source"), ({"ids": ["x"]}, "isn't an event ID")):
        with pytest.raises(ValueError, match=why):
            L.clean_rule(bad, NAMES)


def test_digest_for_the_ai():
    now = time.time()
    db = seeded(now)
    rows = L.search(db, NAMES, "", now - 86400, now, admin=True, now=now)["rows"]
    g = L.digest(rows, NAMES)
    assert not any(x["source"] == "Security" for x in g)               # never sent
    assert g[0]["level"] in ("error", "critical")                      # the most serious first
    zoom = next(x for x in g if x["id"] == 8003)
    assert zoom["count"] == 5 and zoom["devices"] == {"RDS01"} and zoom["first"] < zoom["last"]
    assert len(L.digest(rows, NAMES, most=2)) == 2


def test_redacting_paths_and_names_back():
    import hints
    red = hints.Redactor(["RDS01"], ["CONTOSOX"], [])
    out = red(r"%OSDRIVE%\USERS\ASMITH\ZOOM.EXE and file:_C:\Users\jbloggs\x.exe and C:\Users\Public\y and %OSDRIVE%\USERS\DEFAULT\z on RDS01")
    assert "ASMITH" not in out and "jbloggs" not in out and "RDS01" not in out
    assert r"C:\Users\Public" in out and r"USERS\DEFAULT" in out       # not people
    back = hints.unredact(out, red)
    assert "ASMITH" in back and "jbloggs" in back and "RDS01" in back
    assert hints.unredact("PC010 and user10", red) == "PC010 and user10"   # only whole stand-ins


@pytest.fixture
def ui(tmp_path, monkeypatch):
    """A Monitor and its web app, with two devices and some of their logs, and an AI that isn't asked."""
    main = pytest.importorskip("main")
    from test_roles import AS, HA
    for name, fn in (("HOSTS_PATH", "hosts.json"), ("IMPORT_MARK", "imported.json"), ("MAINT_PATH", "maint.json"),
                     ("AGENT_SETTINGS", "agent_settings.json"), ("DISCOVERY_PATH", "discovery.json"),
                     ("DB_HEALTH_PATH", "db_health.json"), ("CLAUDE_HINTS_PATH", "claude_hints.json"),
                     ("MESSAGES_PATH", "messages.json")):
        monkeypatch.setattr(main, name, tmp_path / fn)
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    monkeypatch.setattr(main, "SUPERVISOR_TOKEN", "test-token")
    (tmp_path / "hosts.json").write_text(json.dumps([{"id": "k-rds01", "name": "RDS01", "host": "10.0.1.20", "checks": []},
                                                     {"id": "k-dc01", "name": "DC01", "host": "10.0.1.10", "checks": []}]))
    opts = {**main.DEFAULTS, "editors": ["helper"]}
    ha = HA()
    m = main.Monitor(opts, main.Store(tmp_path / "db.sqlite"), ha)
    m.hosts["k-rds01"].agent_report = {"hostname": "RDS01", "fqdn": "rds01.contosox.local", "os": "Microsoft Windows Server 2022"}
    now = time.time()
    m.elogs.add("k-rds01", [{"log": AL, "time": iso(300 + i * 60, now), "id": 8003, "level": "Warning", "message": r"%OSDRIVE%\USERS\JBLOGGS\ZOOM.EXE was allowed to run",
                             "user": "CONTOSOX\\jbloggs"} for i in range(3)])
    m.agentlog.add("k-dc01", "events", [{"time": iso(200, now), "log": "System", "level": "Error", "id": 7031, "message": "The Example service on DC01 terminated unexpectedly."}], now)
    m.agentlog.add("k-dc01", "security", [{"time": iso(100, now), "id": 4740, "what": "Account locked out", "account": "jbloggs", "source": "RDS01"}], now)
    return m, main.build_app(m, main.Access(opts, ha), None), AS


def test_saved_searches_and_rules_over_the_web(ui):
    import asyncio
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            post = lambda path, body, who="editor": c.post(path, json=body, headers=AS[who])  # noqa: E731
            r = await post("/api/logs/saved", {"name": "Zoom", "query": {"q": "zoom", "t": "604800", "sources": ["eventlogs", "nosuch"],
                                                                          "pick": {"exc": {"devices": ["k-dc01"]}}}})
            j = await r.json()
            assert r.status == 200 and [(x["name"], x["q"], x["t"], x["sources"], x["by"]) for x in j["saved"]] == [("Zoom", "zoom", "604800", ["eventlogs"], "helper")]
            r = await post("/api/logs/saved", {"name": "zoom", "query": {"q": "zoom.exe", "t": "forever"}})
            saved = (await r.json())["saved"]
            assert len(saved) == 1 and saved[0]["q"] == "zoom.exe" and saved[0]["t"] == "86400"   # the same name replaces it
            assert (await post("/api/logs/saved", {"name": " "})).status == 400
            assert (await (await post("/api/logs/saved", {"delete": saved[0]["id"]})).json())["saved"] == []
            # hide rules: editors can hide; only admins can stop events being kept, or remove a rule that does
            r = await post("/api/logs/rules", {"rule": {"src": "eventlogs", "ids": [8003], "text": "zoom.exe", "drop": True}})
            assert r.status == 403
            r = await post("/api/logs/rules", {"rule": {"src": "eventlogs", "ids": [8003], "text": "zoom.exe", "note": "allowed"}})
            j = await r.json()
            assert r.status == 200 and j["rules"][0]["said"] == 'Other event logs, event 8003, containing "zoom.exe" on every device'
            assert (await post("/api/logs/rules", {"rule": {"hosts": ["k-rds01"]}})).status == 400
            s = await (await c.get("/api/logs/search", headers=AS["editor"])).json()
            assert s["total"] == 1 and s["hidden_by_rules"] == 3              # editors: the DC's event; security is admins'
            s = await (await c.get("/api/logs/search?hidden=1", headers=AS["editor"])).json()
            assert s["total"] == 4 and sum(1 for x in s["rows"] if x.get("hidden_by") == "allowed") == 3
            s = await (await c.get("/api/logs/search?" + urlencode({"pick": json.dumps({"inc": {"devices": ["k-dc01"]}})}), headers=AS["admin"])).json()
            assert s["total"] == 2 and {x["device"] for x in s["rows"]} == {"DC01"}
            assert (await c.get("/api/logs/search?pick=notjson", headers=AS["editor"])).status == 400
            # a device's own page leaves them out too, and says so
            ev = await (await c.get("/api/hosts/k-rds01/event-logs?log=" + AL, headers=AS["editor"])).json()
            assert ev["view"]["hidden"] == 3 and not ev["view"]["rows"]
            r = await post("/api/logs/rules", {"rule": {"src": "events", "ids": [7031], "drop": True}}, "admin")
            drop = next(x for x in (await r.json())["rules"] if x["drop"])
            assert (await post("/api/logs/rules", {"delete": drop["id"]})).status == 403
            setup = await (await c.get("/api/logs/setup", headers=AS["editor"])).json()
            assert len(setup["rules"]) == 2 and setup["admin"] is False and ["k-dc01", "DC01"] in setup["devices"]
            assert m.agent_settings["log_hide"] == [{k: v for k, v in x.items() if k != "said"} for x in setup["rules"]]
            # what a drop rule covers isn't kept when it arrives
            m._store_event_logs(m.hosts["k-rds01"], {"events": [{"log": "System", "id": 7031, "message": "x", "time": iso(5, time.time())}]})
            assert (await post("/api/logs/rules", {"delete": drop["id"]}, "admin")).status == 200
    asyncio.run(go())


def test_asking_an_ai_over_the_web(ui):
    import asyncio
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            post = lambda path, body: c.post(path, json=body, headers=AS["editor"])  # noqa: E731
            s = await (await c.get("/api/logs/search?q=zoom", headers=AS["editor"])).json()
            row = next(x for x in s["rows"] if x["id"] == 8003)          # an entry as the search gave it
            r = await post("/api/logs/ask", {"row": row, "preview": True})
            sent = (await r.json())["sent"]
            assert r.status == 200 and "ZOOM.EXE" in sent and "Event ID: 8003" in sent
            assert not any(x in sent.upper() for x in ("JBLOGGS", "RDS01", "CONTOSOX"))   # stand-ins only
            # Security review R9 (1.132): what's sent is the entry as Rollcall has it, not what the browser says
            for bad in ({**row, "message": "Anything at all"}, {**row, "ts": row["ts"] - 3600}, {**row, "host": "k-dc01"}, {k: v for k, v in row.items() if k != "ts"}):
                r = await post("/api/logs/ask", {"row": bad, "preview": True})
                assert r.status == 400 and "isn't" in (await r.json())["error"], bad
            for bad in ({**row, "src": "security"}, {**row, "src": "events", "log": "Security"}, {**row, "log": "Failed logons", "src": "events"}):
                r = await post("/api/logs/ask", {"row": bad, "preview": True})
                assert r.status == 400, bad
            sec = await (await c.get("/api/logs/search?sources=security", headers=AS["admin"])).json()
            r = await c.post("/api/logs/ask", json={"row": sec["rows"][0], "preview": True}, headers=AS["admin"])
            assert r.status == 400 and "never sent" in (await r.json())["error"]
            r = await post("/api/logs/ask", {"row": row})
            assert r.status == 409                                              # AI hints are off
            r = await post("/api/logs/summary", {"preview": True, "sources": ["security", "events", "eventlogs"]})
            sent = (await r.json())["sent"]
            assert r.status == 200 and "3x Other event logs" in sent and "7031" in sent
            assert "4740" not in sent and "locked" not in sent.lower()          # security events: never
            assert not any(x in sent.upper() for x in ("JBLOGGS", "RDS01", "DC01", "CONTOSOX"))
            r = await post("/api/logs/summary", {"preview": True, "sources": ["security"]})
            assert r.status == 400
    asyncio.run(go())
