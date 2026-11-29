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
