"""Other Windows event logs (AppLocker and the like): the setting, what's kept and refused, storage, the AppLocker
summary, alerts, and the signed list agents are given. Made-up values only."""
import json
import secrets
import sqlite3
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import eventlogs as E  # noqa: E402
import settingslib  # noqa: E402
import updatesign  # noqa: E402

AL = "Microsoft-Windows-AppLocker/EXE and DLL"
PS = "Microsoft-Windows-PowerShell/Operational"


def iso(ago):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago))


def al(ago, eid, path, user, fqbn="-"):
    verb = "was prevented from running." if eid == 8004 else "was allowed to run but would have been prevented from running if the AppLocker policy were enforced."
    return {"log": AL, "time": iso(ago), "id": eid, "level": "Error" if eid == 8004 else "Warning", "source": "Microsoft-Windows-AppLocker",
            "message": f"{path} {verb}", "user": user, "fields": {"FilePath": path, "Fqbn": fqbn, "TargetUser": user}}


def test_the_setting():
    assert E.parse(f"{AL}|ids|8003, 8004|8004") == {"log": AL, "what": "ids", "ids": [8003, 8004], "alert": [8004]}
    assert E.parse("Microsoft-Windows-TaskScheduler/Operational") == {"log": "Microsoft-Windows-TaskScheduler/Operational", "what": "problems", "ids": [], "alert": []}
    assert E.fmt(E.parse(f"{AL}|IDS|8003 8004 8003|")) == f"{AL}|ids|8003,8004|"
    for bad, why in ((f"{AL}|ids||", "list the event IDs"), ("Security|all||", "own section"), ("system", "read already"),
                     (f"{AL}|some||", "problems, all or ids"), (f"{AL}|ids|80000|", "isn't an event ID"), ("|all", "needs its name"),
                     (f"{AL}|ids|{','.join(str(i) for i in range(1, 40))}|", "Up to 30")):
        with pytest.raises(ValueError, match=why):
            E.parse(bad)
    with pytest.raises(ValueError, match="Up to 20 logs"):
        E.clean([f"Log{i}/Operational" for i in range(21)])
    assert E.clean([AL + "|ids|8003|", AL.lower() + "|all||"]) == [AL + "|ids|8003|"]   # once each
    # Through Settings: written the one way, and problems refused with the reason
    out, errs = settingslib.clean({"agent_event_logs": [f"{AL}|ids|8004, 8003|8004"]})
    assert out == {"agent_event_logs": [f"{AL}|ids|8004,8003|8004"]} and not errs
    out, errs = settingslib.clean({"agent_event_logs": ["Security|all||"]})
    assert "own section" in errs["agent_event_logs"]
    long = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational|ids|" + ",".join(str(60000 + i) for i in range(30)) + "|" + ",".join(str(60000 + i) for i in range(30))
    assert not settingslib.clean({"agent_event_logs": [long]})[1]   # a long name and 30 IDs twice fits


def test_what_agents_are_told_and_the_signed_text():
    opts = {"agent_event_logs": [f"{AL}|ids|8003,8004|8004", "Microsoft-Windows-TaskScheduler/Operational|problems||", "Security|all||"]}
    conf = E.agent_conf(opts)
    assert conf == [{"log": AL, "what": "ids", "ids": [8003, 8004]}, {"log": "Microsoft-Windows-TaskScheduler/Operational", "what": "problems", "ids": []}]
    assert E.sign_text(conf) == (b"rollcall-agent-logs/1\nlog=Microsoft-Windows-AppLocker/EXE and DLL|ids|8003,8004\n"
                                 b"log=Microsoft-Windows-TaskScheduler/Operational|problems|\n")
    assert E.sign_text([]) == b"rollcall-agent-logs/1\n"


def test_never_kept_and_hidden():
    assert E.clean_event({"log": PS, "id": 4104, "message": "Creating Scriptblock text"}) is None   # script contents
    assert E.clean_event({"log": "Windows PowerShell", "id": 800, "message": "Pipeline execution details"}) is None
    assert E.clean_event({"log": "Security", "id": 4625, "message": "x"}) is None
    d = E.clean_event({"log": PS, "id": 4100, "level": "Warning", "message": "Error: Invoke-Thing -Password Hunter2 failed; password=Hunter2 token: abc",
                       "fields": {"Payload": "pwd=abc123", "ClientSecret": "xyz", "Host": "ConsoleHost"}})
    assert "Hunter2" not in d["message"] and "-Password (hidden)" in d["message"] and "password=(hidden)" in d["message"] and "token: (hidden)" in d["message"]
    assert E.hide("The password expired for user1") == "The password expired for user1"   # ordinary wording left alone
    assert d["fields"] == {"Payload": "pwd=(hidden)", "ClientSecret": "(hidden)", "Host": "ConsoleHost"}


def test_store_catalog_query_applocker_and_prune():
    s = E.LogStore(sqlite3.connect(":memory:"))
    s.set_list("pc01", [{"n": AL, "r": 500, "kb": 1024, "w": iso(60)}, {"n": "Microsoft-Windows-Bits-Client/Operational", "r": 10, "w": iso(9000)}, {"n": ""}])
    s.set_list("pc02", [{"n": AL, "r": 300, "w": iso(30)}, {"n": PS, "r": 9000, "w": iso(10)}])
    cat = s.catalog()
    assert [c["name"] for c in cat] == [AL, PS, "Microsoft-Windows-Bits-Client/Operational"]   # suggested first, then most devices
    assert cat[0]["devices"] == 2 and cat[0]["records"] == 800 and cat[0]["suggest"]["ids"] == [8003, 8004]
    assert cat[0]["short"] == "AppLocker: EXE and DLL" and cat[1]["never"] == [4103, 4104, 4105, 4106]
    assert [c["name"] for c in s.catalog({"pc01"})] == [AL, "Microsoft-Windows-Bits-Client/Operational"]   # only devices still here
    assert s.has_list("pc01") and not s.has_list("pc03")
    zoom = r"%OSDRIVE%\USERS\USER1\APPDATA\LOCAL\ZOOM\BIN\ZOOM.EXE"
    evs = [al(100 + i, 8003, zoom, r"CONTOSO\user1", r"O=EXAMPLE SOFTWARE, INC., L=SAN JOSE, S=CALIFORNIA, C=US\ZOOM\ZOOM.EXE\6.2.0.0") for i in range(4)]
    evs += [al(50, 8004, r"%OSDRIVE%\USERS\USER2\DOWNLOADS\INVOICE.PDF.EXE", r"CONTOSO\user2")]
    evs += [{"log": PS, "time": iso(5), "id": 4104, "message": "script"}]
    kept = s.add("pc01", evs)
    assert len(kept) == 5 and s.counts("pc01") == {AL: 5}
    q = s.query("pc01", AL)
    assert q["total"] == 5 and q["rows"][0]["id"] == 8004 and q["top"][0] == ("AppLocker 8003", 4)
    blocked, audit = q["applocker"]
    assert (blocked["action"], blocked["count"], blocked["publisher"]) == ("Blocked", 1, "")
    assert (audit["file"], audit["publisher"], audit["user"], audit["action"], audit["count"]) == (zoom, "EXAMPLE SOFTWARE, INC.", r"CONTOSO\user1", "Would be blocked", 4)
    assert s.query("pc01", AL, q="invoice")["total"] == 1 and s.query("pc01", AL, q="user1")["total"] == 4
    s.prune(time.time() - 60)
    assert s.counts("pc01") == {AL: 1}                                   # the one from 50 seconds ago
    s.clear("pc01")
    assert s.counts("pc01") == {} and not s.has_list("pc01") and s.has_list("pc02")


def test_alerting_only_the_ids_set_to():
    opts = {"agent_event_logs": [f"{AL}|ids|8003,8004|8004"]}
    kept = [E.clean_event(al(10, 8003, "a.exe", "u")), E.clean_event(al(5, 8004, "b.exe", "u"))]
    got = E.alerting(kept, opts)
    assert len(got) == 1 and got[0]["id"] == 8004 and got[0]["log"] == "AppLocker: EXE and DLL" and got[0]["alert"]
    assert E.alerting(kept, {"agent_event_logs": [f"{AL}|ids|8003,8004|"]}) == []


def test_end_to_end_report_reply_and_alert(tmp_path):
    """A Windows agent sends its list and AppLocker events; the reply tells it what to read, signed; an ID set to
    alert reaches the Events check and the device's notable events."""
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        st, body = call(addon.ui + "/api/settings", {"values": {"agent_event_logs": [f"{AL}|ids|8003,8004|8004"]}}, UI)
        assert st == 200, body
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        base = {"hostname": "PC01", "os": "Microsoft Windows 11 Enterprise", "os_family": "windows", "os_build": "10.0.26100.100", "ips": ["192.168.1.20"]}
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.65", "checks": {}}, auth)
        reply = json.loads(raw)
        assert st == 200 and reply["send_log_list"] is True              # no list yet: asked for it, once
        assert reply["event_logs"] == [{"log": AL, "what": "ids", "ids": [8003, 8004]}]
        public = updatesign.SigningKey(tmp_path / "addon" / "update_key.pem").public()
        signed = E.sign_text(reply["event_logs"]) + f"serial={reply['sig_serial']}\n".encode()
        assert updatesign.verify(public, signed, reply["event_logs_sig"])
        assert not updatesign.verify(public, E.sign_text([{"log": PS, "what": "all", "ids": []}]) + f"serial={reply['sig_serial']}\n".encode(), reply["event_logs_sig"])
        evs = [al(60, 8003, "a.exe", r"CONTOSO\user1"), al(30, 8004, r"C:\USERS\USER2\DOWNLOADS\BAD.EXE", r"CONTOSO\user2")]
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.65", "checks": {},
                                                          "event_logs": {"list": [{"n": AL, "r": 2, "w": iso(30)}], "events": evs}}, auth)
        assert st == 200 and "send_log_list" not in json.loads(raw)
        hkey = next(h["key"] for h in addon.api("/api/status")["hosts"] if h["name"] == "PC01")
        from urllib.parse import quote
        st, raw = call(addon.ui + f"/api/hosts/{hkey}/event-logs?log={quote(AL)}", None, UI)
        got = json.loads(raw)
        assert got["logs"] == [{"log": AL, "short": "AppLocker: EXE and DLL", "count": 2, "chosen": True}] and got["has"] == 1
        assert got["view"]["total"] == 2 and {g["action"] for g in got["view"]["applocker"]} == {"Blocked", "Would be blocked"}
        st, raw = call(addon.ui + f"/api/hosts/{hkey}/details", None, UI)
        det = json.loads(raw)
        alerted = [e for e in (det.get("history") or {}).get("events") or [] if e.get("alert")]
        assert [(e["id"], e["log"]) for e in alerted] == [(8004, "AppLocker: EXE and DLL")]
        cat = json.loads(call(addon.ui + "/api/settings", None, UI)[1])["event_logs"]
        assert cat[0]["name"] == AL and cat[0]["devices"] == 1
        # Admins and editors only: in test_roles.py (EDITOR_GETS)
    finally:
        addon.stop()
