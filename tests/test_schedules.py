"""Scheduled actions (1.147, owner's 26 Dec list item 4; "1&2" on 28 Dec): one of Rollcall's actions on a group or chosen
devices, weekly, monthly or on the nth weekday, each run an ordinary "on many devices" batch. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_schedules.py
"""
import asyncio
import secrets
import sys
import time
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from zoneinfo import ZoneInfo

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import schedules as S  # noqa: E402

LON = ZoneInfo("Europe/London")
NOW = datetime(2026, 12, 28, 20, 50, tzinfo=LON).timestamp()


def _body(**kw):
    b = {"name": "Patch the PCs", "action": "updates_install", "mode": "now", "hours": 4,
         "target": {"kind": "devices", "keys": ["pc01", "pc02"]}, "when": {"repeat": "weekly", "days": [1, 3], "time": "03:00"}}
    b.update(kw)
    return b


def test_clean_checks_everything():
    s = S.clean(_body(), {"Servers"}, {"pc01", "pc02"})
    assert s["id"].startswith("s") and s["on"] is True and s["target"] == {"kind": "devices", "keys": ["pc01", "pc02"]}
    for bad, msg in ((dict(name=""), "name"), (dict(action="app_update"), "action a schedule can do"), (dict(mode="later"), "when on each device"),
                     (dict(target={"kind": "devices", "keys": ["nosuch"]}), "Choose some devices"), (dict(target={"kind": "group", "group": "Nope"}), "group"),
                     (dict(when={"repeat": "weekly", "days": [], "time": "03:00"}), "days"), (dict(when={"repeat": "monthly", "day": 31, "time": "03:00"}), "1 to 28"),
                     (dict(when={"repeat": "weekly", "days": [1], "time": "25:00"}), "time"), (dict(hours=5), "how long it may wait")):
        with pytest.raises(ValueError, match=msg):
            S.clean(_body(**bad), {"Servers"}, {"pc01", "pc02"})
    g = S.clean(_body(target={"kind": "group", "group": "servers"}), {"Servers"}, set())
    assert g["target"] == {"kind": "group", "group": "servers"}
    # restart only in ways that wait or warn
    with pytest.raises(ValueError):
        S.clean(_body(action="restart", mode="now"), set(), {"pc01"})
    assert S.clean(_body(action="restart", mode="warn", warn=10), set(), {"pc01"})["warn"] == 10


def test_when_and_in_words():
    cases = [({"repeat": "weekly", "days": [1, 3], "time": "03:00"}, "Tue and Thu at 03:00", datetime(2026, 12, 29, 3, 0)),
             ({"repeat": "monthly", "day": 1, "time": "02:00"}, "the 1st of each month at 02:00", datetime(2027, 1, 1, 2, 0)),
             ({"repeat": "nth", "nth": 2, "weekday": 1, "after": 2, "time": "22:00"}, "2 days after the 2nd Tue of each month at 22:00", datetime(2027, 1, 14, 22, 0)),
             ({"repeat": "nth", "nth": 5, "weekday": 4, "after": 0, "time": "18:00"}, "the last Fri of each month at 18:00", datetime(2027, 1, 29, 18, 0)),
             ({"repeat": "weekly", "days": [0, 1, 2, 3, 4], "time": "21:00"}, "weekdays at 21:00", datetime(2026, 12, 28, 21, 0))]
    for w, words, when in cases:
        sc = {"when": w}
        assert S.describe(sc) == words
        assert datetime.fromtimestamp(S.next_run(sc, NOW, LON), LON).replace(tzinfo=None) == when, words
    # the clocks going forward: 01:30 on the last Sunday of March doesn't exist; it's 02:30 that day
    n = S.next_run({"when": {"repeat": "weekly", "days": [6], "time": "01:30"}}, datetime(2027, 3, 27, 12, tzinfo=LON).timestamp(), LON)
    assert datetime.fromtimestamp(n, LON).strftime("%Y-%m-%d %H:%M") == "2027-03-28 02:30"


def test_tick_sends_due_and_notes_missed():
    import main
    sent = []

    async def run(sc, now, by):
        sent.append((sc["name"], by))
        S.record(sc, now, {"id": "b1", "ids": ["a", "b"], "skipped": []})
    due = {"name": "Due", "on": True, "next": NOW - 60, "when": {"repeat": "weekly", "days": [0], "time": "20:49"}}
    late = {"name": "Late", "on": True, "next": NOW - 2 * 3600, "when": {"repeat": "weekly", "days": [0], "time": "18:50"}}
    off = {"name": "Off", "on": False, "next": NOW - 60, "when": {"repeat": "weekly", "days": [0], "time": "20:49"}}
    new = {"name": "New", "on": True, "when": {"repeat": "monthly", "day": 1, "time": "02:00"}}
    saved = []
    fake = SimpleNamespace(schedules=lambda: [due, late, off, new], schedule_run=run, _save_agent_settings=lambda: saved.append(1))
    old_tz = main.TZ
    main.TZ = LON
    try:
        asyncio.run(main.Monitor.schedule_tick(fake, NOW))
    finally:
        main.TZ = old_tz
    assert sent == [("Due", "Schedule: Due")]
    assert due["last"]["sent"] == 2 and due["next"] > NOW
    assert late["last"]["why"].startswith("Missed") and late["next"] > NOW
    assert "last" not in off and new["next"] == datetime(2027, 1, 1, 2, 0, tzinfo=LON).timestamp() and saved


def test_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        toks = {}
        for name in ("PC01", "PC02"):
            tok = secrets.token_hex(32)
            call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": name, "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
            toks[name] = tok
        addon.approve_all()
        for name, tok in toks.items():
            call(addon.agent_url + "/agent/report", {"hostname": name, "os_family": "windows", "agent_version": "2.1.28", "checks": {}}, {"Authorization": "Bearer " + tok})
        keys = [d["key"] for d in addon.api("/api/actions/devices")["devices"]]
        r = addon.api("/api/schedules", {"name": "Defender nightly", "action": "defender_update", "mode": "now", "hours": 4,
                                         "target": {"kind": "devices", "keys": keys}, "when": {"repeat": "weekly", "days": [0, 1, 2, 3, 4, 5, 6], "time": "02:00"}}, "POST")
        sc = r["schedule"]
        assert sc["when_text"] == "every day at 02:00" and sc["devices"] == 2 and sc["next"] > time.time()
        lst = addon.api("/api/schedules")
        assert [x["name"] for x in lst["schedules"]] == ["Defender nightly"] and "updates_install" in {a["action"] for a in lst["actions"]}
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        run = addon.api(f"/api/schedules/{sc['id']}/run", {}, "POST")
        assert run["batch"]["devices"] == 2 and run["schedule"]["last"]["sent"] == 2
        assert addon.api("/api/actions/batches")["batches"][0]["source"] == "Scheduled: Defender nightly"
        addon.api(f"/api/schedules/{sc['id']}", None, "DELETE")
        assert addon.api("/api/schedules")["schedules"] == []
    finally:
        addon.stop()
