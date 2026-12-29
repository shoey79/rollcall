"""Scheduled actions (1.147, owner 26 Dec list item 4, "1&2" on 28 Dec): one of Rollcall's actions, on a group or on
chosen devices, again and again at a time you set: weekly on chosen days, monthly on a day of the month, or monthly on
the nth weekday (e.g. 2 days after Patch Tuesday, the 2nd Tuesday). Each run is an ordinary "on many devices" batch, so
every device's action is signed for that device as before and shows in its Actions history.

Times are in Home Assistant's time zone. A run Rollcall missed (it wasn't running) is made up if it's under an hour
late, otherwise noted as missed and the next one waited for.
"""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta

import actions as actlib

MAX_SCHEDULES = 50
LATE = 3600   # a run up to this late (Rollcall was restarting, say) still goes; later than that, it's missed
DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
# The actions a schedule can send: those that make sense on many devices with nothing to choose per device
ACTIONS = ("updates_scan", "updates_install", "updates_security", "restart", "chrome_update", "edge_update",
           "defender_update", "defender_scan", "gp_refresh", "laps_rotate", "vm_start")   # vm_start: each VM through its host


def clean(body: dict, groups: set, hosts: set, old: dict | None = None) -> dict:
    """A schedule from what the page sent, or ValueError saying what's wrong."""
    name = str(body.get("name") or "").strip()[:60]
    if not name:
        raise ValueError("Give it a name")
    action = str(body.get("action") or "")
    if action not in ACTIONS:
        raise ValueError("Choose an action a schedule can do")
    mode = str(body.get("mode") or "")
    if mode not in actlib.ACTIONS[action][1]:
        raise ValueError("Choose when on each device it should happen")
    warn = int(body.get("warn") or 0) if mode == "warn" else 0
    if warn not in actlib.WARN_MINUTES:
        raise ValueError("Choose how long to warn people for")
    hours = int(body.get("hours") or 4)
    if hours not in actlib.EXPIRY_HOURS:
        raise ValueError("Choose how long it may wait")
    t = body.get("target") or {}
    kind = str(t.get("kind") or "")
    if kind == "group":
        g = str(t.get("group") or "").strip()
        if g.lower() not in {x.lower() for x in groups}:
            raise ValueError("Choose a group (one set in a device's Edit)")
        target = {"kind": "group", "group": g}
    elif kind == "devices":
        keys = [str(k) for k in t.get("keys") or [] if str(k) in hosts]
        keys = list(dict.fromkeys(keys))[:actlib.BATCH_MAX]
        if not keys:
            raise ValueError("Choose some devices")
        target = {"kind": "devices", "keys": keys}
    else:
        raise ValueError("Choose which devices")
    w = body.get("when") or {}
    at = str(w.get("time") or "")
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        raise ValueError("Choose a time, e.g. 03:00")
    rep = str(w.get("repeat") or "")
    if rep == "weekly":
        days = sorted({int(d) for d in w.get("days") or [] if str(d).isdigit() and 0 <= int(d) <= 6})
        if not days:
            raise ValueError("Choose the days")
        when = {"repeat": "weekly", "days": days, "time": at}
    elif rep == "monthly":
        day = int(w.get("day") or 0)
        if not 1 <= day <= 28:
            raise ValueError("Choose a day of the month from 1 to 28 (every month has them)")
        when = {"repeat": "monthly", "day": day, "time": at}
    elif rep == "nth":
        nth, wd, after = int(w.get("nth") or 0), int(w.get("weekday") if w.get("weekday") is not None else -1), int(w.get("after") or 0)
        if not 1 <= nth <= 5 or not 0 <= wd <= 6 or not 0 <= after <= 14:
            raise ValueError("Choose which weekday of the month (and up to 14 days after it)")
        when = {"repeat": "nth", "nth": nth, "weekday": wd, "after": after, "time": at}
    else:
        raise ValueError("Choose how often")
    s = {"id": (old or {}).get("id") or "s" + secrets.token_hex(5), "name": name, "action": action, "mode": mode, "warn": warn,
         "hours": hours, "target": target, "when": when, "on": body.get("on") is not False,
         "by": (old or {}).get("by"), "created": (old or {}).get("created"), "last": (old or {}).get("last"), "runs": (old or {}).get("runs") or []}
    return s


def _nth(year: int, month: int, nth: int, wd: int) -> datetime | None:
    """The nth (5: last) weekday wd of a month, at midnight; None if there's no such day."""
    first = datetime(year, month, 1)
    d = first + timedelta(days=(wd - first.weekday()) % 7)
    if nth == 5:
        while (d + timedelta(days=7)).month == month:
            d += timedelta(days=7)
        return d
    d += timedelta(days=7 * (nth - 1))
    return d if d.month == month else None


def next_run(s: dict, after: float, tz=None) -> float | None:
    """The first time this schedule is due after `after` (a Unix time), in its time zone."""
    w = s.get("when") or {}
    hh, mm = (int(x) for x in str(w.get("time") or "00:00").split(":"))
    base = datetime.fromtimestamp(after, tz) if tz else datetime.fromtimestamp(after)
    naive = base.replace(tzinfo=None)
    cands = []
    if w.get("repeat") == "weekly":
        for i in range(0, 8):
            d = (naive + timedelta(days=i)).replace(hour=hh, minute=mm, second=0, microsecond=0)
            if d.weekday() in (w.get("days") or []) and d > naive:
                cands.append(d)
                break
    else:
        y, m = naive.year, naive.month
        for _ in range(14):
            if w.get("repeat") == "monthly":
                d = datetime(y, m, int(w.get("day") or 1), hh, mm)
            else:
                n = _nth(y, m, int(w.get("nth") or 1), int(w.get("weekday") or 0))
                d = (n + timedelta(days=int(w.get("after") or 0))).replace(hour=hh, minute=mm) if n else None
            if d and d > naive:
                cands.append(d)
                break
            y, m = (y + 1, 1) if m == 12 else (y, m + 1)
    if not cands:
        return None
    d = cands[0]
    return (d.replace(tzinfo=tz).timestamp() if tz else d.timestamp())


def describe(s: dict) -> str:
    """When, in words: "Tue and Thu at 03:00", "the 1st of each month at 02:00", "2 days after the 2nd Tue at 22:00"."""
    w = s.get("when") or {}
    at = w.get("time", "")
    if w.get("repeat") == "weekly":
        days = w.get("days") or []
        return ("every day" if len(days) == 7 else "weekdays" if days == [0, 1, 2, 3, 4] else
                " and ".join(DAYS[d] for d in days) if len(days) <= 2 else ", ".join(DAYS[d] for d in days[:-1]) + f" and {DAYS[days[-1]]}") + f" at {at}"
    if w.get("repeat") == "monthly":
        d = int(w.get("day") or 1)
        return f"the {d}{'st' if d in (1, 21) else 'nd' if d in (2, 22) else 'rd' if d in (3, 23) else 'th'} of each month at {at}"
    nth = {1: "1st", 2: "2nd", 3: "3rd", 4: "4th", 5: "last"}.get(int(w.get("nth") or 1), "")
    day = DAYS[int(w.get("weekday") or 0)]
    after = int(w.get("after") or 0)
    return (f"{after} day{'s' if after != 1 else ''} after the {nth} {day} of each month" if after else f"the {nth} {day} of each month") + f" at {at}"


def record(s: dict, at: float, batch: dict | None, why: str = "") -> None:
    """Remember a run (or a miss) on the schedule: its last, and the last 20."""
    r = {"at": int(at), "batch": (batch or {}).get("id"), "sent": len((batch or {}).get("ids") or []),
         "skipped": len((batch or {}).get("skipped") or []), "why": why[:200]}
    s["last"] = r
    s["runs"] = ([r] + list(s.get("runs") or []))[:20]
