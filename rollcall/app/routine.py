"""Usual restarts (1.149, owner 30 Dec: "each night at 18:00, my DVR reboots ... it could make sense to detect patterns
and know when it may next go down"): short outages that start at about the same time each day, or each week on the
same day, learnt from the device's own history. While one is due, a missed ping is held amber instead of alerting;
still not back after its usual length (and some), it alerts as usual.

Pure functions: no I/O. Times are Unix seconds; tz is the time zone the days are counted in.
"""
from __future__ import annotations

from datetime import datetime, timedelta

SHORT_MIN = 30          # an outage shorter than this is a missed ping or two, not a restart
SHORT_MAX = 15 * 60     # longer than this isn't a restart
NEAR = 5 * 60           # starts within this of each other count as the same time of day
DAILY_MIN = 4           # seen on at least this many days ...
DAILY_SHARE = 0.7       # ... and on this share of the days the history covers
WEEKLY_MIN = 3          # the same, by day of the week: at least this many weeks
EARLY = 2 * 60          # a restart can come this much before its usual time ...
SLACK = 3 * 60          # ... and is held for its longest seen, twice over, plus this
HOLD_MAX = 30 * 60      # but never longer than this
DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


def _local(t: float, tz) -> datetime:
    return datetime.fromtimestamp(t, tz)


def _min_of_day(d: datetime) -> int:
    return d.hour * 60 + d.minute


def _gap(a: int, b: int, period: int = 1440) -> int:
    """Minutes between two times of day (or of week), the short way round."""
    d = abs(a - b) % period
    return min(d, period - d)


def short_outages(outs: list, now: float) -> list:
    """(start, seconds) of the outages that look like a restart: ended, and between SHORT_MIN and SHORT_MAX long."""
    return [(a, b - a) for a, b in outs if b is not None and SHORT_MIN <= b - a <= SHORT_MAX and b <= now]


def learn(outs: list, since: float, now: float, tz) -> list:
    """The usual restarts in outs [(start, end or None)] seen since `since`: [{"every": "day"|"week", "day": 0-6 (weekly),
    "at": minute of the day, "spread": minutes either side, "secs": longest, "seen": n, "of": n}], at most 3."""
    short = short_outages(outs, now)
    if not short:
        return []
    span_days = max(1, int((now - since) // 86400))
    found = []
    # Daily: the same time of day on most days
    pts = [(_min_of_day(_local(a, tz)), a, s) for a, s in short]
    used = set()
    for m, _a, _s in sorted(pts):
        if m in used:
            continue
        near = [p for p in pts if _gap(p[0], m) * 60 <= NEAR]
        # Which day each was on, counted from noon away from its time (23:59 and 00:01 the next night are two days)
        days = {_local(p[1] + (720 - m) * 60, tz).date() for p in near}
        if len(days) >= DAILY_MIN and len(days) >= DAILY_SHARE * span_days:
            at = _centre([p[0] for p in near])
            found.append({"every": "day", "at": at, "spread": max(_gap(p[0], at) for p in near), "secs": max(p[2] for p in near),
                          "seen": len(days), "of": span_days})
            used |= {p[0] for p in near}
    # Weekly: the same day and time each week, where the history is long enough to tell
    weeks = span_days // 7
    if weeks >= WEEKLY_MIN:
        wpts = [(_local(a, tz).weekday() * 1440 + _min_of_day(_local(a, tz)), _local(a, tz).isocalendar()[:2], s)
                for a, s in short if not any(_gap(_min_of_day(_local(a, tz)), f["at"]) * 60 <= NEAR for f in found)]
        wused = set()
        for m, _w, _s in sorted(wpts):
            if m in wused:
                continue
            near = [p for p in wpts if _gap(p[0], m, 7 * 1440) * 60 <= NEAR]
            wk = {p[1] for p in near}
            if len(wk) >= WEEKLY_MIN and len(wk) >= DAILY_SHARE * weeks:
                at = _centre([p[0] for p in near], 7 * 1440)
                found.append({"every": "week", "day": at // 1440, "at": at % 1440, "spread": max(_gap(p[0], at, 7 * 1440) for p in near),
                              "secs": max(p[2] for p in near), "seen": len(wk), "of": weeks})
                wused |= {p[0] for p in near}
    return sorted(found, key=lambda f: (-f["seen"], f["at"]))[:3]


def _centre(mins: list, period: int = 1440) -> int:
    """The middle of times that may wrap round midnight (23:58 and 00:01 are 3 minutes apart)."""
    base = mins[0]
    offs = sorted(((m - base + period // 2) % period) - period // 2 for m in mins)
    return (base + offs[len(offs) // 2]) % period


def hold_secs(r: dict) -> int:
    return min(HOLD_MAX, int(r["secs"]) * 2 + SLACK + int(r["spread"]) * 60)


def due(routines: list, t: float, tz) -> dict | None:
    """The usual restart that a device going quiet at t fits, if any."""
    d = _local(t, tz)
    for r in routines or []:
        if r["every"] == "week":
            m = d.weekday() * 1440 + _min_of_day(d)
            off = (m - (r["day"] * 1440 + r["at"]) + 3.5 * 1440) % (7 * 1440) - 3.5 * 1440
        else:
            m = _min_of_day(d)
            off = (m - r["at"] + 720) % 1440 - 720
        # From EARLY (and its spread) before its usual time until its spread after it
        if -(EARLY / 60 + r["spread"]) <= off <= r["spread"] + 1:
            return r
    return None


def words(r: dict) -> str:
    """e.g. "every day at about 18:00, for up to 90 seconds"."""
    hm = f"{r['at'] // 60:02d}:{r['at'] % 60:02d}"
    when = f"every {DAYS[r['day']]}" if r["every"] == "week" else "every day"
    secs = int(r["secs"])
    long_ = f"{secs} seconds" if secs < 120 else f"{round(secs / 60)} minutes"
    return f"{when} at about {hm}, for up to {long_}"


def next_at(r: dict, now: float, tz) -> float:
    """When it's next due."""
    d = _local(now, tz)
    cand = d.replace(hour=r["at"] // 60, minute=r["at"] % 60, second=0, microsecond=0)
    if r["every"] == "week":
        cand += timedelta(days=(r["day"] - d.weekday()) % 7)
        if cand <= d:
            cand += timedelta(days=7)
    elif cand <= d:
        cand += timedelta(days=1)
    return cand.timestamp()
