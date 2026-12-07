"""Scheduled system file checks, taking turns (Windows agent 1.0.74 on).

Every device used to start its weekly check at the same hour, so the VMs on one physical server all hammered its
disks together. Now Rollcall says when each one starts, with a "go" (as Run now does), and the agent waits for it:

- The VMs on one Hyper-V host, and the host itself, take turns: one at a time, the next as soon as the last one's
  result comes in (or it has run for LIMIT, or wasn't picked up within PICKUP).
- Anything else (physical machines, VMs on a host Rollcall doesn't see) starts at the weekly time plus a steady
  offset of its own within the spread (agent_sfc_spread minutes), so they don't all start together either.
- A device that's off at the time catches up when it's back, as before, when its group is free.

Pure logic: what to start now, from what Rollcall knows.
"""
from __future__ import annotations

import datetime as dt
import os
import zlib

PICKUP = 30 * 60      # a go not picked up (the device didn't report) within this: the next one's turn
LIMIT = 4.5 * 3600    # a check still going after this (the agent gives up at 3 or 4 hours): the next one's turn
SKEW = 300            # the device's clock may be a little behind Rollcall's
EVERY = int(os.environ.get("PM_SFC_EVERY") or 60)   # how often whose turn it is is looked at (tests: less)


def slot(now: float, day: int, hour: int) -> float:
    """The latest weekly start (day 0 = Sunday, Rollcall's local time) at or before now."""
    local = dt.datetime.fromtimestamp(now)
    d = local.replace(hour=hour, minute=0, second=0, microsecond=0)
    sunday_based = (d.weekday() + 1) % 7            # Python: Monday 0; here: Sunday 0
    d -= dt.timedelta(days=(7 + sunday_based - day) % 7)
    if d > local:
        d -= dt.timedelta(days=7)
    return d.timestamp()


def offset(key: str, spread_s: float) -> float:
    """A device's own steady place in the spread."""
    return float(zlib.crc32(key.encode()) % max(1, int(spread_s))) if spread_s > 0 else 0.0


def _ts(v) -> float:
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str) and v:
        try:
            return dt.datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
    return 0.0


def picked(d: dict) -> bool:
    """Its go has been acted on: a check started since it."""
    go, started = float(d.get("go") or 0), _ts(d.get("started"))
    return bool(go and started and started >= go - SKEW)


def active(d: dict, start: float, now: float) -> bool:
    """Taking its turn now (or about to)."""
    go = float(d.get("go") or 0)
    if go < start:
        return False
    if picked(d):
        return d.get("state") == "running" and now - go < LIMIT
    return now - go < PICKUP


def plan(devices: list[dict], start: float, now: float, spread_s: float) -> list[str]:
    """The devices to give a go now. Each: key, name, group (the Hyper-V host's name, or None), reachable (its agent
    reported lately), started (its last check's start), state (its last check's state), go (its last go)."""
    if now < start:
        return []
    out: list[str] = []
    groups: dict[str, list[dict]] = {}
    for d in devices:
        done = _ts(d.get("started")) >= start - SKEW and not active(d, start, now)
        d = {**d, "_done": done}
        if d.get("group"):
            groups.setdefault(str(d["group"]).lower(), []).append(d)
        elif (not done and d.get("reachable") and float(d.get("go") or 0) < start  # its go stands until it's back
              and now >= start + offset(d["key"], spread_s)):
            out.append(d["key"])
    for members in groups.values():
        if any(active(d, start, now) for d in members):
            continue
        waiting = sorted((d for d in members if not d["_done"] and d.get("reachable")),
                         key=lambda d: (float(d.get("go") or 0) >= start, str(d.get("name") or "").lower()))
        if waiting:   # one at a time; one whose go went unanswered goes to the back
            out.append(waiting[0]["key"])
    return out
