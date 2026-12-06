"""The agent service's connection to Rollcall (Windows agent 1.0.72 on).

Where it's turned on, the Windows agent installs a small service beside its scheduled task. The scheduled task
still does all the checks, every 5 minutes, as before. The service only keeps a connection open to the agent port
(a WebSocket; or, where something in between won't carry one, a short post every minute), and sends:

- a small status every 30 seconds: how long Windows has been up, CPU and memory;
- a goodbye when it stops: Windows shutting down or restarting, going to sleep, or the service being stopped.

From that, Rollcall knows within about a minute when a computer has gone (even one that doesn't answer ping), and a
restart it was told about is "Restarting", not down, for up to RESTART_HOLD. The connection works both ways, but
only for one thing Rollcall can ask: "run your checks now" (Check now). Nothing else is ever sent to it.

This file is the pure part: what a connection's messages mean, and what that says about the computer.
"""
from __future__ import annotations

import os

KEEPALIVE = 30            # the service sends its status this often
POST_EVERY = 60           # without a WebSocket, it posts its status this often
FRESH_WS = 90             # nothing at all on a WebSocket for this long: gone (aiohttp's own heartbeat usually notices first)
FRESH_POST = 150          # a posted status counts for this long (two posts and a bit)
RESTART_HOLD = 15 * 60    # said Windows is shutting down or restarting: amber, "Restarting", for up to this long
LOST_AMBER = 90           # gone without a word, and no report since: amber after this
LOST_DOWN = 6 * 60        # ...and down after this: longer than the agent's 5-minute runs, so a service that has only
                          # crashed (the computer's fine) is noticed by the next report, which also restarts it
RUN_GAP = 60              # Check now asks the service to run the checks at most this often
MAX_MSG = 16 * 1024       # the biggest message a service sends is a few hundred bytes

BYE_REASONS = {"shutdown", "sleep", "stopped"}
if os.environ.get("PM_LIVE_TIMES"):  # for testing: hold,amber,down in seconds
    RESTART_HOLD, LOST_AMBER, LOST_DOWN = (int(x) for x in os.environ["PM_LIVE_TIMES"].split(","))


def _num(v, lo: float, hi: float) -> float | None:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    return round(max(lo, min(hi, float(v))), 1)


def clean_status(msg: dict) -> dict:
    """The parts of a status message Rollcall keeps, checked and bounded."""
    out: dict = {}
    for k, lo, hi in (("cpu", 0, 100), ("mem", 0, 100)):
        n = _num(msg.get(k), lo, hi)
        if n is not None:
            out[k] = n
    up = _num(msg.get("up_s"), 0, 10 * 365 * 86400)
    if up is not None:
        out["up_s"] = int(up)
    for k in ("service", "agent"):
        v = msg.get(k)
        if isinstance(v, str) and v:
            out[k] = v[:20]
    return out


def bye_reason(msg: dict) -> str:
    r = str(msg.get("reason") or "")
    return r if r in BYE_REASONS else "stopped"


def state(rec: dict | None, now: float) -> tuple[str | None, float | None]:
    """What a connection says now, and since when:
    live        connected (or posting) and saying nothing's wrong
    restarting  said Windows is shutting down or restarting, less than RESTART_HOLD ago
    asleep      said it's going to sleep
    stopped     the service was stopped (by someone, or by the agent to update or remove it)
    lost        went without a word (or a restart took longer than RESTART_HOLD)
    None        no connection has ever been seen (since Rollcall started)
    """
    if not rec:
        return None, None
    bye = rec.get("bye")
    if bye:
        at = float(bye.get("at") or 0)
        if bye.get("reason") == "shutdown":
            return ("restarting", at) if now - at < RESTART_HOLD else ("lost", at)
        return ("asleep" if bye.get("reason") == "sleep" else "stopped"), at
    seen = float(rec.get("seen") or 0)
    if rec.get("connected"):
        return ("live", rec.get("since")) if now - seen <= FRESH_WS else ("lost", seen)
    if rec.get("via") == "post" and not rec.get("lost_at"):
        return ("live", rec.get("since")) if now - seen <= FRESH_POST else ("lost", seen)
    return "lost", float(rec.get("lost_at") or seen)


def verdict(rec: dict | None, now: float, agent_seen: float | None) -> tuple[str | None, float | None]:
    """What the connection says about whether the computer is there:
    up          it is (connected now)
    hold        restarting, as it said: amber, not down, until the hold runs out
    amber/down  gone without a word for LOST_AMBER / LOST_DOWN, and no agent report since
    None        nothing to add: no connection, stopped, asleep, or a report has come since it went
    The second value is when that started."""
    st, since = state(rec, now)
    if st == "live":
        return "up", since
    if st == "restarting":
        return "hold", since
    if st == "lost" and since:
        if agent_seen and agent_seen > since:
            return None, None  # the agent has reported since: the computer's there, only the service went
        gone = now - since
        if gone >= LOST_DOWN:
            return "down", since
        if gone >= LOST_AMBER:
            return "amber", since
    return None, None


def view(rec: dict | None, now: float) -> dict | None:
    """For the dashboard."""
    if not rec:
        return None
    st, since = state(rec, now)
    out = {"state": st, "since": since, "via": rec.get("via"), "connected_at": rec.get("since"), "seen": rec.get("seen"),
           "status": dict(rec.get("status") or {})}
    if rec.get("bye"):
        out["bye"] = {"reason": rec["bye"].get("reason"), "at": rec["bye"].get("at")}
    if st == "restarting":
        out["hold_until"] = float(rec["bye"]["at"]) + RESTART_HOLD
    return out
