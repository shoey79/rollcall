"""A restart Rollcall sent (owner, 2 Jan: restarted from Rollcall, then "down", Docker containers stopped and the web
check refused while it started up): paused until it's back, then its services and agent checks have a start-up
allowance before they alert.

Run from the repository root:  python3 -m pytest tests/test_restart_from_rollcall.py
"""
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")


def _startup_until():
    ns = {}
    i = SRC.index("RESTART_REASON = ")
    j = SRC.index("\n\n\ndef schedule_intervals", i)
    exec(SRC[i:j], ns)
    return ns


def host(**kw):
    d = dict(maint_until=None, off_schedule=False, sched_started=None, restart_back=0, startup_grace=15, expect_off=False, schedule=None)
    d.update(kw)
    return types.SimpleNamespace(**d)


def test_allowance_after_a_restart():
    ns = _startup_until()
    su, settle = ns["startup_until"], ns["RESTART_SETTLE"]
    assert su(host(), 1000) is None
    assert su(host(restart_back=1000), 1000 + 60) == 1000 + settle
    assert su(host(restart_back=1000), 1000 + settle + 1) is None
    assert su(host(restart_back=1000, maint_until=5000), 1060) is None              # still paused: the pause covers it
    assert su(host(restart_back=1000, expect_off=True, startup_grace=20), 1060) == 1000 + 20 * 60   # its own, if longer


def test_paused_on_restart_and_allowance_when_back():
    assert 'if a["action"] == "restart" and a["state"] == "done":' in SRC
    assert "await self.start_maintenance(h, int(a.get(\"warn\") or 1) + 30, False, a.get(\"by\") or \"an admin\", RESTART_REASON)" in SRC
    assert "if h.maint_reason == RESTART_REASON:\n                        h.restart_back = now" in SRC
    assert 'status, detail = MAINT, f"starting up: {detail}"' in SRC      # amber agent checks wait too
