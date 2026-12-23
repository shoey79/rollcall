"""The hourly clean-up deletes old log rows a committed batch at a time, so it never holds Rollcall up."""
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import dbprune  # noqa: E402
import eventlogs  # noqa: E402
import logsearch  # noqa: E402
import sophoslog  # noqa: E402
import syslogrx  # noqa: E402


def _fill(db, n, start=1000.0):
    db.executemany("INSERT INTO syslog (host, ts, sev, fac, app, msg) VALUES (?,?,6,1,'a','m')",
                   [("h", start + i) for i in range(n)])
    db.commit()


def test_batches_are_committed_and_only_old_rows_go():
    db = sqlite3.connect(":memory:")
    st = syslogrx.LogStore(db)
    _fill(db, 12000)
    counts = list(st.prune_steps(1000.0 + 11000))
    assert counts == [5000, 5000, 1000]
    assert db.execute("SELECT COUNT(*), MIN(ts) FROM syslog").fetchone() == (1000, 12000.0)
    assert not db.in_transaction


def test_everything_old_and_nothing_old():
    db = sqlite3.connect(":memory:")
    st = syslogrx.LogStore(db)
    _fill(db, 7000)
    assert sum(st.prune_steps(1e12)) == 7000
    _fill(db, 10)
    assert sum(st.prune_steps(0)) == 0
    assert db.execute("SELECT COUNT(*) FROM syslog").fetchone()[0] == 10


def test_unflushed_messages_are_saved_first_and_prune_still_works():
    db = sqlite3.connect(":memory:")
    st = syslogrx.LogStore(db)
    st.add("h", 5.0, {"sev": 6, "fac": 1, "app": "a", "msg": "old"})
    st.add("h", 50.0, {"sev": 6, "fac": 1, "app": "a", "msg": "new"})
    st.prune(10.0)
    assert [r[0] for r in db.execute("SELECT msg FROM syslog")] == ["new"]


def test_every_log_store_has_batched_steps():
    for mod, cls in ((syslogrx, "LogStore"), (eventlogs, "LogStore"), (logsearch, "AgentLog"), (sophoslog, "EventStore")):
        assert callable(getattr(getattr(mod, cls), "prune_steps")), mod.__name__


def test_main_loop_gives_a_turn_between_batches():
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text()
    i = src.index("for logstore in (self.logs, self.fw, self.elogs, self.agentlog)")
    assert "prune_steps(" in src[i:i + 400] and "await asyncio.sleep(0)" in src[i:i + 400]
