"""Usual restarts (1.149, owner 30 Dec: a DVR restarts at 18:00 every night, down about 90 seconds, and alerted): short
outages at about the same time each day (or each week) are learnt from the history, and a miss then is held amber.

Run from the repository root:  python3 -m pytest tests/test_routine.py
"""
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import routine as R  # noqa: E402

UTC = timezone.utc
NOW = datetime(2026, 12, 30, 19, 0, tzinfo=UTC).timestamp()


def at(days_ago, hh, mm, ss=0):
    return (datetime(2026, 12, 30, hh, mm, ss, tzinfo=UTC) - timedelta(days=days_ago)).timestamp()


def test_learns_a_nightly_restart():
    outs = [(at(d, 18, 0, 20 + d), at(d, 18, 1, 50 + d)) for d in range(0, 7)]   # 90 seconds or so, each evening
    outs += [(at(3, 9, 12), at(3, 9, 30))]                                          # one odd outage: not a pattern
    rs = R.learn(outs, NOW - 7 * 86400, NOW, UTC)
    assert len(rs) == 1 and rs[0]["every"] == "day" and rs[0]["at"] == 18 * 60 and rs[0]["seen"] == 7
    assert rs[0]["secs"] == 90
    assert R.words(rs[0]) == "every day at about 18:00, for up to 90 seconds"
    assert R.due(rs, at(-1, 17, 59, 10), UTC) is rs[0] and R.due(rs, at(-1, 18, 1), UTC) is rs[0]   # just before or at
    assert R.due(rs, at(-1, 18, 10), UTC) is None and R.due(rs, at(-1, 12, 0), UTC) is None
    assert R.hold_secs(rs[0]) == 90 * 2 + R.SLACK
    assert datetime.fromtimestamp(R.next_at(rs[0], NOW, UTC), UTC) == datetime(2026, 12, 31, 18, 0, tzinfo=UTC)


def test_not_enough_days_or_too_long():
    outs = [(at(d, 18, 0), at(d, 18, 2)) for d in range(0, 3)]                     # 3 days: not settled yet
    assert R.learn(outs, NOW - 7 * 86400, NOW, UTC) == []
    outs = [(at(d, 18, 0), at(d, 19, 30)) for d in range(0, 7)]                    # an hour and a half: not a restart
    assert R.learn(outs, NOW - 7 * 86400, NOW, UTC) == []
    outs = [(at(d, 18, 0), at(d, 18, 0, 10)) for d in range(0, 7)]                 # 10 seconds: a missed ping
    assert R.learn(outs, NOW - 7 * 86400, NOW, UTC) == []


def test_around_midnight_and_weekly():
    starts = [at(d, 23, 59) + (120 if d % 2 == 0 else 0) for d in range(1, 8)]     # 23:59 one night, 00:01 the next
    outs = [(a, a + 150) for a in starts]
    rs = R.learn(outs, NOW - 8 * 86400, NOW, UTC)
    assert rs and rs[0]["every"] == "day" and rs[0]["at"] in (23 * 60 + 59, 0)
    # Every Sunday at 03:00, for a month (history kept longer than a week)
    sun = [at(d, 3, 0) for d in range(0, 35) if datetime.fromtimestamp(at(d, 3, 0), UTC).weekday() == 6]
    rs = R.learn([(a, a + 240) for a in sun], NOW - 35 * 86400, NOW, UTC)
    assert len(rs) == 1 and rs[0]["every"] == "week" and rs[0]["day"] == 6 and rs[0]["at"] == 180
    assert R.words(rs[0]) == "every Sunday at about 03:00, for up to 4 minutes"
    nxt = datetime.fromtimestamp(R.next_at(rs[0], NOW, UTC), UTC)
    assert nxt.weekday() == 6 and nxt.hour == 3
    assert R.due(rs, R.next_at(rs[0], NOW, UTC) + 30, UTC) and not R.due(rs, R.next_at(rs[0], NOW, UTC) - 86400, UTC)


def test_the_monitor_holds_a_miss_at_its_usual_time(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "tests"))
    import main
    from test_ip_change_and_acks import monitor
    m_, _ = monitor(tmp_path, monkeypatch, [{"id": "dvr", "name": "DVR01", "host": "192.168.1.40", "checks": []}])
    h = m_.hosts["dvr"]
    monkeypatch.setattr(main, "TZ", UTC)
    rows = []
    for d in range(1, 8):                     # a week of 90 seconds down at 18:00, pinged every 30 seconds
        t0 = at(d, 17, 50)
        for k in range(60):
            t = t0 + k * 30
            rows.append((t, 0 if at(d, 18, 0) <= t < at(d, 18, 1, 30) else 1))
    rows.sort()
    m_.store.rows = lambda key, since: [r for r in rows if r[0] >= since]
    now = at(0, 18, 0, 40)
    r = m_.routine_due(h, at(0, 18, 0, 5), now)
    assert r and r["every"] == "day" and r["at"] == 18 * 60
    assert m_.routine_due(h, at(0, 18, 0, 5), at(0, 18, 9)) is None             # well past its usual length: alerts
    assert m_.routine_due(h, at(0, 13, 0), at(0, 13, 1)) is None                 # another time of day: alerts as usual
    monkeypatch.setattr(main.time, "time", lambda: now)   # the view reads the clock: the test's, not today's
    view = m_.routine_view(h)
    assert view["off"] is False and view["items"][0]["words"] == "every day at about 18:00, for up to 90 seconds"
    m_._save_agent_settings = lambda: None
    m_.set_routine_off(h, True, "admin")
    assert m_.routine_due(h, at(0, 18, 0, 5), now) is None and m_.routine_view(h)["off"] is True
    m_.set_routine_off(h, False, "admin")
    assert m_.routine_due(h, at(0, 18, 0, 5), now)
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'why, hold = f"its usual restart ({rtlib.words(r)})", rtlib.hold_secs(r)' in src
    assert 'app.router.add_post("/api/hosts/{key}/routine", editor_only(host_routine))' in src
