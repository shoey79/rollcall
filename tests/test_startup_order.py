"""Start-up: checks and background work start once agents, the page and syslog are answered; clean-ups and other
housekeeping wait until Rollcall has settled (up a while, and not held up)."""
import asyncio
import logging
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402
import watchdog as watchdoglib  # noqa: E402

SRC = (ROOT / "rollcall" / "app" / "main.py").read_text()


class Dog:
    def __init__(self, calm):
        self.calm = calm

    def calm_for(self):
        return self.calm


def fake_monitor():
    m = SimpleNamespace(SETTLE_SECONDS=main.Monitor.SETTLE_SECONDS, CALM_SECONDS=main.Monitor.CALM_SECONDS)
    for name in ("mark_up", "settled", "spread_first_checks"):
        setattr(m, name, getattr(main.Monitor, name).__get__(m))
    return m


def test_not_settled_until_up_for_a_while_and_calm():
    m = fake_monitor()
    assert not m.settled()                       # not up yet
    m.mark_up(Dog(1000))
    assert not m.settled()                       # just up
    m.up_at = time.monotonic() - m.SETTLE_SECONDS - 1
    assert m.settled()
    m.dog = Dog(10)                              # held up recently
    assert not m.settled()


def test_first_checks_spread_from_when_monitoring_starts():
    m = fake_monitor()
    m.hosts = {str(i): SimpleNamespace(next_due=0.0, checking=False) for i in range(1000)}
    m.spread_first_checks(5000.0)
    dues = sorted(h.next_due for h in m.hosts.values())
    assert dues[0] == 5000.0 and dues[-1] <= 5060.0 and len(set(dues)) == 1000


def test_background_loops_and_checks_start_after_the_listeners():
    i_dash = SRC.index('log.info("Dashboard listening on port %d", PORT)')
    i_loops = SRC.index("monitor._winget_task = asyncio.create_task(monitor.winget_loop())")
    i_up = SRC.index("monitor.mark_up(watchdog)")
    i_run = SRC.index("        await monitor.run()\n")
    assert i_dash < i_loops < i_up < i_run
    assert SRC.count("monitor._winget_task = asyncio.create_task(monitor.winget_loop())") == 1


def test_clean_ups_and_housekeeping_wait_until_settled():
    tick = SRC[SRC.index("    async def _tick("):SRC.index("    async def ha_seen(")]
    assert "now - last_prune >= 3600 and self.settled()" in tick
    assert "if self.settled():   # the daily database check" in tick
    assert "prune_steps" not in tick and "self.start_cleanup(now)" in tick


def test_watchdog_calm_for():
    dog = watchdoglib.Watchdog(logging.getLogger("t"))
    dog.calm_since = time.monotonic() - 100
    assert dog.calm_for() >= 99
    dog.stalled_since = time.monotonic()
    assert dog.calm_for() == 0.0


def test_agent_versions_read_once_per_file_change(tmp_path, monkeypatch):
    f = tmp_path / "RollcallAgent.ps1"
    f.write_text("$AgentVersion = '2.1.0'\n$ServiceVersion = '1.5.0'\n", encoding="utf-8")
    monkeypatch.setattr(main, "AGENT_SCRIPT", f)
    main._VERSIONS.clear()
    reads = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (reads.append(self), real(self, *a, **k))[1])
    for _ in range(50):
        assert main._script_version() == "2.1.0" and main._service_version() == "1.5.0"
    assert len(reads) == 1
    f.write_text("$AgentVersion = '2.2.0'\n$ServiceVersion = '1.6.0'\n", encoding="utf-8")
    assert main._script_version() == "2.2.0"


def test_cleanup_runs_in_the_background_once_at_a_time():
    m = fake_monitor()
    calls = []

    class Store:
        def prune(self, before):
            calls.append("checks")

    class Logs:
        def __init__(self, n):
            self.n = n

        def prune_steps(self, before):
            calls.append(self.n)
            yield 1

    m.store, m.logs, m.fw, m.elogs, m.agentlog = Store(), Logs("syslog"), Logs("fw"), Logs("elogs"), Logs("agentlog")
    m.metrics = SimpleNamespace(rollup=lambda now, days: calls.append("rollup"))
    m.opts = {"history_days": 30}
    m.start_cleanup = main.Monitor.start_cleanup.__get__(m)
    m._cleanup = main.Monitor._cleanup.__get__(m)

    async def go():
        m.start_cleanup(time.time())
        m.start_cleanup(time.time())   # already running: not started twice
        await m._cleanup_task
    asyncio.run(go())
    assert calls == ["checks", "syslog", "fw", "elogs", "agentlog", "rollup"]
