"""Windows "Configuring updates" (1.150, owner 31 Dec: a customer's PC working on updates after a restart alerted that
its agent hadn't reported): the agent service (1.9.14) says Windows is installing updates with nobody signed in, and
Rollcall holds the report alert at amber, saying so, for up to 2 hours. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_installing_updates.py
"""
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agentlive as L  # noqa: E402
import main  # noqa: E402

PS = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")


def test_status_carries_it():
    assert L.clean_status({"updating": True, "cpu": 50})["updating"] is True
    assert "updating" not in L.clean_status({"updating": "yes"})
    now = 10_000.0
    rec = {"via": "ws", "connected": True, "since": now - 600, "seen": now - 10, "status": {"updating": True}, "updating_since": now - 300}
    assert L.updating_since(rec, now) == now - 300
    assert L.updating_since({**rec, "status": {}}, now) is None
    assert L.updating_since({**rec, "seen": now - 999}, now) is None             # the connection's gone: not held
    assert "static bool InstallingUpdates()" in PS and 'GetProcessesByName("TiWorker")' in PS and 'm["updating"] = true' in PS


def test_report_alert_held_while_installing(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m_, _ = monitor(tmp_path, monkeypatch, [{"id": "pc", "name": "PC01", "host": "pc01.example.local", "checks": []}])
    h = m_.hosts["pc"]
    now = 100_000.0
    monkeypatch.setattr(main.time, "time", lambda: now)
    m_.started = now - 86400
    h.agent_id, h.agent_seen = "a1", now - 3600
    chip = main.Service(key="agent", label="Agent", kind="agent", port=None, url=None, desc="")
    chip.status = main.GREEN
    h.agent_checks = [chip]
    told = []

    async def changed(h_, c, old, new):
        told.append(new)
    m_.on_agent_check_change = changed

    async def nothing(*a, **k):
        pass
    m_._recompute = nothing
    m_.publish_soon = lambda h_: None
    m_.live["a1"] = {"via": "ws", "connected": True, "since": now - 1800, "seen": now - 5, "status": {"updating": True},
                     "updating_since": now - 1800}
    asyncio.run(m_.check_stale_agents(now))
    assert chip.status == main.AMBER and chip.detail.startswith("Windows is installing updates") and told == []
    m_.live["a1"]["updating_since"] = now - L.UPDATING_MAX - 1                 # still at it after 2 hours: as usual
    asyncio.run(m_.check_stale_agents(now))
    assert chip.status == main.RED and told == [main.RED] and "installing updates since" in chip.detail
    chip.status = main.GREEN
    told.clear()
    m_.live["a1"]["status"] = {}                                                # not installing: as usual
    asyncio.run(m_.check_stale_agents(now))
    assert chip.status == main.RED and told == [main.RED]
