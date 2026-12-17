"""A computer that's off as expected doesn't keep an amber Agent badge (owner, 15 Dec: "Agent: No report for 24m"
on a device "Off, as expected")."""
import asyncio
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import main  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402


def _chip():
    c = main.Service(key="agent", label="Agent", kind="agent", port=None, url=None, desc="agent")
    c.status, c.detail = main.RED, "No report for 24m"
    return c


def test_no_report_goes_quiet_while_its_off_as_expected(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc02", "name": "PC02", "host": "10.0.1.22", "checks": [], "expect_off": True}])
    h = m.hosts["pc02"]
    now = time.time()
    h.agent_id, h.agent_seen, h.agent_checks = "a-pc02", now - 1500, [_chip()]
    h.status, h.off_schedule = main.RED, True
    sent = []
    m.publish_soon = lambda x: sent.append(x.key)
    asyncio.run(m.check_stale_agents(now))
    assert h.agent_checks[0].status == main.UNKNOWN and h.agent_checks[0].detail == "Not expected while it's off"
    assert sent == ["pc02"]


def test_still_warns_when_its_meant_to_be_on(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.5", "checks": []}])
    h = m.hosts["srv01"]
    now = time.time()
    chip = _chip()
    chip.status = main.GREEN
    h.agent_id, h.agent_seen, h.agent_checks = "a-srv01", now - 3600, [chip]
    m.started = now - 7200
    told = []

    async def changed(h, c, old, new):
        told.append(new)
    m.on_agent_check_change = changed
    asyncio.run(m.check_stale_agents(now))
    assert h.agent_checks[0].status == main.RED and told == [main.RED]


def test_restart_asked_only_by_component_servicing_waits_an_hour():
    """Owner, 15 Dec: "Reboot pending" for Edge's update, gone again shortly after."""
    import agents
    now = time.time()
    rep = {"hostname": "PC01", "pending_reboot": True, "last_patch": "2026-12-10T00:00:00Z",
           "reboot_reasons": ["Windows component servicing", "Files waiting to be replaced in C:\\Temp (1)"]}

    def upd(since):
        r = agents.evaluate(dict(rep), {}, now=now, settings={"reboot_since": since})
        return next(c for c in r["checks"] if c["key"] == "updates")
    early = upd(now - 600)
    assert early["level"] == agents.OK and "finishing an update" in early["detail"]
    assert upd(now - 3700)["detail"].startswith("Reboot pending")
    rep["reboot_reasons"] = ["Windows Update"]                                 # Windows Update asking: straight away
    assert upd(now - 60)["detail"].startswith("Reboot pending")
    rep["reboot_reasons"], rep["reboot_packages"] = ["Windows component servicing"], ["KB5050001"]
    assert upd(now - 60)["detail"].startswith("Reboot pending")               # something installed: straight away


def test_agent_skips_updater_leftovers_and_odd_prefixes():
    ps = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "-replace '^\\*\\d+', ''" in ps and "EdgeUpdate|GoogleUpdate" in ps
