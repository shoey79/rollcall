"""The Overview's red alerts: each one counts as cleared when what it was about is over, with or without a 🟢 for it
(owner, 13 Dec: "14 still red" with nothing red on the dashboard), and an acknowledged compromise check remembers what
it was acknowledged for. Made-up names only (SRV01, PC01, 10.0.1.x).

Run from the repository root:  python3 -m pytest tests/test_reds_clear.py
"""
import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import compromise as C  # noqa: E402
import main  # noqa: E402
from test_compromise import listing  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402

HOSTS = [{"id": "srv", "name": "SRV01", "host": "10.0.1.10", "checks": ["tcp:10.0.1.10:443"]},
         {"id": "pc", "name": "PC01", "host": "10.0.1.20", "checks": []}]


def _m(tmp_path, monkeypatch):
    m, sent = monitor(tmp_path, monkeypatch, HOSTS)
    m.dismiss = main.Monitor.dismiss.__get__(m)      # the real one: taking a notification away ends its red alert
    m.opts["persistent_notification"] = False
    return m, sent


def still(m):
    return [r for r in m.reds_24h() if r[1] is None]


def test_red_then_over_without_a_green(tmp_path, monkeypatch):
    m, _ = _m(tmp_path, monkeypatch)
    m.opts["notify_recovery"] = False                 # no 🟢 at all
    h = m.hosts["srv"]
    for s in h.services:
        s.status = main.GREEN
    h.status = main.RED
    asyncio.run(m.notify("🔴 SRV01 is down", "x", "ping_monitor_srv"))
    asyncio.run(m.notify("🔴 SRV01 is down", "x", "ping_monitor_srv"))  # twice, never closed in between
    assert len(still(m)) == 2
    h.status = main.GREEN
    asyncio.run(m.on_change(h, main.RED, main.GREEN, "ping"))
    assert still(m) == [] and len(m.reds_24h()) == 2


def test_syslog_goes_green_with_only_a_dismiss(tmp_path, monkeypatch):
    m, _ = _m(tmp_path, monkeypatch)
    h = m.hosts["srv"]
    s = h.services[0]
    s.kind, s.status, s.detail = "syslog", main.RED, "an alert"
    asyncio.run(m.on_service_change(h, s, main.GREEN, main.RED))
    assert len(still(m)) == 1
    s.status = main.GREEN
    asyncio.run(m.on_service_change(h, s, main.RED, main.GREEN))
    assert still(m) == []


def test_over_by_state_paused_muted_deleted_or_no_longer_red(tmp_path, monkeypatch):
    m, _ = _m(tmp_path, monkeypatch)
    h, pc = m.hosts["srv"], m.hosts["pc"]
    s = h.services[0]
    tag_s = f"ping_monitor_{main.svc_key(h, s)}"
    s.status = main.RED
    for t in (tag_s, tag_s + "__vpn_office", "ping_monitor_pc", "ping_monitor_gone", "ping_monitor_pc__note3"):
        m.note_red("red", t)
    pc.status = main.RED
    assert len(still(m)) == 4                         # a deleted device's is over at once
    s.status = main.AMBER                             # red to amber: no longer red
    assert len(still(m)) == 2
    pc.no_alerts = True                               # set never to alert
    assert still(m) == []
    m.note_red("red", "ping_monitor_pc")
    pc.no_alerts, pc.status = False, main.UNKNOWN     # just started: not taken as over
    assert len(still(m)) == 1
    pc.off_schedule = True
    assert still(m) == []
    m.note_red("red", "ping_monitor_pc")
    pc.off_schedule, pc.maint_until = False, time.time() + 600
    assert still(m) == []


def test_a_backup_failure_ends_at_the_next_good_run_not_overnight(tmp_path, monkeypatch):
    m, _ = _m(tmp_path, monkeypatch)
    h = m.hosts["srv"]
    tag = f"ping_monitor_srv__backup_{main.slugify('File servers')}"
    m.note_red("red", tag)
    h.off_schedule = True                             # a backup server that's only on overnight
    assert len(still(m)) == 1
    good = {"checks": {"backups": {"jobs": [{"id": "j1", "name": "File servers", "type": "Backup", "result": "Success",
                                              "finished": time.time() - 600, "last_success": time.time() - 600}]}}}
    monkeypatch.setattr(main.agentlib, "backup_job_state", lambda j, now: (main.agentlib.OK, ""))
    asyncio.run(m._backup_alerts(h, good))
    assert still(m) == []


def test_a_device_set_never_to_alert_still_ends_its_red(tmp_path, monkeypatch):
    m, _ = _m(tmp_path, monkeypatch)
    m.note_red("red", "ping_monitor_pc")
    m.hosts["pc"].no_alerts = True
    asyncio.run(m.notify("🟢 PC01 is back up", "x", "ping_monitor_pc"))
    assert m.agent_settings["red_log"][0].get("cleared")


def _compromise(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "IOC_DIR", tmp_path / "ioc")
    m, _ = _m(tmp_path, monkeypatch)
    m.ioc = C.Store(tmp_path / "ioc")
    h = m.hosts["srv"]
    h.agent_id, h.agent_seen = "a1", time.time()
    h.agent_report = {"hostname": "SRV01", "os_family": "windows", "os": "Microsoft Windows Server 2022 Standard", "checks": {}}
    m.agents = SimpleNamespace(agents={"a1": {"id": "a1", "host_key": "srv", "os_family": "windows", "agent_version": "1.0.95"}}, pending={})
    m.ioc.update("a1", listing(), "h1", now=1000)
    return m, h


def _new(m, names, n):
    items = listing()["items"] + [{"k": "service", "n": x, "c": rf"C:\ProgramData\{x}\{x}.exe", "x": "Auto as LocalSystem", "s": ""} for x in names]
    return m.ioc.update("a1", listing(items=items), f"h{n}", now=time.time())


def test_an_acknowledged_compromise_check_alerts_again_on_something_new(tmp_path, monkeypatch):
    m, h = _compromise(tmp_path, monkeypatch)
    _new(m, ["SvcOne"], 2)

    def sv():
        asyncio.run(m.reevaluate(h))
        return next(s for s in h.agent_checks if s.key == "agent_compromise")
    assert sv().status == main.AMBER
    asyncio.run(m.acknowledge_check(h, "compromise", "admin"))
    assert sv().acked and sv().status == main.GREEN
    v = m.compromise_view(h)                          # still listed, shown as acknowledged, until marked Expected
    assert [f.get("acked") for f in v["findings"]] == [True] and v["acked"]["by"] == "admin"
    _new(m, ["SvcOne", "SvcTwo"], 3)                  # something else turns up: alerts again
    s = sv()
    assert not s.acked and s.status == main.AMBER
    assert "compromise" not in m.agent_settings["hosts"]["srv"]["check_acks"]
    assert not any(f.get("acked") for f in m.compromise_view(h)["findings"])
    # Marking one Expected leaves fewer: an acknowledgement still stands
    asyncio.run(m.acknowledge_check(h, "compromise", "admin"))
    asyncio.run(m.compromise_expect(h, [m.compromise_view(h)["findings"][0]["key"]], False, "admin"))
    assert sv().acked
    # One made before it remembered what it covered goes, so it's made again knowing
    m.agent_settings["hosts"]["srv"]["check_acks"]["compromise"].pop("ids")
    assert not sv().acked


def test_acknowledging_a_red_check_ends_its_red_alert(tmp_path, monkeypatch):
    m, h = _compromise(tmp_path, monkeypatch)
    m.ioc.update("a1", listing(wdigest=1), "h2", now=time.time())   # red at once
    asyncio.run(m.reevaluate(h))
    s = next(s for s in h.agent_checks if s.key == "agent_compromise")
    assert s.status == main.RED
    m.note_red("red", f"ping_monitor_{main.svc_key(h, s)}")
    asyncio.run(m.acknowledge_check(h, "compromise", "admin"))
    asyncio.run(m.reevaluate(h))
    assert still(m) == []
