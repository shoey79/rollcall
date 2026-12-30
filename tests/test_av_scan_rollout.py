"""A new Windows agent is scanned with Microsoft Defender on a chosen device before the staged rollout starts.
Clean: it goes out as usual. A threat: nobody gets it and admins are told. Can't scan or no answer: the
backup device, then out as usual, saying it wasn't scanned.

Run from the repository root:  python3 -m pytest tests/test_av_scan_rollout.py
"""
import asyncio
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402
import actions as actlib  # noqa: E402

M = main.Monitor
NEW = "9.9.9"
AGENT_PS1 = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")


class Actions:
    def __init__(self):
        self.items = []

    def add(self, key, action, arg, a, b, who, now):
        x = {"id": f"x{len(self.items) + 1}", "key": key, "action": action, "state": "queued", "detail": ""}
        self.items.append(x)
        return x

    def cancel(self, aid, now):
        for x in self.items:
            if x["id"] == aid:
                x["state"] = "cancelled"


def fake_monitor(devices=("h1", "h2"), versions=("2.1.38", "2.1.38")):
    hosts, agents = {}, {}
    for i, v in enumerate(versions, 1):
        hosts[f"h{i}"] = types.SimpleNamespace(key=f"h{i}", name=f"PC0{i}", agent_id=f"a{i}", removed=False,
                                               agent_report={"os_family": "windows", "agent_version": v})
        agents[f"a{i}"] = {"id": f"a{i}", "hostname": f"PC0{i}", "state": "approved", "os_family": "windows", "version": v,
                           "agent_version": v, "workstation": True}
    m = types.SimpleNamespace(agent_settings={"auto_update": {"windows": True}, "av_scan": {"devices": list(devices)}},
                              hosts=hosts, agents=types.SimpleNamespace(agents=agents), actions=Actions(), notes=[],
                              ROLLOUT_WAIT=M.ROLLOUT_WAIT, ROLLOUT_REPICK=M.ROLLOUT_REPICK, AV_SCAN_WAIT=M.AV_SCAN_WAIT)
    m._save_agent_settings = lambda: None
    m._rollout_has_servers = lambda os_name: False

    async def notify(title, msg, nid, cat=None):
        m.notes.append((title, msg))
    m.notify = notify
    for name in ("rollout", "_rollout_allows", "rollout_seen", "rollout_sent", "av_scan_devices", "av_scan_tick", "av_scan_result"):
        setattr(m, name, types.MethodType(getattr(M, name), m))
    m._rollout_failed = lambda os_name, r, *a: r.update(state="failed")
    return m


def offer(m, i):
    a = m.agents.agents[f"a{i}"]
    return m._rollout_allows("windows", NEW, a, {"os_family": "windows", "agent_version": "1.0.0", "workstation": True})


def answer(m, state, detail):
    a = m.actions.items[-1]
    a.update(state=state, detail=detail)
    asyncio.run(m.av_scan_result(m.agents.agents["a1"], a))


def test_held_back_until_clean(monkeypatch):
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    m = fake_monitor()
    assert offer(m, 1) is False                                  # scanning: nobody yet
    r = m.agent_settings["rollout"]["windows"]
    assert r["state"] == "scanning"
    m.av_scan_tick("windows", r, 1000.0)
    assert [x["action"] for x in m.actions.items] == ["av_scan"] and r["scan_on"] == "PC01"
    m.av_scan_tick("windows", r, 1060.0)                         # still waiting: no second ask
    assert len(m.actions.items) == 1
    answer(m, "done", "Clean: Microsoft Defender found nothing in the new agent")
    assert r["state"] == "waiting" and r["scan"].startswith("PC01: Clean")
    assert offer(m, 2) is True                                   # the staged rollout as usual


def test_threat_stops_it_and_tells_admins(monkeypatch):
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    m = fake_monitor()
    offer(m, 1)
    r = m.agent_settings["rollout"]["windows"]
    m.av_scan_tick("windows", r, 1000.0)
    answer(m, "failed", "Threat: Microsoft Defender found Trojan:PowerShell/Example")
    assert r["state"] == "failed" and "PC01" in r["why"]
    assert m.notes and "Defender" in m.notes[0][0]
    assert offer(m, 2) is False


def test_backup_then_not_scanned(monkeypatch):
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    monkeypatch.setattr(main.time, "time", lambda: 1000.0)
    m = fake_monitor()
    offer(m, 1)
    r = m.agent_settings["rollout"]["windows"]
    m.av_scan_tick("windows", r, 1000.0)
    answer(m, "failed", "Can't scan: Microsoft Defender isn't this device's antivirus")
    assert len(m.actions.items) == 2 and r["scan_on"] == "PC02"   # the backup
    m.av_scan_tick("windows", r, 1000.0 + M.AV_SCAN_WAIT + 1)     # no answer in time
    assert m.actions.items[-1]["state"] == "cancelled"
    assert r["state"] == "waiting" and r["scan"].startswith("Not scanned")
    assert offer(m, 2) is True


def test_old_agent_skipped(monkeypatch):
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    m = fake_monitor(versions=("2.1.30", "2.1.38"))
    offer(m, 1)
    r = m.agent_settings["rollout"]["windows"]
    m.av_scan_tick("windows", r, 1000.0)
    assert r["scan_on"] == "PC02" and "PC01" in r["scan_why"][0]


def test_no_devices_no_scan(monkeypatch):
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    m = fake_monitor(devices=())
    assert offer(m, 1) is True
    assert m.agent_settings["rollout"]["windows"]["state"] != "scanning"


def test_action_is_rollcall_only():
    assert "av_scan" in actlib.SELF_ONLY and actlib.ACTION_MIN["av_scan"] == "2.1.38"
    assert "av_scan" in actlib.OS_ACTIONS["windows"]


def test_agent_scans_and_always_removes():
    body = AGENT_PS1.split("function Invoke-ActAvScan", 1)[1].split("\nfunction ", 1)[0]
    assert "/agent/av-candidate" in body and "-DisableRemediation" in body
    assert "finally" in body and "Remove-Item" in body
    assert "'av_scan' { Invoke-ActAvScan" in AGENT_PS1


def test_held_when_it_must_be_scanned(monkeypatch):
    """(review R149-01) set as a gate: neither device able to scan it holds the update, and admins are told; Scan again
    asks the devices again, and only an admin's Send it anyway lets it go unscanned."""
    monkeypatch.setattr(main, "_script_version", lambda: NEW, raising=False)
    monkeypatch.setattr(main.time, "time", lambda: 1000.0)
    m = fake_monitor()
    m.agent_settings["av_scan"]["must"] = True

    async def go():
        offer(m, 1)
        r = m.agent_settings["rollout"]["windows"]
        m.av_scan_tick("windows", r, 1000.0)
        answer_async = m.actions.items[-1]
        answer_async.update(state="failed", detail="Can't scan: Microsoft Defender isn't this device's antivirus")
        await m.av_scan_result(m.agents.agents["a1"], answer_async)
        m.av_scan_tick("windows", r, 1000.0 + M.AV_SCAN_WAIT + 1)
        await asyncio.sleep(0)
        return r
    r = asyncio.run(go())
    assert r["state"] == "held" and r["scan"].startswith("Not scanned")
    assert offer(m, 2) is False and offer(m, 1) is False               # nobody gets it
    assert m.notes and "held" in m.notes[-1][0]
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'elif r.get("state") == "held":' in src and 'r.update(state="scanning", scan_tried=[]' in src
