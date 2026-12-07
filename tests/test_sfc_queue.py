"""Scheduled system file checks take turns (sfcqueue.py; Windows agent 1.0.74 on): VMs on one Hyper-V host, and
the host itself, one at a time; anything else spread by a steady offset. Made-up names only."""
import datetime as dt
import json
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import sfcqueue as Q  # noqa: E402


def iso(ts):
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_slot_is_the_latest_weekly_time():
    # Wednesday 10 Dec 2025, 14:00 local
    now = dt.datetime(2025, 12, 10, 14, 0).timestamp()
    assert dt.datetime.fromtimestamp(Q.slot(now, 0, 3)) == dt.datetime(2025, 12, 7, 3, 0)    # Sunday 03:00 before it
    assert dt.datetime.fromtimestamp(Q.slot(now, 3, 3)) == dt.datetime(2025, 12, 10, 3, 0)   # today 03:00
    assert dt.datetime.fromtimestamp(Q.slot(now, 3, 15)) == dt.datetime(2025, 12, 3, 15, 0)  # today 15:00 is still to come


def test_one_at_a_time_per_host_and_spread_for_the_rest():
    start = 1_000_000.0
    vm = lambda k, **x: {"key": k, "name": k, "group": "HV01", "reachable": True, "started": None, "state": None, "go": 0, **x}
    devs = [vm("VM02"), vm("VM01"), vm("HV01"),
            {"key": "PC01", "name": "PC01", "group": None, "reachable": True, "started": None, "go": 0}]
    assert Q.plan(devs, start, start - 1, 0) == []                                # not yet
    first = Q.plan(devs, start, start + 5, 0)
    assert first == ["PC01", "HV01"]                                              # spread 0: straight away; HV01's group: one, by name
    # HV01 has its go but hasn't started: nobody else in the group yet
    devs[2]["go"] = start + 5
    devs[3]["go"] = start + 5
    assert Q.plan(devs, start, start + 120, 0) == []
    # It started, and is running: still nobody
    devs[2].update(started=iso(start + 130), state="running")
    assert Q.plan(devs, start, start + 600, 0) == []
    # Finished: the next one (VM01)
    devs[2]["state"] = "ok"
    assert Q.plan(devs, start, start + 900, 0) == ["VM01"]
    # VM01 never picks it up (off): after PICKUP, the next one; VM01 goes to the back
    devs[1]["go"] = start + 900
    assert Q.plan(devs, start, start + 900 + Q.PICKUP - 1, 0) == []
    assert Q.plan(devs, start, start + 900 + Q.PICKUP + 1, 0) == ["VM02"]
    # A check that hangs: after LIMIT, the next one
    devs[0].update(go=start + 3000, started=iso(start + 3010), state="running")
    assert Q.plan(devs, start, start + 3000 + Q.LIMIT - 1, 0) == []
    assert Q.plan(devs, start, start + 3000 + Q.LIMIT + 1, 0) == ["VM01"]
    # Unreachable devices wait; done ones don't run twice
    assert Q.plan([vm("VM09", reachable=False)], start, start + 10, 0) == []
    assert Q.plan([vm("VM09", started=iso(start + 1), state="ok")], start, start + 10, 0) == []


def test_steady_spread():
    start = 1_000_000.0
    off = Q.offset("pc01", 7200)
    assert 0 <= off < 7200 and off == Q.offset("pc01", 7200)                         # the same every week
    d = [{"key": "pc01", "name": "PC01", "group": None, "reachable": True, "started": None, "go": 0}]
    assert Q.plan(d, start, start + off - 1, 7200) == [] and Q.plan(d, start, start + off + 1, 7200) == ["pc01"]


def test_the_addon_takes_turns(tmp_path):
    """The real add-on, with made-up agents: a Hyper-V host and two VMs on it take turns; a desktop goes at once."""
    from test_update_signing_e2e import UI, Addon, call
    addon = Addon(tmp_path / "addon").start(extra_env={"PM_SFC_EVERY": "2"})
    try:
        today = (dt.datetime.now().weekday() + 1) % 7
        days = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]
        st, body = call(addon.ui + "/api/settings", {"values": {"agent_sfc": "all", "agent_sfc_day": days[today],
                                                                "agent_sfc_hour": 0, "agent_sfc_spread": 0}}, UI)
        assert st == 200, body
        key = addon.enrol_key("windows", addon.agent_url)
        agents = {}
        for name, extra in (("HV01", {"hyperv": [{"name": "VM01", "state": "Running"}, {"name": "VM02", "state": "Running"}]}),
                            ("VM01", {}), ("VM02", {}), ("PC01", {})):
            tok = secrets.token_hex(32)
            base = {"hostname": name, "os": "Microsoft Windows Server 2022 Standard", "os_family": "windows", "os_build": "10.0.20348.100",
                    "ips": [f"192.168.1.{40 + len(agents)}"]}
            call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, **base})
            agents[name] = (tok, base, extra)
        addon.approve_all()

        last = {}

        def report(name, sfc=None):
            tok, base, extra = agents[name]
            checks = dict(extra)
            if sfc:
                last[name] = sfc
            if last.get(name):
                checks["sfc"] = last[name]
            st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.74", "checks": checks},
                           {"Authorization": "Bearer " + tok})
            assert st == 200, raw
            return json.loads(raw)["sfc"]

        for n in agents:
            assert report(n)["queued"] is True
        gone = {}

        def gos():
            for n in agents:
                g = report(n)["go"]
                if g:
                    gone[n] = g
            return gone

        end = time.time() + 30
        while time.time() < end and not ({"PC01"} < set(gos())):
            time.sleep(1)
        assert set(gone) == {"PC01", "HV01"}, gone                     # the desktop straight away; HV01 first of its group
        time.sleep(5)
        assert set(gos()) == {"PC01", "HV01"}                          # not picked up yet: the VMs wait
        now = iso(time.time())
        report("HV01", {"state": "running", "started": now, "trigger": "schedule"})
        time.sleep(5)
        assert set(gos()) == {"PC01", "HV01"}                          # running: still waiting
        report("HV01", {"state": "ok", "started": now, "finished": iso(time.time()), "trigger": "schedule"})
        end = time.time() + 30
        while time.time() < end and "VM01" not in gos():
            time.sleep(1)
        assert set(gone) == {"PC01", "HV01", "VM01"}, gone             # finished: VM01's turn, VM02 still waits
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "HV01: its turn for the weekly system file check (one at a time on HV01)" in log
        assert "VM01: its turn for the weekly system file check (one at a time on HV01)" in log
    finally:
        addon.stop()
