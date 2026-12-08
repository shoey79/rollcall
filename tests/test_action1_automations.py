"""Action1 automations (owner's request, 7 Dec): scheduled automations and their runs, read from Action1's API, shown on
the devices they cover; a device that stops answering during one that may restart it is held as for a backup. The
shapes follow a real, redacted sample; every name, ID and address here is made up."""
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import action1 as a1  # noqa: E402
from test_action1 import BASE, FakeA1, Resp  # noqa: E402

t = lambda ts: time.strftime("%Y-%m-%d_%H-%M-%S", time.gmtime(ts))  # noqa: E731   Action1's own time format


def schedules(now):
    return {"type": "ResultPage", "items": [
        {"id": "Patch_All_1700000000001", "type": "AutomationSchedule", "name": "Patch everything",
         "settings": "ENABLED EVERY:360 AT:06-24-00 DATE:2026-05-18", "endpoints": [{"id": "ALL", "type": "EndpointGroup"}],
         "actions": [{"template_id": "run_script", "params": {"display_summary": "Turn off Windows Update"}},
                     {"template_id": "deploy_update", "params": {"scope": "All", "display_summary": "All", "reboot_options": {"auto_reboot": "no"}}}],
         "last_run": t(now - 3600), "next_run": t(now + 5 * 3600), "settings_timezone": "UTC"},
        {"id": "Reboot_Servers_1700000000002", "type": "AutomationSchedule", "name": "Sunday restarts",
         "settings": "ENABLED WEEKLY:Sun AT:03-00-00", "endpoints": [{"id": "Servers_1700000000003", "type": "EndpointGroup"}],
         "actions": [{"template_id": "deploy_update", "params": {"reboot_options": {"auto_reboot": "yes"}}}],
         "last_run": t(now - 600), "next_run": t(now + 7 * 86400 - 600), "settings_timezone": "UTC"},
        {"id": "Docker_1700000000004", "type": "AutomationSchedule", "name": "Update Docker",
         "settings": "DISABLED WEEKLY:Sun,Tue,Wed,Mon,Thu,Fri,Sat AT:20-00-00", "endpoints": [{"id": "e1", "type": "Endpoint"}],
         "actions": [{"template_id": "run_script", "params": {"display_summary": "Update Docker"}}]}],
        "next_page": ""}


def runs(now):
    sl = BASE + "/automations/schedules/org-a/"
    return {"items": [
        {"id": f"Reboot_Servers_1700000000002_{t(now - 600)}", "start_time": t(now - 600), "end_time": "", "percent_completed": "40",
         "status": "Running", "schedule": sl + "Reboot_Servers_1700000000002", "endpoints": [{"id": "Servers_1700000000003", "type": "EndpointGroup"}]},
        {"id": f"Patch_All_1700000000001_{t(now - 3600)}", "start_time": t(now - 3600), "end_time": t(now - 3400), "percent_completed": "100",
         "status": "Success", "schedule": sl + "Patch_All_1700000000001", "endpoints": [{"id": "ALL", "type": "EndpointGroup"}]},
        {"id": f"Patch_All_1700000000001_{t(now - 25200)}", "start_time": t(now - 25200), "end_time": t(now - 24000), "percent_completed": "100",
         "status": "Failed", "schedule": sl + "Patch_All_1700000000001", "endpoints": [{"id": "ALL", "type": "EndpointGroup"}]}]}


class FakeAuto(FakeA1):
    def get(self, url, headers=None, params=None, **kw):
        if url == BASE + "/automations/schedules/org-a":
            self.asked.append(("GET", url, params, headers))
            return Resp(200, schedules(self.now))
        if url == BASE + "/automations/instances/org-a":
            self.asked.append(("GET", url, params, headers))
            return Resp(200, runs(self.now))
        if url == BASE + "/endpoints/managed/org-a":
            self.asked.append(("GET", url, params, headers))
            return Resp(200, {"items": [
                {"id": "e1", "device_name": "SRV01", "last_seen": t(self.now - 60), "last_boot_time": t(self.now - 86400),
                 "group_membership": [{"id": "Servers_1700000000003", "name": "Servers"}], "reboot_required": "No"},
                {"id": "e2", "device_name": "PC01", "last_seen": t(self.now - 60), "group_membership": []}]})
        return super().get(url, headers=headers, params=params, **kw)


def test_schedules_in_words():
    assert a1.describe("ENABLED EVERY:360 AT:06-24-00 DATE:2026-05-18") == (True, "every 6 hours")
    assert a1.describe("ENABLED WEEKLY:Sun,Tue,Wed,Mon,Thu,Fri,Sat AT:20-00-00") == (True, "daily at 20:00")
    assert a1.describe("ENABLED WEEKLY:Fri,Mon AT:22-30-00") == (True, "Mon, Fri at 22:30")
    assert a1.describe("ENABLED WEEKLY:Mon,Tue,Wed,Thu,Fri AT:07-00-00") == (True, "weekdays at 07:00")
    assert a1.describe("DISABLED EVERY:60") == (False, "every hour")
    assert a1.when("2026-12-08_18-24-00") == a1.when("2026-12-08T18:24:00Z")


def test_read_and_show_automations_per_device():
    now = time.time()
    d = asyncio.run(a1.read(FakeAuto(now), "eu", "id-123", "s3cret", "org-a"))
    assert d["auto_error"] == "" and len(d["schedules"]) == 3 and len(d["runs"]) == 3
    srv = next(e for e in d["endpoints"] if e["name"] == "SRV01")
    pc = next(e for e in d["endpoints"] if e["name"] == "PC01")
    assert srv["groups"] == ["Servers_1700000000003"] and abs(srv["seen"] - (now - 60)) < 2   # its own time format read
    mine = a1.for_endpoint(srv, d["schedules"], d["runs"], now)
    assert [a["name"] for a in mine] == ["Patch everything", "Sunday restarts", "Update Docker"]
    patch, reboot, docker = mine
    assert patch["when"] == "every 6 hours" and not patch["restarts"]
    assert patch["actions"] == ["Run a script: Turn off Windows Update", "Deploy updates: All"]
    assert [r["state"] for r in patch["runs"]] == ["ok", "bad"] and patch["runs"][1]["status"] == "Failed"
    assert reboot["restarts"] and reboot["runs"][0]["state"] == "running" and reboot["when"] == "Sun at 03:00"
    assert docker["on"] is False
    assert [a["name"] for a in a1.for_endpoint(pc, d["schedules"], d["runs"], now)] == ["Patch everything"]   # not in Servers
    # Stopped answering during the restart automation: held; PC01 isn't covered by it; long after: not held
    assert a1.restart_label(srv, d["schedules"], d["runs"], now - 300) == "Sunday restarts"
    assert a1.restart_label(pc, d["schedules"], d["runs"], now - 300) is None
    assert a1.restart_label(srv, d["schedules"], d["runs"], now - 3 * 86400) is None


def test_endpoints_still_read_when_automations_cant_be():
    now = time.time()
    d = asyncio.run(a1.read(FakeA1(now), "eu", "id-123", "s3cret", "org-b"))   # the old fake: no automations (404)
    assert [e["name"] for e in d["endpoints"]] == ["LAPTOP07"] and d["schedules"] == [] and "404" in d["auto_error"]


def test_the_monitor_shows_them_and_holds_a_restart(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    now = time.time()
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "pc01", "name": "PC01", "host": "10.0.1.50", "checks": []}])
    m.opts.update(action1_region="eu", action1_client_id="id-123", action1_client_secret="s3cret", action1_org="org-a")
    from types import SimpleNamespace
    m.agents = SimpleNamespace(agents={}, pending={})
    fake = FakeAuto(now)

    class CS:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return fake

        async def __aexit__(self, *a):
            return False
    monkeypatch.setattr(main, "ClientSession", CS)
    asyncio.run(m.a1_read())
    srv, pc = m.hosts["srv01"], m.hosts["pc01"]
    assert [a["name"] for a in m.a1_automations(srv)] == ["Patch everything", "Sunday restarts", "Update Docker"]
    assert m.a1_restart_label(srv, now - 120) == "Sunday restarts" and m.a1_restart_label(pc, now - 120) is None
    st = m.action1_status()
    assert st["automations"] == 3 and [r["name"] for r in st["failed_runs"]] == ["Patch everything"]
    assert m.details(srv, True)["action1_auto"][1]["restarts"] is True
