"""A feature update restarts the PC several times over an hour or two (1.147): once an action has started Windows setup,
the device is paused (held through restarts, 4 hours at most) and resumed as soon as it reports a new build.
Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_feature_update_pause.py
"""
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))


def test_which_actions_start_setup():
    import main
    assert main.fu_setup_started({"action": "fu_disc", "detail": "Windows setup 10.0.26100.1 started from the disc in D:"})
    assert main.fu_setup_started({"action": "fu_iso", "detail": "Windows setup started from the ISO"})
    assert main.fu_setup_started({"action": "fu_install", "detail": "Started the Windows 11 Installation Assistant (signed by Microsoft)."})
    assert not main.fu_setup_started({"action": "fu_install", "detail": "KB5054156 installed; it finishes at the next restart"})
    assert not main.fu_setup_started({"action": "restart", "detail": "Restarting"})


def test_paused_through_setup_and_resumed_on_the_new_build(tmp_path):
    from test_update_signing_e2e import Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": "PC01", "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        rep = {"hostname": "PC01", "os_family": "windows", "agent_version": "2.1.30", "os_build": "19044.5131", "checks": {}}
        call(addon.agent_url + "/agent/report", rep, auth)
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        dev = {d["name"]: d["key"] for d in addon.api("/api/actions/devices")["devices"]}["PC01"]
        addon.api("/api/actions", {"key": dev, "action": "fu_disc", "mode": "now"}, "POST")
        st, raw = call(addon.agent_url + "/agent/report", rep, auth)
        mine = json.loads(raw)["actions"]
        assert mine[0]["action"] == "fu_disc"
        call(addon.agent_url + "/agent/report", {**rep, "actions_done": [{"id": mine[0]["id"], "state": "done",
             "detail": "Windows setup 10.0.26100.1 started from the disc in D:, as an upgrade that keeps apps and files."}]}, auth)
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "PC01: paused for maintenance for 240 min (until resumed)" in log
        call(addon.agent_url + "/agent/report", rep, auth)                                   # setup's first phase: same build
        assert "feature update finished" not in (tmp_path / "addon" / "addon.log").read_text()
        call(addon.agent_url + "/agent/report", {**rep, "os_build": "26100.1742"}, auth)    # back on the new version
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "PC01: feature update finished (build 26100.1742), resuming alerts" in log
        assert "PC01: maintenance ended manually by Rollcall" in log
    finally:
        addon.stop()
