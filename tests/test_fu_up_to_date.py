"""Nothing to upgrade to (owner, 29 Dec, a 26H2 PC: "this should not be an option to even execute if the machine is
already up to date OS wise"): Rollcall refuses the feature update actions, and the page doesn't offer them."""
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agents as agentlib  # noqa: E402

T = [{"name": "GE24H2", "verdict": "Green"}, {"name": "GE25H2", "verdict": "Green"}, {"name": "GE26H2", "verdict": "Green"}, {"name": "UNV"}]
FU = {"version": "26H2", "build": 26300, "ubr": 9711, "edition": "Professional", "targets": T}


def test_up_to_date():
    assert agentlib.fu_up_to_date(FU) == "Windows 11 26H2 is the newest version Windows knows of for this PC"
    assert agentlib.fu_up_to_date({**FU, "version": "25H2", "build": 26200, "ubr": 1}) == ""   # 26H2 is newer
    assert agentlib.fu_up_to_date({**FU, "targets": []}) == ""                                 # not assessed yet
    assert agentlib.fu_up_to_date({**FU, "version": "22H2", "build": 19045}) == ""             # Windows 10
    assert agentlib.fu_up_to_date({**FU, "version": "24H2", "build": 26100, "ubr": 9600, "targets": T[:1]}) == ""   # an eKB
    assert not agentlib.fu_disc_newer({**FU, "disc": {"version": "10.0.26100.1", "drive": "D:"}})
    assert agentlib.fu_disc_newer({**FU, "disc": {"version": "10.0.26400.1", "drive": "D:"}})


def test_refused_and_not_offered(tmp_path):
    from test_update_signing_e2e import Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": "PC01", "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
        addon.approve_all()
        call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "os": "Microsoft Windows 11 Pro", "os_build": "10.0.26300.9711",
                                                 "agent_version": "2.1.33", "checks": {"featureupd": FU}}, {"Authorization": "Bearer " + tok})
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        pc = next(h for h in addon.api("/api/status")["hosts"] if h["name"] == "PC01")
        assert pc["agent"]["fu_latest"] == "Windows 11 26H2 is the newest version Windows knows of for this PC"
        from test_update_signing_e2e import UI
        for act in ("fu_install", "fu_disc"):
            st, raw = call(addon.ui + "/api/actions", {"key": pc["key"], "action": act, "mode": "now", "hours": 1}, UI, "POST")
            assert st == 400 and b"nothing to upgrade to: Windows 11 26H2 is the newest version" in raw, raw
    finally:
        addon.stop()


def test_page():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert "Nothing to upgrade to: ${esc(latest)}." in page and "(d.agent || {}).fu_latest" in page
    assert "fuV(t.name) > fuCur" in page
