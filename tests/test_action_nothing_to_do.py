"""Actions with nothing to do are greyed out (owner, 28 Dec: "when an action has been performed and worked, the button
should not be clickable... or for WoL if it's a virtual, either not display or state not available"): read from how the
device is now, so the button comes back if the setting changes again. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_action_nothing_to_do.py
"""
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))


def _nic(wol, armed=True, virtual=False):
    return {"name": "Ethernet", "status": "up", "virtual": virtual, "wol": wol, "wake_armed": armed}


def test_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": "PC01", "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
        addon.approve_all()

        def report(checks, virtual=False):
            call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "agent_version": "2.1.28", "virtual": virtual, "checks": checks},
                 {"Authorization": "Bearer " + tok})
            k = addon.api("/api/actions/devices")["devices"][0]["key"]
            return {x["action"]: x for x in addon.api(f"/api/actions?key={k}")["list"]}

        weak = {"os": "windows", "build": 26100, "protocols": [{"name": "TLS 1.0", "on": True}], "suites": []}
        got = report({"nics": {"adapters": [_nic("off")]}, "tls": weak})
        assert got["wol_on"]["done"] == "" and got["tls_harden"]["done"] == "" and got["tls_undo"]["done"] == "nothing to undo"
        # Already set some other way (owner, 29 Dec: by Group Policy): nothing old or weak on, so nothing to do
        tls = {"os": "windows", "build": 26100, "protocols": [{"name": "TLS 1.0", "on": False}], "suites": []}
        got = report({"tls": tls})
        assert got["tls_harden"]["done"] == "nothing old or weak is turned on" and got["tls_undo"]["done"] == "nothing to undo"
        got = report({"nics": {"adapters": [_nic("on"), _nic("off", virtual=True)]}, "tls": {**tls, "hardened": True, "restart_pending": True}})
        assert got["wol_on"]["done"] == "already on" and got["tls_harden"]["done"] == "already done: restart to finish" and got["tls_undo"]["done"] == ""
        got = report({"nics": {"adapters": [_nic("on", armed=False)]}})
        assert got["wol_on"]["done"] == ""                                     # Windows not yet allowed to wake it
        got = report({"nics": {"adapters": [_nic("unsupported")]}})
        assert got["wol_on"]["done"] == "its network card can't wake it"
        got = report({"nics": {"adapters": [_nic("off")]}}, virtual=True)
        assert "wol_on" not in got                                             # a virtual machine's host starts it
    finally:
        addon.stop()


def test_page_greys_them_out():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'busy.has(n) || byName[n].done ? " disabled"' in page
    assert "if (actPick && byName[actPick] && byName[actPick].done) actPick = null;" in page
