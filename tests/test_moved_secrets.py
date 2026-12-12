"""Security review R3 (1.132): a device's iLO password and SNMP community were entered for its address. Given a new
address, the Edit form asks for them again rather than Rollcall sending them there. Made-up names only."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_update_signing_e2e import HAVE_ADDON_DEPS, Addon, UI, call  # noqa: E402

pytestmark = pytest.mark.skipif(not HAVE_ADDON_DEPS, reason="needs the add-on's packages")


def test_a_new_address_needs_the_passwords_again(tmp_path):
    a = Addon(tmp_path / "a").start()
    try:
        st, body = call(a.ui + "/api/hosts", {"name": "SRV01", "host": "192.168.1.20", "checks": ["ilo:device", "snmp:device"],
                                              "ilo_user": "admin", "ilo_pass": "made-up-pw", "snmp_community": "made-up-comm"}, UI, "POST")
        assert st == 201, body
        key = json.loads(body)["added"]
        base = {"name": "SRV01", "checks": ["ilo:device", "snmp:device"], "ilo_user": "admin"}
        st, _ = call(a.ui + f"/api/hosts/{key}", dict(base, host="192.168.1.20"), UI, "PUT")
        assert st == 200                                              # same address: blank keeps them
        st, body = call(a.ui + f"/api/hosts/{key}", dict(base, host="192.168.1.99"), UI, "PUT")
        assert st == 400 and b"iLO password" in body and b"SNMP community" in body, body
        st, _ = call(a.ui + f"/api/hosts/{key}", dict(base, host="192.168.1.99", ilo_pass="new-made-up", snmp_community="new-comm"), UI, "PUT")
        assert st == 200
        # Not in use: dropped rather than kept for the new address
        st, _ = call(a.ui + f"/api/hosts/{key}", {"name": "SRV01", "host": "192.168.1.98", "checks": [], "ilo_user": ""}, UI, "PUT")
        assert st == 200
    finally:
        a.stop()
