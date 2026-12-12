"""Other addresses as either/or (#23, thanks to tomvining): a laptop or phone on the network over Wi-Fi, or on a VPN range
when it's away. With "Up if any address answers" it's up while any of its addresses replies, says which, and its checks
go there; without it, the main address decides, as before. Made-up addresses: the main one (TEST-NET) never answers."""
import json
import socket
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))


def test_up_on_any_address(tmp_path):
    from test_update_signing_e2e import Addon, call, UI
    lsn = socket.socket()
    lsn.bind(("127.0.0.1", 0))
    lsn.listen(5)
    port = lsn.getsockname()[1]
    addon = Addon(tmp_path / "addon").start()
    try:
        def host(name):
            st, raw = call(addon.ui + "/api/status", None, UI)
            return next(h for h in json.loads(raw)["hosts"] if h["name"] == name)

        def settle(name, want, secs=40):
            end = time.time() + secs
            while time.time() < end:
                call(addon.ui + f"/api/check/{host(name)['key']}", {}, UI)
                time.sleep(3)
                h = host(name)
                if h["status"] == want:
                    return h
            return host(name)

        checks = ["VPN=ping:127.0.0.1", f"tcp:{port}"]
        st, raw = call(addon.ui + "/api/hosts", {"name": "LAPTOP01", "host": "192.0.2.250", "checks": checks, "any_addr": True}, UI, "POST")
        assert st in (200, 201), raw
        call(addon.ui + "/api/hosts", {"name": "LAPTOP02", "host": "192.0.2.251", "checks": checks}, UI, "POST")
        h = settle("LAPTOP01", "green")
        assert h["status"] == "green" and h["any_addr"] and h["via_addr"].startswith("VPN"), h
        # Its port check went to the address that answered
        tcp = next(s for s in h["services"] if str(port) in json.dumps(s) and "VPN" not in str(s.get("label")))
        assert tcp["status"] == "green", h["services"]
        # Without the option: the main address decides, as before
        assert settle("LAPTOP02", "red")["status"] in ("red", "amber")
        # Nothing answering at all: red
        lsn.close()
        st, raw = call(addon.ui + f"/api/hosts/{host('LAPTOP01')['key']}", {"name": "LAPTOP01", "host": "192.0.2.250", "checks": ["VPN=ping:192.0.2.252"], "any_addr": True}, UI, "PUT")
        assert st == 200, raw
        h = settle("LAPTOP01", "red", 60)
        assert h["status"] in ("red", "amber") and not h["via_addr"], h
    finally:
        addon.stop()
