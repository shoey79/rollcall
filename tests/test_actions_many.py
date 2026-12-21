"""Actions on many devices at once (owner, 11 Dec: "Update Chrome on these 12"): one request, each device still sent its
own action signed for it alone; devices that can't are listed as skipped; a progress page counts how far they got, and
what hasn't started can be withdrawn in one go. Made-up names only."""
import json
import secrets
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402


def test_a_batch_in_the_store(tmp_path):
    s = A.Actions(tmp_path / "actions.json")
    s.add("pc02", "chrome_update", "later", 0, 24, "admin")                        # already on its way to PC02
    b = s.add_many(["pc01", "pc02", "pc03", "srv01"], "chrome_update", "later", 0, 24, "admin", {"srv01": "not Windows"}, "Tab: Workstations")
    assert len(b["ids"]) == 2 and {x["key"] for x in b["skipped"]} == {"pc02", "srv01"}
    assert s.batch_counts(b)["sent"] == 2 and all(a.get("batch") == b["id"] for a in s.batch_items(b))
    first = s.batch_items(b)[0]
    s.record(first["key"], [{"id": first["id"], "state": "running"}])
    assert s.cancel_batch(b["id"]) == 1                                            # the one not started
    c = s.batch_counts(b)
    assert c["running"] == 1 and c["cancelled"] == 1
    # Kept across a restart
    again = A.Actions(tmp_path / "actions.json")
    assert again.batch(b["id"])["source"] == "Tab: Workstations" and len(again.batch_items(again.batch(b["id"]))) == 2
    # The same rules as one at a time
    for bad in (dict(action="format_disk", mode="now"), dict(action="restart", mode="now")):
        try:
            s.add_many(["pc09"], bad["action"], bad["mode"], 0, 24, "admin", {})
            raise AssertionError(bad)
        except ValueError:
            pass
    try:
        s.add_many([f"pc{i}" for i in range(A.BATCH_MAX + 1)], "defender_scan", "now", 0, 24, "admin", {})
        raise AssertionError("too many")
    except ValueError:
        pass


def test_many_devices_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        toks = {}
        for name, fam, ver in (("PC01", "windows", "2.0.0"), ("PC02", "windows", "2.0.0"), ("PC03", "windows", "1.0.80"), ("WEB01", "linux", "1.0.33")):
            tok = secrets.token_hex(32)
            call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": name, "os": fam, "os_family": fam, "ips": ["127.0.0.1"]})
            toks[name] = tok
        addon.approve_all()
        for name, tok in toks.items():
            fam = "linux" if name == "WEB01" else "windows"
            ver = {"PC03": "1.0.80", "WEB01": "1.0.33"}.get(name, "2.0.0")
            call(addon.agent_url + "/agent/report", {"hostname": name, "os_family": fam, "agent_version": ver, "checks": {}}, {"Authorization": "Bearer " + tok})
        dev = addon.api("/api/actions/devices")
        by = {d["name"]: d for d in dev["devices"]}
        assert by["PC01"]["why"] == "" and "2.0.0" in by["PC03"]["why"] and "2.0.0" in by["WEB01"]["why"], by   # Agent 2.0: one rule
        keys = [d["key"] for d in dev["devices"]]
        st, raw = call(addon.ui + "/api/actions/many", {"keys": keys, "action": "defender_update", "mode": "now"}, UI, "POST")
        assert st == 400 and b"turned off" in raw                                     # off unless turned on
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        r = addon.api("/api/actions/many", {"keys": keys, "action": "defender_update", "mode": "now", "hours": 4, "source": "Search: PC"}, "POST")
        b = r["batch"]
        assert b["devices"] == 2 and {x["name"] for x in b["skipped"]} == {"PC03", "WEB01"} and b["counts"]["sent"] == 2, b
        # Each device's reply carries only its own action, signed for it
        st, raw = call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "agent_version": "2.0.0", "checks": {}},
                       {"Authorization": "Bearer " + toks["PC01"]})
        mine = json.loads(raw).get("actions") or []
        assert len(mine) == 1 and mine[0]["action"] == "defender_update" and mine[0]["sig"]
        pc01 = next(x for x in b["items"] if x["name"] == "PC01")
        assert mine[0]["id"] == pc01["id"]
        # PC01 says it's done: the progress page counts it; the rest are withdrawn together
        call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "agent_version": "2.0.0", "checks": {},
                                                 "actions_done": [{"id": pc01["id"], "state": "done", "detail": "Definitions updated"}]},
             {"Authorization": "Bearer " + toks["PC01"]})
        p = addon.api(f"/api/actions/batches/{b['id']}")
        assert p["counts"]["done"] == 1 and p["counts"]["sent"] == 1, p["counts"]
        c = addon.api(f"/api/actions/batches/{b['id']}/cancel", {}, "POST")
        assert c["withdrawn"] == 1 and c["batch"]["counts"]["cancelled"] == 1
        assert addon.api("/api/actions/batches")["batches"][0]["id"] == b["id"]
        assert "asked 2 devices to: Update Defender definitions (now); 2 skipped" in (tmp_path / "addon" / "addon.log").read_text()
    finally:
        addon.stop()
