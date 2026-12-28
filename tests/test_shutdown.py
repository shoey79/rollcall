"""Shut down (1.147, owner 28 Dec: "unlike restarting, Rollcall will require a code generated in the same way as a stats
reset, to confirm the administrator is performing an action they want"): Rollcall gives the code, for that admin, that
action and those devices, once; and a computer shut down from Rollcall is paused until it's back. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_shutdown.py
"""
import importlib.util
import json
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402


def test_the_action_and_its_code():
    assert A.ACTIONS["shutdown"] == ("Shut down", ("idle", "warn")) and "shutdown" in A.CODE_ACTIONS
    assert "shutdown" in A.OS_ACTIONS["windows"] and "shutdown" in A.OS_ACTIONS["linux"]
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.27"}, "shutdown") == "its agent needs 2.1.28 or later for this"
    assert A.why_not({"os_family": "linux", "agent_version": "2.0.7"}, "shutdown") == "its agent needs 2.0.8 or later for this"
    assert A.why_not({"os_family": "linux", "agent_version": "2.0.8"}, "shutdown") == ""
    assert A.why_not({"os_family": "linux", "agent_version": "2.0.7"}, "restart") == ""      # Windows' numbers don't apply
    c = A.Confirm()
    t, code = c.issue("u1", "shutdown", ["pc02", "pc01"], now=1000)
    assert len(code) == 6 and code.isdigit()
    assert c.take(t, code, "u1", "shutdown", ["pc01", "pc02"], now=1010) == ""
    assert "run out" in c.take(t, code, "u1", "shutdown", ["pc01", "pc02"], now=1011)          # once only
    for kw, msg in ((dict(user="u2"), "something else"), (dict(keys=["pc01"]), "something else"), (dict(code="000000"), "didn't match"),
                    (dict(now=1000 + A.CONFIRM_SECS + 1), "run out")):
        t, code = c.issue("u1", "shutdown", ["pc01", "pc02"], now=1000)
        args = {"user": "u1", "keys": ["pc01", "pc02"], "code": code, "now": 1010, **kw}
        assert msg in c.take(t, args["code"], args["user"], "shutdown", args["keys"], now=args["now"])
        assert "run out" in c.take(t, code, "u1", "shutdown", ["pc01", "pc02"], now=1010)    # a wrong try uses it up too


def test_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        toks = {}
        for name in ("PC01", "PC02"):
            tok = secrets.token_hex(32)
            call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": name, "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
            toks[name] = tok
        addon.approve_all()
        for name, tok in toks.items():
            call(addon.agent_url + "/agent/report", {"hostname": name, "os_family": "windows", "agent_version": "2.1.28", "checks": {}}, {"Authorization": "Bearer " + tok})
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        devs = {d["name"]: d["key"] for d in addon.api("/api/actions/devices")["devices"]}
        one = {"key": devs["PC01"], "action": "shutdown", "mode": "warn", "warn": 5, "hours": 4}
        st, raw = call(addon.ui + "/api/actions", one, UI, "POST")
        assert st == 400 and b"run out" in raw                                                # no code: nothing sent
        c = addon.api("/api/actions/confirm", {"action": "shutdown", "keys": [devs["PC01"]]}, "POST")
        st, raw = call(addon.ui + "/api/actions", {**one, "ticket": c["ticket"], "code": "123"}, UI, "POST")
        assert st == 400 and b"didn't match" in raw
        c = addon.api("/api/actions/confirm", {"action": "shutdown", "keys": [devs["PC01"]]}, "POST")
        addon.api("/api/actions", {**one, "ticket": c["ticket"], "code": c["code"]}, "POST")
        st, _raw = call(addon.ui + "/api/actions/confirm", {"action": "restart", "keys": [devs["PC01"]]}, UI, "POST")
        assert st == 400                                                                     # restart needs no code
        # The agent gets it signed, does it, and the device is paused until it's back
        st, raw = call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "agent_version": "2.1.28", "checks": {}},
                       {"Authorization": "Bearer " + toks["PC01"]})
        mine = json.loads(raw)["actions"]
        assert mine[0]["action"] == "shutdown" and mine[0]["sig"]
        call(addon.agent_url + "/agent/report", {"hostname": "PC01", "os_family": "windows", "agent_version": "2.1.28", "checks": {},
                                                 "actions_done": [{"id": mine[0]["id"], "state": "done", "detail": "Shutting down at 22:10"}]},
             {"Authorization": "Bearer " + toks["PC01"]})
        log = (tmp_path / "addon" / "addon.log").read_text()
        assert "PC01: paused for maintenance" in log
        # Many devices: the code is for that set of devices
        keys = [devs["PC01"], devs["PC02"]]
        c = addon.api("/api/actions/confirm", {"action": "shutdown", "keys": keys}, "POST")
        st, raw = call(addon.ui + "/api/actions/many", {"keys": [devs["PC02"]], "action": "shutdown", "mode": "idle", "hours": 4, "ticket": c["ticket"], "code": c["code"]}, UI, "POST")
        assert st == 400 and b"something else" in raw
        c = addon.api("/api/actions/confirm", {"action": "shutdown", "keys": keys}, "POST")
        r = addon.api("/api/actions/many", {"keys": keys, "action": "shutdown", "mode": "idle", "hours": 4, "ticket": c["ticket"], "code": c["code"]}, "POST")
        assert r["batch"]["devices"] >= 1
    finally:
        addon.stop()


def test_linux_agent(monkeypatch):
    spec = importlib.util.spec_from_file_location("rcagent", APP / "agent" / "rollcall-agent.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m.LINUX_ACTIONS["shutdown"] == ("idle", "warn")
    ran = []
    monkeypatch.setattr(m, "_pm", lambda cmd, t: (ran.append(cmd), (0, ""))[1])
    monkeypatch.setattr(m, "send_to_terminals", lambda msg: ran.append(["wall", msg]))
    monkeypatch.setattr(m.subprocess, "run", lambda *a, **k: type("R", (), {"stdout": ""})())
    assert m.act_restart({"mode": "warn", "warn": 5}, True) == ("done", "Shutting down in 5 minutes")
    assert ran[-1][:3] == ["shutdown", "-h", "+5"] and "shut down" in ran[0][1]
    assert m.act_restart({"mode": "idle"}) == ("done", "Restarting in a minute (nobody was signed in)") and ran[-1][1] == "-r"


def test_windows_agent():
    ps = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "    shutdown        = @('idle', 'warn')" in ps and "'shutdown' { Invoke-ActRestart $next -Shutdown }" in ps
    assert "$sw = $(if ($Shutdown) { '/s' } else { '/r' })" in ps
