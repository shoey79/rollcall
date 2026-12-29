"""Actions for Linux agents (owner, 12 Dec; Linux agent 1.0.34): check for updates, install them (all, or security only),
restart. The same rules as Windows: a name from a fixed list, signed by Rollcall for this one computer, with an expiry;
run in their own process, and how far each got goes back with the next report. Made-up names only."""
import hashlib
import importlib.util
import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import updatesign  # noqa: E402

try:
    import cryptography  # noqa: F401
    HAVE = True
except ImportError:
    HAVE = False


def agent(key, tmp):
    spec = importlib.util.spec_from_file_location("lx_act_agent", APP / "agent" / "rollcall-agent.py")
    mod = importlib.util.module_from_spec(spec)
    os.environ["PM_PREFIX"] = str(tmp)
    try:
        spec.loader.exec_module(mod)
    finally:
        os.environ.pop("PM_PREFIX", None)
    mod.UPDATE_KEY = key
    os.makedirs(mod.DATA_DIR, exist_ok=True)
    mod.save_json(mod.STATE_PATH, {"token": "t" * 64})   # this computer's token, as the agent keeps it
    return mod


def signed(signer, token, action, mode="now", warn=0, expires=None, aid=None):
    a = {"id": aid or os.urandom(8).hex(), "action": action, "mode": mode, "warn": warn, "expires": int(expires or time.time() + 3600)}
    a["sig"] = signer.sign(A.signed_text(a, A.device_tag(hashlib.sha256(token.encode()).hexdigest())))
    return a


def test_the_lists_match():
    """What the add-on offers Linux is exactly what the Linux agent knows."""
    src = (APP / "agent" / "rollcall-agent.py").read_text()
    for name in A.OS_ACTIONS["linux"]:
        assert f'"{name}"' in src.split("LINUX_ACTIONS = ")[1].split("\n")[0], name
    assert A.why_not({"os_family": "linux", "agent_version": "2.0.0"}, "chrome_update") == "not on Linux"
    assert A.why_not({"os_family": "linux", "agent_version": "1.0.34"}, "restart") == "its agent needs 2.0.0 or later (it updates itself)"
    assert A.why_not({"os_family": "windows", "agent_version": "2.0.0"}, "updates_security") == "not on Windows"
    assert A.why_not({"os_family": "linux", "agent_kind": "sh", "agent_version": "9"}) == "not Windows, Linux or a Mac"


@pytest.mark.skipif(not HAVE, reason="needs cryptography")
def test_only_signed_actions_for_this_computer_run(tmp_path, monkeypatch):
    signer, other = updatesign.SigningKey(tmp_path / "a.pem"), updatesign.SigningKey(tmp_path / "b.pem")
    ag = agent(signer.public(), tmp_path)
    token = "t" * 64
    state = {"token": token}
    good = signed(signer, token, "updates_install")
    forged = signed(other, token, "restart", "idle")
    elsewhere = signed(signer, "u" * 64, "updates_scan")                     # signed for another computer
    unknown = dict(signed(signer, token, "updates_scan"), action="format_disk")
    old = signed(signer, token, "updates_scan", expires=time.time() - 5)
    ag.receive_actions(state, [good, forged, elsewhere, unknown, old], [])
    rows = {r["id"]: r for r in ag.load_actions()}
    assert rows[good["id"]]["state"] == "queued"
    assert all(rows[x["id"]]["state"] == "failed" for x in (forged, elsewhere, unknown, old))
    # Run: the package manager does it (here, a stand-in)
    ran = []
    monkeypatch.setattr(ag, "package_manager", lambda: "apt-get")
    monkeypatch.setattr(ag, "_pm", lambda cmd, timeout=3600, env=None: (ran.append(cmd), (0, "Setting up example (1.2)\n"))[1])
    ag.run_actions()
    rows = {r["id"]: r for r in ag.load_actions()}
    assert rows[good["id"]]["state"] == "done" and rows[good["id"]]["detail"].startswith("Updates installed")
    assert ["apt-get", "-y", "-q", *ag.APT_KEEP, "upgrade"] in ran
    assert {d["id"]: d["state"] for d in ag.actions_done()}[good["id"]] == "done"
    # Withdrawn before it starts
    later = signed(signer, token, "restart", "idle")
    ag.receive_actions(state, [later], [])
    ag.receive_actions(state, [], [later["id"]])
    assert {r["id"]: r for r in ag.load_actions()}[later["id"]]["detail"] == "Withdrawn in Rollcall"


@pytest.mark.skipif(not HAVE, reason="needs cryptography")
def test_restart_waits_for_nobody_or_warns(tmp_path, monkeypatch):
    signer = updatesign.SigningKey(tmp_path / "a.pem")
    ag = agent(signer.public(), tmp_path)
    token = "t" * 64
    idle = signed(signer, token, "restart", "idle")
    warn = signed(signer, token, "restart", "warn", 10)
    ag.receive_actions({"token": token}, [idle], [])
    users = ["jsmith pts/0 2026-12-12 10:00"]

    class P:
        def __init__(self, out):
            self.stdout = out
    monkeypatch.setattr(ag.subprocess, "run", lambda cmd, **k: P("\n".join(users)) if cmd == ["who"] else P(""))
    shut, walled = [], []
    monkeypatch.setattr(ag, "_pm", lambda cmd, timeout=30, env=None: (shut.append(cmd), (0, ""))[1])
    monkeypatch.setattr(ag, "send_to_terminals", lambda text: walled.append(text) or 1)
    ag.run_actions()
    r = {x["id"]: x for x in ag.load_actions()}[idle["id"]]
    assert r["state"] == "waiting" and "jsmith" in r["detail"] and not shut   # someone's on: it waits
    users.clear()
    ag.run_actions()
    assert {x["id"]: x for x in ag.load_actions()}[idle["id"]]["state"] == "done" and shut[-1][:3] == ["shutdown", "-r", "+1"]
    ag.receive_actions({"token": token}, [warn], [])
    users.append("jsmith pts/0")
    ag.run_actions()
    assert shut[-1][:3] == ["shutdown", "-r", "+10"] and "10 minutes" in walled[-1]


@pytest.mark.skipif(not HAVE, reason="needs cryptography")
def test_security_only(tmp_path, monkeypatch):
    signer = updatesign.SigningKey(tmp_path / "a.pem")
    ag = agent(signer.public(), tmp_path)
    token = "t" * 64
    ran = []
    monkeypatch.setattr(ag, "_pm", lambda cmd, timeout=3600, env=None: (ran.append(cmd), (0, ""))[1])
    for pm, want in (("dnf", ["dnf", "-y", "-q", "upgrade", "--security"]), ("zypper", ["zypper", "-n", "patch", "--category", "security"])):
        monkeypatch.setattr(ag, "package_manager", lambda pm=pm: pm)
        a = signed(signer, token, "updates_security")
        ag.receive_actions({"token": token}, [a], [])
        ag.run_actions()
        assert want in ran and {x["id"]: x for x in ag.load_actions()}[a["id"]]["state"] == "done"
    monkeypatch.setattr(ag, "package_manager", lambda: "apt-get")
    monkeypatch.setattr(ag.shutil, "which", lambda n: None)
    a = signed(signer, token, "updates_security")
    ag.receive_actions({"token": token}, [a], [])
    ag.run_actions()
    r = {x["id"]: x for x in ag.load_actions()}[a["id"]]
    assert r["state"] == "failed" and "unattended-upgrades" in r["detail"]


def test_runner_gets_its_own_systemd_unit(tmp_path, monkeypatch):
    """1.0.35: the report runs as a oneshot service, and systemd stops whatever is left in its group when it ends (a new
    session too), so the runner went with it and actions stayed waiting. Under systemd it now has a unit of its own."""
    mod = agent("unused", tmp_path)
    mod.save_actions([{"id": "a" * 16, "action": "updates_install", "mode": "now", "state": "queued"}])
    calls, spawned = [], []
    monkeypatch.setattr(mod, "PREFIX", "")
    monkeypatch.setattr(mod.os.path, "isdir", lambda p: p == "/run/systemd/system" or os.path.isdir(p))
    monkeypatch.setattr(mod.shutil, "which", lambda n: "/usr/bin/" + n)
    monkeypatch.setattr(mod.subprocess, "Popen", lambda *a, **k: spawned.append(a))
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=30: (calls.append(cmd), (0, "", ""))[1])
    mod.start_action_runner()
    assert calls and calls[0][:3] == ["systemd-run", "--unit", "rollcall-agent-actions"] and calls[0][-1] == "--run-actions"
    assert not spawned
    calls.clear()                                                   # one still running: left to finish everything queued
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=30: (calls.append(cmd), (1, "", "Unit rollcall-agent-actions.service already exists."))[1])
    mod.start_action_runner()
    assert calls and not spawned
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=30: (1, "", "Failed to connect to bus"))   # systemd there but not usable
    mod.start_action_runner()
    assert spawned and spawned[0][0][-1] == "--run-actions"
    spawned.clear()                                                 # no systemd: a detached process, as before
    monkeypatch.setattr(mod.os.path, "isdir", lambda p: False if p == "/run/systemd/system" else os.path.isdir(p))
    mod.start_action_runner()
    assert spawned
