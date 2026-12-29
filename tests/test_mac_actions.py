"""Restart and shut down on a Mac (Rollcall 1.149, macOS agent 1.3.0): Rollcall offers and sends them to a Mac agent
from 1.3.0, and the agent takes only what Rollcall signed for it, runs each once, and says how far it got.

Run from the repository root:  python3 -m pytest tests/test_mac_actions.py
"""
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import actions as actlib  # noqa: E402

MAC = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent-macos.sh").read_text()
MACA = {"agent_kind": "sh", "os": "macOS 10.15.8", "os_family": "linux", "agent_version": "1.3.0"}


def test_rollcall_offers_restart_and_shutdown_to_a_mac():
    assert actlib.agent_os(MACA) == "macos" and actlib.agent_can(MACA)
    assert actlib.why_not(MACA, "restart") == "" and actlib.why_not(MACA, "shutdown") == ""
    assert actlib.why_not(MACA, "updates_install") == "not on a Mac"
    assert "1.3.0" in actlib.why_not({**MACA, "agent_version": "1.2.9"}, "restart")
    router = {"agent_kind": "sh", "os": "OpenWrt 23.05", "os_family": "linux", "agent_version": "9.9.9"}
    assert actlib.agent_os(router) is None and not actlib.agent_can(router)


def fn(name):
    i = MAC.index(f"\n{name}() {{") + 1
    j = MAC.index("\n}\n", i) + 3
    return MAC[i:j]


def one_liners(*names):
    out = ""
    for n in names:
        line = next(ln for ln in MAC.splitlines() if ln.startswith(f"{n}() {{"))
        out += line + "\n"
    return out


@pytest.fixture
def mac(tmp_path):
    if not (shutil.which("openssl") and shutil.which("node")):
        pytest.skip("needs openssl and node")
    key, pub = tmp_path / "k.pem", tmp_path / "p.pem"
    subprocess.run(["openssl", "genrsa", "-out", str(key), "2048"], check=True, capture_output=True)
    subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", str(pub)], check=True, capture_output=True)
    token = "ab" * 32
    dev = hashlib.sha256(token.encode()).hexdigest()[:16]

    def sign(a):
        text = actlib.signed_text(a, dev)
        (tmp_path / "t").write_bytes(text)
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(key), str(tmp_path / "t")], check=True, capture_output=True).stdout
        return base64.b64encode(sig).decode()

    funcs = "".join(fn(n) for n in ("js_in", "signed", "act_bad", "act_set", "actions_reply", "act_soon", "actions_due", "actions_part", "act_go"))
    funcs += one_liners("have", "js", "sig_ok", "act_row", "act_users")
    stubs = f"""
DIR={tmp_path}/d; mkdir -p "$DIR"; TMP={tmp_path}/r; token={token}; RC_KEY=$(cat {pub})
log() {{ echo "LOG $*" >> {tmp_path}/log; }}
rc_tell() {{ echo "TOLD $*" >> {tmp_path}/log; }}
shutdown() {{ echo "SHUTDOWN $*" >> {tmp_path}/log; }}
who() {{ cat {tmp_path}/who 2>/dev/null; }}
shasum() {{ sha256sum; }}
date() {{ if [ "$1" = -r ]; then command date -d "@$2" "$3"; else command date "$@"; fi; }}
osascript() {{ shift 3; node -e "$1; process.stdout.write(run([process.argv[1]]))" "$2"; }}
"""
    ACTS_LINE = next(ln for ln in MAC.splitlines() if ln.startswith('ACTS="$DIR/actions"'))

    def run(body, reply=None):
        if reply is not None:
            (tmp_path / "r.reply").write_text(json.dumps(reply))
        script = stubs + ACTS_LINE + "\n" + funcs + body
        p = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=60)
        assert p.returncode == 0, p.stderr
        return p.stdout

    def log():
        f = tmp_path / "log"
        return f.read_text() if f.exists() else ""

    return {"sign": sign, "run": run, "log": log, "dir": tmp_path / "d", "who": tmp_path / "who"}


def act(i, action="restart", mode="warn", warn=0, expires=None):
    return {"id": f"{i:016x}", "action": action, "mode": mode, "warn": warn, "expires": int(expires or time.time() + 3600)}


def done(m):
    return json.loads("{" + m["run"]('actions_part; printf \'"x":1}\'').strip()[:-1].rstrip(",") + "}") if (m["dir"] / "actions").exists() else {}


def test_signed_restart_is_taken_reported_and_done_once(mac):
    a = act(1)
    reply = {"actions": [{**a, "sig": mac["sign"](a)}]}
    mac["run"]("actions_reply", reply)
    assert "Rollcall asked for: restart" in mac["log"]()
    mac["run"]("actions_reply", reply)                           # the same again: not taken twice
    assert (mac["dir"] / "actions").read_text().count(a["id"]) == 1
    mac["run"]("actions_due; act_go")
    assert "SHUTDOWN -r now" in mac["log"]()
    rows = done(mac)["actions_done"]
    assert rows == [{"id": a["id"], "state": "done", "detail": "Restarting now"}]


def test_warning_first_then_shutdown(mac):
    a = act(2, "shutdown", "warn", 5)
    mac["run"]("actions_reply", {"actions": [{**a, "sig": mac["sign"](a)}]})
    assert "TOLD IT will shut down this Mac in 5 minutes" in mac["log"]()
    mac["run"]("actions_due; act_go")
    assert "SHUTDOWN" not in mac["log"]()                         # not before its time
    assert done(mac)["actions_done"][0]["state"] == "waiting"


def test_idle_waits_for_nobody_signed_in(mac):
    a = act(3, "restart", "idle")
    mac["who"].write_text("pat console Dec 29 21:00\n")
    mac["run"]("actions_reply", {"actions": [{**a, "sig": mac["sign"](a)}]})
    mac["run"]("actions_due; act_go")
    assert "SHUTDOWN" not in mac["log"]() and "pat" in done(mac)["actions_done"][0]["detail"]
    mac["who"].write_text("")
    mac["run"]("actions_due; act_go")
    assert "SHUTDOWN -r now" in mac["log"]()


def test_not_signed_for_this_mac_is_refused(mac):
    a = act(4)
    other = {**a, "action": "shutdown"}                         # signed as a restart, sent as a shut down
    mac["run"]("actions_reply", {"actions": [{**other, "sig": mac["sign"](a)}]})
    mac["run"]("actions_due; act_go")
    assert "SHUTDOWN" not in mac["log"]()
    row = done(mac)["actions_done"][0]
    assert row["state"] == "failed" and "signature" in row["detail"]


def test_expired_and_withdrawn(mac):
    a, b = act(5, warn=60), act(6, expires=time.time() - 5)
    mac["run"]("actions_reply", {"actions": [{**a, "sig": mac["sign"](a)}, {**b, "sig": mac["sign"](b)}]})
    mac["run"]("actions_reply", {"actions_cancel": [a["id"]]})
    rows = {r["id"]: r for r in done(mac)["actions_done"]}
    assert rows[a["id"]]["state"] == "failed" and "Withdrawn" in rows[a["id"]]["detail"]
    assert rows[b["id"]]["state"] == "failed" and "expired" in rows[b["id"]]["detail"]


def test_wired_into_the_agent():
    assert 'actions_due\n    build_report > "$TMP.body"' in MAC and "             actions_reply\n" in MAC
    assert "    act_go\n    rm -f \"$TMP\".*" in MAC and "    actions_part\n" in MAC and "act_soon; }; then" in MAC
    assert 'AGENT_VERSION="1.3.0"' in MAC
