"""Owner, 24 Dec: a pfSense on firewall agent 2.0.0 with firewall updates off was left behind by Move now (Rollcall's
new certificate authority): its inside HTTPS failed ("self-signed certificate in certificate chain"), its update fetch
only logged "Couldn't fetch agent 2.0.1", and runs stopped by a signal left rollcall.XXXXXX folders in /tmp."""
import os
import re
import signal
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
SCRIPTS = {"freebsd": APP / "agent" / "rollcall-agent-freebsd.sh", "openwrt": APP / "agent" / "rollcall-agent.sh"}


def fake(main, settings, agents):
    m = types.SimpleNamespace(agent_settings=settings, agents=types.SimpleNamespace(agents=agents))
    m.ca_stale = lambda a, r=None, o=None: True
    m.ca_waiting = main.Monitor.ca_waiting.__get__(m)
    return m


def test_move_now_list_says_who_wont_follow(monkeypatch):
    import main
    monkeypatch.setattr(main.AGENT_TLS.__class__, "on", property(lambda self: True))
    monkeypatch.setattr(main.AGENT_TLS.__class__, "ca_phase", property(lambda self: "both"))
    agents = {"a1": {"id": "a1", "hostname": "FW01", "agent_kind": "sh", "os": "pfSense 2.7", "sigcheck": True},
              "a2": {"id": "a2", "hostname": "AP01", "agent_kind": "sh", "os": "OpenWrt", "usign": True},
              "a3": {"id": "a3", "hostname": "AP02", "agent_kind": "sh", "os": "OpenWrt", "usign": False}}
    m = fake(main, {"auto_update": {"openwrt": True, "freebsd": False}}, agents)
    w = {x["name"]: x for x in m.ca_waiting()}
    assert w["FW01"]["can_update"] is False and w["FW01"]["updates_off"] is True     # firewall updates off
    assert w["AP01"]["can_update"] is True and w["AP01"]["updates_off"] is False
    assert w["AP02"]["can_update"] is False and w["AP02"]["updates_off"] is False    # can't check signatures
    m.agent_settings["update_now"] = ["a1"]                                          # Update pressed by it
    assert {x["name"]: x for x in m.ca_waiting()}["FW01"]["can_update"] is True
    page = (APP / "web" / "index.html").read_text()
    assert "won't follow by" in page and "updates are off for" in page


def test_stranded_agent_says_so_on_its_device():
    src = (APP / "main.py").read_text()
    body = src[src.index("    def agent_version_check"):src.index("    def fixes_off")]
    assert 'AGENT_TLS.ca_phase == "new" and self.ca_stale(agent, report, os_name)' in body
    assert "it trusts only Rollcall's old certificate authority" in body


def test_refused_update_requests_are_logged_with_why():
    src = (APP / "main.py").read_text()
    body = src[src.index("    async def router_update(req):"):src.index("    async def ping_view")]
    assert 'refused("no update is offered to it now' in body and 'log.warning("%s asked for its agent update and was refused: %s"' in body
    for f in SCRIPTS.values():
        s = f.read_text()
        assert "Couldn't fetch agent $want from $SRV (HTTP $uc$(why))" in s and "^why()" not in s and "\nwhy() {" in s


@pytest.mark.parametrize("kind", sorted(SCRIPTS))
def test_leftover_folders_tidied_and_signals_clean_up(tmp_path, kind):
    s = SCRIPTS[kind].read_text()
    tidy = next(l for l in s.splitlines() if l.startswith('find "${TMPDIR:-/tmp}" -maxdepth 1 -type d -name'))
    assert "trap 'exit 1' INT TERM HUP" in s
    old, new, other = tmp_path / "rollcall.AbC123", tmp_path / "rollcall.XyZ789", tmp_path / "rollcall-keep"
    for d in (old, new, other):
        d.mkdir()
        (d / "r.json").write_text("x")
    t = time.time() - 2 * 3600
    os.utime(old, (t, t))
    os.utime(other, (t, t))
    env = {**os.environ, "TMPDIR": str(tmp_path)}
    subprocess.run(["sh", "-c", 'TMPD="$TMPDIR/rollcall.mine00"; mkdir "$TMPD"; ' + tidy], env=env, check=True, timeout=20)
    assert not old.exists() and new.exists() and other.exists()
    # A run stopped by a signal tidies its own folder (the EXIT trap runs through exit)
    traps = "\n".join(l for l in s.splitlines() if l.startswith("trap "))
    script = 'TMPD=$(mktemp -d "$TMPDIR/rollcall.XXXXXX"); echo "$TMPD"; LOCK=/nonexistent\n' + traps + '\nsleep 30 & wait\n'
    p = subprocess.Popen(["sh", "-c", script], env=env, stdout=subprocess.PIPE, text=True)
    made = p.stdout.readline().strip()
    assert made and Path(made).is_dir()
    time.sleep(0.3)
    p.send_signal(signal.SIGTERM)
    p.wait(timeout=10)
    assert not Path(made).exists()
