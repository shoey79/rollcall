"""The Mac's remote screen has the Windows agent's quality levels and Auto (1.2.9): the levels, the steps Auto takes,
and a choice from the page read out of Rollcall's reply.

Run from the repository root:  python3 -m pytest tests/test_mac_remote_quality.py
"""
import subprocess
from pathlib import Path

MAC = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "rollcall-agent-macos.sh").read_text()


def fn(name):
    i = MAC.index(f"\n{name}() {{") + 1
    return MAC[i:MAC.index("\n}\n", i) + 3]


def sh(body):
    script = "TMP=$(mktemp -d)/t; printf '[' > \"$TMP.ro\"\n" + "".join(fn(n) for n in ("rc_level", "rc_quality", "rc_judge")) + body
    return subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30).stdout.strip()


def test_levels_match_windows():
    assert sh('for n in 0 1 2 3 4; do rc_level $n; done') == "16384 80\n1920 70\n1600 60\n1280 50\n1024 40"


def test_auto_steps_down_then_up():
    out = sh('qm=-1; ql=1; qeasy=0; rc_judge 2000; echo $ql; rc_judge 2500; echo $ql; '
             'for i in 1 2 3 4; do rc_judge 100; done; echo $ql; rc_judge 100; echo $ql; cat "$TMP.ro"')
    lines = out.splitlines()
    assert lines[:4] == ["2", "3", "3", "2"]
    assert '"quality":"-1 2"' in lines[4] and '"quality":"-1 3"' in lines[4]


def test_chosen_level_stays():
    assert sh('qm=3; ql=3; qeasy=0; rc_judge 5000; rc_judge 100; rc_judge 100; rc_judge 100; rc_judge 100; rc_judge 100; echo $ql') == "3"


def test_choice_read_from_the_reply():
    reply = '{"open": true, "in": [{"type": "remote_in", "sid": "s", "ev": {"t": "q", "v": -1}}, {"type": "remote_in", "sid": "s", "ev": {"t": "q", "v": 2}}]}'
    pat = MAC.split("qv=$(grep -o '", 1)[1].split("'", 1)[0]
    out = subprocess.run(["sh", "-c", f"printf '%s' '{reply}' | grep -o '{pat}' | tail -n 1 | sed 's/.*: *//'"], capture_output=True, text=True).stdout.strip()
    assert out == "2"
    assert 'set -- $(rc_level "$ql")' in MAC and "rc_judge $(( $(rc_ms) - t0 ))" in MAC
