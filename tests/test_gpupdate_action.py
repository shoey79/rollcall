"""Group Policy update from Actions (owner, 25 Dec: "can a gpupdate be performed per computer?"): one device or many,
computer settings by the agent (SYSTEM), user settings in each signed-in user's own session.

Run from the repository root:  python3 -m pytest tests/test_gpupdate_action.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def test_offered_in_actions_for_windows():
    assert "gp_refresh" in A.OS_ACTIONS["windows"] and "gp_refresh" not in A.SELF_ONLY and "gp_refresh" not in A.ONE_AT_A_TIME
    assert A.ACTIONS["gp_refresh"][0] == "Group Policy update (gpupdate /force)"
    assert '["Group Policy", ["gp_refresh"]]' in PAGE


def test_computer_then_each_signed_in_user():
    fn = AGENT[AGENT.index("function Invoke-ActGpRefresh"):AGENT.index("function Invoke-ActLapsRotate")]
    assert "@('/target:computer', '/force', '/wait:300')" in fn
    assert "<GroupId>S-1-5-32-545</GroupId>" in fn and "/target:user /force /wait:120" in fn and 'Context="Users"' in fn
    assert "schtasks.exe /Delete /TN $task /F" in fn and "Remove-TreeSafe" in fn          # the one-off task is removed
    assert "nobody signed in for user settings" in fn
    assert re.search(r"\$AgentVersion = '2\.1\.([89]|\d\d)'", AGENT)
