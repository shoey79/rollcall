"""Rotate a LAPS password now (owner, 24 Dec: "can Rollcall send a command to update the pw right away instead of
waiting?"). Windows LAPS only; run by the agent with Reset-LapsPassword. Names are made up.

Run from the repository root:  python3 -m pytest tests/test_laps_rotate.py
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
MAIN = (APP / "main.py").read_text(encoding="utf-8")


def test_an_action_for_windows_only_from_agent_2_1_3():
    assert A.ACTIONS["laps_rotate"][1] == ("now",)
    assert "laps_rotate" in A.OS_ACTIONS["windows"] and "laps_rotate" not in A.OS_ACTIONS["linux"]
    assert A.ACTION_MIN["laps_rotate"] == "2.1.3" and "laps_rotate" in A.LAPS_ONLY
    win = {"os": "Windows Server 2019", "agent_version": "2.1.2"}
    assert "2.1.3" in (A.why_not(win, "laps_rotate") or "")


def test_only_where_windows_laps_manages_the_password():
    assert A.has_windows_laps({"checks": {"laps": {"product": "Windows LAPS", "source": "Group Policy"}}})
    assert not A.has_windows_laps({"checks": {"laps": {"product": "Microsoft LAPS (legacy)"}}})
    assert not A.has_windows_laps({"checks": {"laps": {"product": "Windows LAPS (legacy emulation)"}}})
    assert not A.has_windows_laps({"checks": {"laps": {"product": "Windows LAPS", "backup": "none"}}})
    assert not A.has_windows_laps({"checks": {}}) and not A.has_windows_laps(None)
    assert MAIN.count("actlib.has_windows_laps(h.agent_report)") == 3   # the device list, one device, many devices


def test_the_agent_runs_reset_laps_password():
    assert "laps_rotate     = @('now')" in AGENT
    assert "'laps_rotate' { Invoke-ActLapsRotate $next }" in AGENT
    fn = AGENT[AGENT.index("function Invoke-ActLapsRotate"):AGENT.index("function Invoke-ActNetFix")]
    assert "Reset-LapsPassword -ErrorAction Stop" in fn and "Get-Command Reset-LapsPassword" in fn
    assert re.search(r"\$AgentVersion = '2\.1\.([3-9]|\d\d)'", AGENT)


def test_the_laps_section_has_rotate_now():
    assert 'data-lapsrot="1"' in PAGE and 'action: "laps_rotate"' in PAGE
    assert 'l.product === "Windows LAPS" && String(l.backup || "").toLowerCase() !== "none"' in PAGE


def test_alerts_above_keep_an_eye_on():
    fn = PAGE[PAGE.index("function ovNewHtml("):]
    fn = fn[:fn.index("\n}\n")]
    assert fn.index("${alertsPanel") < fn.index("ovCardsHtml(") < fn.index("<h2>Your tabs</h2>")
    assert "html = ovNewHtml(hosts, now, alertsPanel) + html;" in PAGE   # the only look since 1.144
