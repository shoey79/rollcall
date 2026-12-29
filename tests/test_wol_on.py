"""Wake-on-LAN on the computer itself (1.146, Windows agent 2.1.16): the agent says whether each wired card wakes the
computer, and Fast Startup; an action turns them on. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_wol_on.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import agents as agentlib  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def test_the_action():
    assert A.ACTIONS["wol_on"] == ("Turn on Wake-on-LAN", ("now",)) and A.ACTION_MIN["wol_on"] == "2.1.16"
    assert "wol_on" in A.OS_ACTIONS["windows"] and "wol_on" not in A.OS_ACTIONS["linux"]
    assert "wol_on" not in A.ONE_AT_A_TIME                       # on many devices at once too
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.15"}, "wol_on") == "its agent needs 2.1.16 or later for this"
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.16"}, "wol_on") == ""


def test_the_readings_are_kept():
    rep = {"checks": {"nics": {"fast_startup": True, "adapters": [
        {"name": "Ethernet", "status": "up", "wol": "off", "wake_armed": False},
        {"name": "vEthernet", "status": "up", "virtual": True, "wol": "maybe"}]}}}
    c = agentlib.normalize_report(rep)["checks"]["nics"]
    assert c["fast_startup"] is True and c["adapters"][0]["wol"] == "off" and c["adapters"][0]["wake_armed"] is False
    assert "wol" not in c["adapters"][1]                          # only the agent's own words


def test_agent_side():
    assert "$AgentVersion = '2.1.31'" in AGENT and AGENT.isascii()
    assert "wol_on          = @('now')" in AGENT and "'wol_on' { Invoke-ActWolOn $next }" in AGENT
    body = AGENT[AGENT.index("function Invoke-ActWolOn($A) {"):AGENT.index("function Invoke-ActNetFix($A) {")]
    for part in ("Get-NetAdapter -Physical", "[string]$_.MediaType -eq '802.3'", "'*WakeOnMagicPacket', 'S5WakeOnLan', 'EnablePME'",
                 "-NoRestart", "Set-NetAdapterPowerManagement -Name $n -WakeOnMagicPacket Enabled", "'/deviceenablewake'",
                 "HiberbootEnabled -Value 0", "The BIOS must allow waking from the network too"):
        assert part in body
    assert "Get-NetAdapterPowerManagement -ErrorAction Stop" in AGENT and "'/devicequery', 'wake_armed'" in AGENT
    assert "$res.fast_startup = [bool]$fs" in AGENT


def test_page():
    assert '["Power", ["wol_on"]]' in PAGE and 'actBtn(null, "wol_on", "Turn on Wake-on-LAN")' in PAGE
    assert "Wake-on-LAN: ${a.wol === \"unsupported\"" in PAGE and "Fast Startup is on" in PAGE
    # The button only while something is off; otherwise it says it's on
    assert "if (!off.length && !c.nics.fast_startup) return" in PAGE and "✓ Wake-on-LAN is on (" in PAGE


def test_not_on_virtual_machines():
    """Virtual machines' cards look like hardware from inside: no Wake-on-LAN for them (their host starts them)."""
    assert A.PHYSICAL_ONLY == ("wol_on",)
    body = AGENT[AGENT.index("function Invoke-ActWolOn($A) {"):AGENT.index("function Invoke-ActNetFix($A) {")]
    assert "This is a virtual machine ($kind): its host starts it, not Wake-on-LAN" in body
    net = AGENT[AGENT.index("function Get-NetworkReport {"):AGENT.index("function Get-BitLockerStatus {")]
    assert "$vm = [bool](Get-VirtualKind" in net and "if (-not $vm) {" in net
    assert "(!r.virtual && ads.some(a => a.wol)" in PAGE and "${a.wol && !r.virtual ?" in PAGE
    src = (APP / "main.py").read_text(encoding="utf-8")
    assert 'action in actlib.PHYSICAL_ONLY and (h.agent_report or {}).get("virtual")' in src
