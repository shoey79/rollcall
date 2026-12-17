"""The Windows agent keeping its own service running (owner, 10 Dec): Windows' restart settings put back when missing,
restarts in the last day counted, and Defender's attack surface reduction spotted when it blocks the service. Run
against the agent's own functions, with Windows' commands stood in for. Made-up names only."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if os.name == "nt" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Set-ServiceRecovery', 'Get-ServiceRestarts', 'Get-AsrBlock', 'Limit-Text') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$ServiceName = 'RollcallAgent'
$script:log = @(); $script:sc = @()
function Write-AgentLog($m) { $script:log += $m }
$script:qf = 'SERVICE_NAME: RollcallAgent  RESET_PERIOD (in seconds) : 0  REBOOT_MESSAGE :  COMMAND_LINE :'
$script:flag = 'SERVICE_NAME: RollcallAgent  FAILURE_ACTIONS_ON_NONCRASH_FAILURES: FALSE'
function sc.exe { $script:sc += ($args -join ' ')
  if ($args[0] -eq 'qfailure') { return $script:qf }; if ($args[0] -eq 'qfailureflag') { return $script:flag } }
$now = Get-Date
function Ev($id, $when, [string[]]$props, $xml) {
  $o = [pscustomobject]@{ Id = $id; TimeCreated = $when; Properties = @($props | ForEach-Object { [pscustomobject]@{ Value = $_ } }); X = $xml }
  $o | Add-Member ScriptMethod ToXml { $this.X } -PassThru
}
function Get-WinEvent { [CmdletBinding()] param($FilterHashtable, $MaxEvents)
  if ($FilterHashtable.LogName -eq 'System') {
    return @((Ev 7031 $now.AddHours(-2) @('Rollcall Agent service', '1') ''), (Ev 7034 $now.AddHours(-1) @('Rollcall Agent service') ''),
             (Ev 7031 $now.AddHours(-1) @('Some Other Service', '1') '')) }
  $d = '<Event><EventData><Data Name="ID">01443614-CD74-433A-B99E-2ECDC07BFC25</Data><Data Name="Path">C:\ProgramData\Rollcall\RollcallService.exe</Data></EventData></Event>'
  $o = '<Event><EventData><Data Name="ID">01443614-CD74-433A-B99E-2ECDC07BFC25</Data><Data Name="Path">C:\Tools\other.exe</Data></EventData></Event>'
  return @((Ev 1121 $now.AddMinutes(-5) @() $o), (Ev 1121 $now.AddMinutes(-10) @() $d))
}
$out = [ordered]@{}
Set-ServiceRecovery
$out.first = @($script:sc); $script:sc = @()
$script:qf = 'FAILURE_ACTIONS : RESTART -- Delay = 60000 milliseconds.'; $script:flag = 'FAILURE_ACTIONS_ON_NONCRASH_FAILURES: TRUE'
Set-ServiceRecovery
$out.again = @($script:sc)
$AgentVersion = '1.0.103'   # counting under this version already (a new version counts afresh: test_service_restarts)
$st = @{ svc_starts = @($now.ToUniversalTime().AddHours(-3).ToString('o'), $now.ToUniversalTime().AddDays(-2).ToString('o')); svc_starts_ver = '1.0.103' }
$out.restarts = Get-ServiceRestarts $st
$out.kept = @($st.svc_starts).Count
$out.asr = Get-AsrBlock
$out | ConvertTo-Json -Depth 5 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_keeps_its_service_going(tmp_path):
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    # Missing restart settings put back, and restart on stops with an error turned on
    assert any(c.startswith("failure RollcallAgent reset= 86400 actions= restart/60000") for c in out["first"]), out["first"]
    assert "failureflag RollcallAgent 1" in out["first"]
    assert out["again"] == ["qfailure RollcallAgent", "qfailureflag RollcallAgent"]      # already right: left alone
    assert out["restarts"] == 3 and out["kept"] == 1     # 2 from Windows' log, 1 the agent started; the 2-day-old one gone
    assert out["asr"]["rule"] == "01443614-CD74-433A-B99E-2ECDC07BFC25" and out["asr"]["path"].endswith("RollcallService.exe")
