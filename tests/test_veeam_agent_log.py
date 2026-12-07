"""The laptop side of a Veeam agent backup: the Windows agent reads Veeam Agent's own log (event 190 "Veeam Agent
'<policy> - <computer>' finished with Success.") from where it left off. A log made afresh (Veeam reinstalled or
upgraded, or the log cleared) numbers its records from 1 again; the agent used to keep waiting for numbers past its
old place, and missed every backup since (owner's report, 7 Dec). Veeam is stood in; names are made up."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if sys.platform == "win32" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Reset-LogCursor', 'Get-VeeamAgentJobs', 'Get-PreviousRun', 'Limit-Text', 'ConvertTo-UtcString', 'ConvertTo-IsoText') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$script:agentLog = @()
function Write-AgentLog($m) { $script:agentLog += $m }
function Get-VeeamRunIssue { $null }
function Ev($rec, $when, $name) {
  $msg = "Veeam Agent '$name' finished with Success.`nJob details: Backup has been created."
  $o = [pscustomobject]@{ Id = 190; RecordId = $rec; Level = 4; TimeCreated = $when; Message = $msg
    X = "<Event><EventData><Data>$msg</Data></EventData></Event>" }
  $o | Add-Member ScriptMethod ToXml { $this.X } -PassThru
}
# The log, made afresh: today's backup is record 3, though the agent's place was 5120 before
$script:log = @((Ev 3 (Get-Date).AddHours(-1) 'Laptops - PC01.example.local'))
function Get-WinEvent { [CmdletBinding()] param($ListLog, $LogName, $FilterXPath, $MaxEvents)
  if ($ListLog) { return $true }
  if ($FilterXPath -match 'EventRecordID>(\d+)') { $n = [int64]$Matches[1]; return @($script:log | Where-Object { $_.RecordId -gt $n }) }
  return @($script:log | Sort-Object RecordId -Descending | Select-Object -First $(if ($MaxEvents) { $MaxEvents } else { 9999 })) }
$st = @{ veeam_agent_cursor = 5120; veeam_agent = (@{ 'agent:Laptops - PC01.example.local' = @{ name = 'Laptops - PC01.example.local'; result = 'Success'
  finished = (Get-Date).AddDays(-9).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); last_success = (Get-Date).AddDays(-9).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); runs = @() } } | ConvertTo-Json -Depth 5 -Compress) }
$jobs = @(Get-VeeamAgentJobs $st)
@{ jobs = $jobs; cursor = $st.veeam_agent_cursor; log = $script:agentLog } | ConvertTo-Json -Depth 6 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_a_log_made_afresh_is_read_again():
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", SCRIPT.replace("__AGENT__", str(AGENT).replace("'", "''"))],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr + p.stdout
    out = json.loads(p.stdout.strip().splitlines()[-1])
    job = out["jobs"][0]
    assert job["name"] == "Laptops - PC01.example.local" and job["result"] == "Success"
    assert job["finished"] == job["last_success"] and job["finished"] > "2026"            # today's, not 9 days ago
    assert out["cursor"] == 3                                                               # its place in the new log
    assert any("starts again from the beginning" in x for x in out["log"]), out["log"]
