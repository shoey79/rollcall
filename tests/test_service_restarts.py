"""The agent service's restarts in the last day don't count the agent's own stops to update it (1.0.103, owner 17 Dec:
three agent updates in a day turned devices amber)."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT_PS = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WINDOWS = sys.platform == "win32"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
SRC = AGENT_PS.read_text(encoding="utf-8")

PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Get-ServiceRestarts' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($f.Extent.Text))
$AgentVersion = '1.0.103'
$now = [DateTime]::UtcNow
function ev($mins) { [pscustomobject]@{ TimeCreated = $now.AddMinutes(-$mins).ToLocalTime(); Properties = @([pscustomobject]@{ Value = 'Rollcall Agent service' }) } }
function Get-WinEvent { [CmdletBinding()] param($FilterHashtable) @((ev 300), (ev 120), (ev 30)) | Where-Object { $_.TimeCreated -ge $FilterHashtable.StartTime } }
$out = [ordered]@{}
# An older agent's state: three counted starts (its own updates) and no version yet
$st = @{ svc_starts = @($now.AddHours(-5).ToString('o'), $now.AddHours(-3).ToString('o'), $now.AddHours(-1).ToString('o')) }
$out.first = Get-ServiceRestarts $st                       # this version starts counting from now: nothing before
$out.ver = $st.svc_starts_ver
# Later: counting from 6 hours ago, the agent stopped it itself 2 hours ago (to update it)
$st.svc_count_from = $now.AddHours(-6).ToString('o')
$st.svc_own = @($now.AddMinutes(-121).ToString('o'))
$st.svc_starts = @($now.AddMinutes(-10).ToString('o'))     # found stopped and started it: counts
$out.later = Get-ServiceRestarts $st                       # 300 and 30 minutes ago count, 120 (its own) doesn't, plus 1 start
$out | ConvertTo-Json -Compress
"""


def test_source():
    assert "if (-not $installed -and -not $rebuilt) { $State.svc_starts" in SRC
    assert "$State.svc_own = @(@($State.svc_own) + @([DateTime]::UtcNow.ToString('o')))" in SRC
    assert "if ($raw.svc_own)" in SRC and "if ($raw.svc_count_from)" in SRC and "if ($raw.svc_starts_ver)" in SRC


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_counting():
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    o = json.loads(p.stdout.strip().splitlines()[-1])
    assert o["first"] == 0 and o["ver"] == "1.0.103"
    assert o["later"] == 3
