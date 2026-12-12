"""Security review R5 / F-05 (1.132, Windows agent 1.0.95): what the agent runs as SYSTEM. Not the first omreport,
bpdbjobs, omnirpt or pwsh on the PATH (a folder there may be writable by other users), and not a browser's registry
command through cmd.exe: only programs in Program Files, and the browser's switch-over only if its maker signed it.
Made-up paths only. Runs on Windows PowerShell (GitHub's Windows tests) or pwsh where there is one."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if sys.platform == "win32" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")


def test_no_program_is_found_on_the_path():
    text = AGENT.read_text(encoding="utf-8-sig")
    for exe in ("omreport", "bpdbjobs", "omnirpt", "pwsh"):
        assert not re.search(r"Get-Command\s+%s\.exe" % exe, text), exe
    body = text.split("function Complete-BrowserSwitch", 1)[1].split("\nfunction ", 1)[0]
    assert "& cmd.exe" not in body and "cmd.exe /c" not in body


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_program_files_only(tmp_path):
    script = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Test-ProgramFilesPath', 'Test-SignedBy') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$env:ProgramFiles = 'C:\Program Files'; ${env:ProgramFiles(x86)} = 'C:\Program Files (x86)'
$out = [ordered]@{
  pf = Test-ProgramFilesPath 'C:\Program Files\Google\Chrome\Application\setup.exe'
  x86 = Test-ProgramFilesPath 'C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe'
  tools = Test-ProgramFilesPath 'C:\Tools\setup.exe'
  dots = Test-ProgramFilesPath 'C:\Program Files\..\Tools\setup.exe'
  lookalike = Test-ProgramFilesPath 'C:\Program Files Evil\setup.exe'
  unsigned = Test-SignedBy '__MISSING__' 'Google'
}
$out | ConvertTo-Json -Compress
""".replace("__AGENT__", str(AGENT)).replace("__MISSING__", str(tmp_path / "nothing.exe"))
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out == {"pf": True, "x86": True, "tools": False, "dots": False, "lookalike": False, "unsigned": False}, out
