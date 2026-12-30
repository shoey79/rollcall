"""An installer with exit codes of its own (Windows agent 2.1.41, owner 30 Dec: Veeam Agent updated, but Rollcall said
"Failed: the installer ended with code 1000", which is Veeam's code for success): what Windows then lists decides.

Run from the repository root:  python3 -m pytest tests/test_installer_own_codes.py
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

PS = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")


def _fn(name):
    i = PS.index(f"function {name}(")
    j = PS.index("\n}\n", i)
    return PS[i:j + 3]


@pytest.mark.skipif(not shutil.which("pwsh"), reason="needs PowerShell")
def test_listed_version_decides():
    script = "\n".join([_fn("Test-SameVersion"), _fn("Test-AppNowAt").replace("Start-Sleep -Seconds 5", ""), r"""
function Get-InstalledApps { @(
  @{ name = 'Veeam Agent for Microsoft Windows'; version = '13.0.1.1009'; scope = 'machine' },
  @{ name = 'Some Tool'; version = '2.0'; scope = 'user' }) }
$r = @(
  (Test-AppNowAt 'Veeam Agent for Microsoft Windows' '13.0.1.1009'),
  (Test-AppNowAt 'Veeam Agent for Microsoft Windows' '13.0.1.1009.0'),
  (Test-AppNowAt 'Veeam Agent for Microsoft Windows' '13.1.0.100'),
  (Test-AppNowAt 'Some Tool' '2.0'),
  (Test-AppNowAt 'Other' '13.0.1.1009'),
  (Test-SameVersion '13.0.1' '13.0.1.1009'),
  (Test-SameVersion '13.10' '13.1'))
$r -join ','
"""])
    out = subprocess.run(["pwsh", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=60)
    assert out.stdout.strip() == "True,True,False,False,False,True,False", out.stdout + out.stderr


def test_used_after_an_unknown_code():
    i = PS.index('if ($code -eq 3010 -or $code -eq 1641) { return @{ state = \'done\'; detail = "Installed $name $([string]$A.version); it needs')
    assert "Test-AppNowAt $name ([string]$A.version)" in PS[i:i + 600]
    assert "$AgentVersion = '2.1.43'" in PS
