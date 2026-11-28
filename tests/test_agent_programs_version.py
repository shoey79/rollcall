"""The agent updates itself, so its Programs and Features entry is given the version that's running (shown
version only: the MSI's own version number is left for installs and upgrades). Only Rollcall's own entry.

Needs PowerShell 7 (pwsh, or the PWSH environment variable); skipped without it.
"""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PWSH = os.environ.get("PWSH") or shutil.which("pwsh") or shutil.which("powershell.exe")


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_programs_and_features_shows_the_running_version():
    out = subprocess.run([PWSH, "-NoProfile", "-File", str(ROOT / "tests" / "ps" / "sync_programs_version.ps1"),
                          str(ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1")],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stderr
    lines = out.stdout.splitlines()
    assert "changed: 2" in lines
    assert "uninstall: 9.9.9 version dword: 16777276" in lines        # shown version updated, MSI's own left alone
    assert "installer: 9.9.9 dword: 16777276" in lines
    assert "others: 9 158.0" in lines                                  # another publisher's "Rollcall agent", Chrome
    assert "second run changed: 0" in lines                            # nothing written when it's already right
