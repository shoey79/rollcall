"""The Windows agent's side of other event logs: the text it checks Rollcall's signature against (the same bytes the
add-on signs), what it accepts, what it never sends, and its limits. Event reads are stand-ins.

Needs PowerShell 7 (pwsh, or the PWSH environment variable); skipped without it.
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import eventlogs  # noqa: E402

PWSH = os.environ.get("PWSH") or shutil.which("pwsh") or shutil.which("powershell.exe")


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_agent_event_logs():
    p = subprocess.run([PWSH, "-NoProfile", "-File", str(ROOT / "tests" / "ps" / "eventlogs_agent.ps1"),
                        str(ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1")], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    conf = eventlogs.agent_conf({"agent_event_logs": ["Microsoft-Windows-AppLocker/EXE and DLL|ids|8003,8004|",
                                                      "Microsoft-Windows-TaskScheduler/Operational|problems||"]})
    assert out["text"] == eventlogs.sign_text(conf).decode()        # what's signed is what's checked, byte for byte
    assert out["empty"] == eventlogs.sign_text([]).decode()
    assert out["cleaned"] == ["Microsoft-Windows-AppLocker/EXE and DLL|ids|8003,8004", "Microsoft-Windows-TaskScheduler/Operational|problems|"]
    assert out["hidden"] == "Invoke-Thing -Password (hidden) password=(hidden) token: (hidden) The password expired."
    assert out["hidden"] == eventlogs.hide("Invoke-Thing -Password Hunter2; password=Hunter2 token: abc. The password expired.")  # same as Rollcall
    assert out["count"] == 101 and out["more"] == 5                  # 100 from AppLocker (5 more not sent), 1 from PowerShell
    assert out["ps_ids"] == [4100] and out["ps_msg"] == "Error: -Password (hidden) failed"   # never the script block
    assert out["fields"]["ClientSecret"] == "(hidden)" and out["fields"]["FilePath"] == "C:\\BAD.EXE"
    asked = out["asked"]
    assert asked[0] == "Microsoft-Windows-AppLocker/EXE and DLL ids=8003,8004 levels= cursor=elog:Microsoft-Windows-AppLocker/EXE and DLL scan=20000"
    assert asked[1].startswith("Microsoft-Windows-PowerShell/Operational ids= levels=1,2,3")
    assert out["errs"] in ([], None) and out["scan_after"] == 200000  # a log this computer lacks isn't an error; limit put back
