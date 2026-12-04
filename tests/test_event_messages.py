"""System and Application errors (owner's request, 4 Dec): the agent cut each message at 300 characters, so a long one
(e.g. NETLOGON 5719's) couldn't be read. It now sends the whole message, lines kept and passwords hidden, and the
Events tab folds a long one so it can be expanded."""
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
foreach ($n in 'Limit-Lines', 'Hide-Secrets') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$msg = "This computer was not able to set up a secure session with a domain controller in domain CONTOSO due to the following:`r`nAn internal error occurred.`r`n`r`n`r`n`r`nThis may lead to authentication problems.   Make sure that this computer is connected to the network. If the problem persists, please contact your domain administrator.`r`n`r`nADDITIONAL INFO`r`nIf this computer is a domain controller for the specified domain, it sets up the secure session to the primary domain controller emulator in the specified domain. Otherwise, this computer sets up the secure session to any domain controller in the specified domain. password=Hunter2"
@{ whole = (Limit-Lines (Hide-Secrets $msg) 2000); short = (Limit-Lines ('x' * 50) 20) } | ConvertTo-Json -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_whole_message_is_sent_lines_kept():
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", SCRIPT.replace("__AGENT__", str(AGENT).replace("'", "''"))],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout.strip().splitlines()[-1])
    w = out["whole"]
    assert len(w) > 300 and "any domain controller in the specified domain" in w
    assert "\r" not in w and "\n\n\n" not in w and w.startswith("This computer") and "\nADDITIONAL INFO\n" in w
    assert "problems. Make sure" in w                       # runs of spaces squeezed
    assert "Hunter2" not in w and "password=(hidden)" in w
    assert len(out["short"]) == 20 and out["short"].endswith("…")


def test_the_events_tab_folds_long_messages():
    html = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert "${foldMsg(x.message)}" in html and "function foldMsg(m)" in html


def test_system_files_repaired_then_restarted():
    """Owner's request, 4 Dec: after a Repair, "restart the device to finish" stayed until the next scan, however
    many times the computer had restarted. Its uptime says whether it has."""
    sys.path.insert(0, str(ROOT / "rollcall" / "app"))
    import agents as agentlib
    import time
    now = time.time()
    fin = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - 3 * 86400))
    sfc = {"state": "repaired", "count": 2, "finished": fin, "trigger": "repair"}
    assert agentlib.sfc_check(sfc)["detail"].endswith("restart the device to finish")                       # boot not known
    assert agentlib.sfc_check(sfc, boot=now - 4 * 86400)["detail"].endswith("restart the device to finish")  # not since
    c = agentlib.sfc_check(sfc, boot=now - 86400)
    assert c["level"] == agentlib.OK and c["detail"].endswith("restarted since, so it's done")
    # Through evaluate(), from the report's uptime
    rep = agentlib.normalize_report({"hostname": "PC01", "os_family": "windows", "uptime_s": 3600, "checks": {"sfc": sfc}})
    r = agentlib.evaluate(rep, {"agent_sfc_ignore": []}, now=now, settings={})
    assert next(x for x in r["checks"] if x["key"] == "sfc")["detail"].endswith("restarted since, so it's done")
    html = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert "restarted since, so it's done" in html
