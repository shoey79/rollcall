"""Failed logons with no account name (owner, 21 Dec): Windows leaves the name out of some 4625 events (a NULL SID,
e.g. when the account is disabled), as Exchange's mailbox assistants make every few hours for a mailbox whose account
is disabled. Rollcall says so, with which account asked, rather than showing "?" or nothing. Made-up names only."""
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents  # noqa: E402
import overview as ov  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
WIN_PS = shutil.which("powershell.exe") if os.name == "nt" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")
NOW = time.time()

EXCH = {"account": "", "source": "EXCH01", "count": 3, "reason": "account disabled", "type": "network",
        "via": "Kerberos, MSExchangeMailboxAssistants.exe", "asked_by": "CONTOSO\\EXCH01$"}


def test_the_overview_card_keeps_an_unnamed_account_apart_and_says_why():
    hosts = [{"key": "exch01", "name": "EXCH01", "security": [],
              "failed_logons": [{"_rx": NOW - 600, "count": 3, "top": [EXCH]},
                                {"_rx": NOW - 7200, "count": 2, "top": [{"account": "CONTOSO\\jsmith", "source": "192.168.1.20", "count": 2,
                                                                         "reason": "wrong password"}]}]}]
    s = ov.signins(hosts, NOW, True)
    assert s["total"] == 5
    t = s["top"][0]
    assert t["account"] == "" and t["asked_by"] == "CONTOSO\\EXCH01$" and t["reason"] == "account disabled" and t["locked"] is False
    assert "MSExchangeMailboxAssistants" in t["via"]


def test_the_server_keeps_who_asked():
    r = agents.normalize_report({"hostname": "EXCH01", "os_family": "windows", "collected": "2026-12-21T10:00:00Z",
                                 "security": {"failed_logons": {"count": 3, "top": [dict(EXCH, extra="dropped")]}}})
    top = r["security"]["failed_logons"]["top"][0]
    assert top["asked_by"] == "CONTOSO\\EXCH01$" and "extra" not in top


def test_the_page_names_it_and_explains_exchange():
    assert "const failedAcct = t =>" in PAGE and "No account name (Windows didn't record it)" in PAGE
    assert "Exchange trying a mailbox whose account is disabled" in PAGE
    assert "${esc(failedAcct(t))}" in PAGE and 'esc(t.account)} from ${esc(t.source)}' not in PAGE


SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Get-SecurityReport', 'Get-EventFields') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$SecurityIds = @{}
function ConvertTo-UtcString($d) { 'x' }
function Add-CollectorError($n, $e) { Write-Host "ERR $n $e" }
function Ev([hashtable]$d) {
  $data = ($d.GetEnumerator() | ForEach-Object { "<Data Name='$($_.Key)'>$([Security.SecurityElement]::Escape([string]$_.Value))</Data>" }) -join ''
  $o = [pscustomobject]@{ Id = 4625; Xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>$data</EventData></Event>" }
  $o | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $this.Xml }
  $o
}
$script:evs = @(
  (Ev @{ TargetUserSid = 'S-1-0-0'; TargetUserName = ''; TargetDomainName = ''; SubjectUserName = 'EXCH01$'; SubjectDomainName = 'CONTOSO'
         Status = '0xc000006e'; SubStatus = '0xc0000072'; LogonType = '3'; AuthenticationPackageName = 'Kerberos'
         ProcessName = 'C:\Program Files\Microsoft\Exchange Server\V15\Bin\MSExchangeMailboxAssistants.exe'; WorkstationName = 'EXCH01'; IpAddress = '-' }),
  (Ev @{ TargetUserSid = 'S-1-0-0'; TargetUserName = ''; TargetDomainName = ''; SubjectUserName = 'EXCH01$'; SubjectDomainName = 'CONTOSO'
         Status = '0xc000006e'; SubStatus = '0xc0000072'; LogonType = '3'; AuthenticationPackageName = 'Kerberos'
         ProcessName = 'C:\Program Files\Microsoft\Exchange Server\V15\Bin\MSExchangeMailboxAssistants.exe'; WorkstationName = 'EXCH01'; IpAddress = '-' }),
  (Ev @{ TargetUserSid = 'S-1-5-21-1-2-3-1105'; TargetUserName = ''; TargetDomainName = ''; SubjectUserName = '-'; Status = '0xc000006d'; SubStatus = '0xc000006a'
         LogonType = '3'; IpAddress = '192.168.1.20' }),
  (Ev @{ TargetUserSid = 'S-1-0-0'; TargetUserName = 'jsmith'; TargetDomainName = 'CONTOSO'; SubjectUserName = '-'; Status = '0xc000006d'; SubStatus = '0xc000006a'
         LogonType = '3'; IpAddress = '192.168.1.21' })
)
function Get-NewEvents { $script:evs }
$r = Get-SecurityReport @{} (Get-Date)
$r.failed_logons | ConvertTo-Json -Depth 5 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_says_who_asked_when_windows_leaves_the_name_out(tmp_path):
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["count"] == 4
    top = {(t["account"], t["source"]): t for t in out["top"]}
    exch = top[("", "EXCH01")]
    assert exch["count"] == 2 and exch["asked_by"] == "CONTOSO\\EXCH01$" and exch["reason"] == "account disabled"
    assert exch["via"] == "Kerberos, MSExchangeMailboxAssistants.exe"
    # a SID with no name: its name where Windows can find it, else the SID itself; never blank
    sid = next(t for (a, s), t in top.items() if s == "192.168.1.20")
    assert sid["account"] and sid["asked_by"] == ""
    assert top[("CONTOSO\\jsmith", "192.168.1.21")]["asked_by"] == ""


def test_the_agent_is_still_ascii_and_newer():
    src = AGENT.read_text(encoding="utf-8")
    import re
    ver = tuple(int(x) for x in re.search(r"\$AgentVersion = '([\d.]+)'", src).group(1).split("."))
    assert all(ord(ch) < 128 for ch in src) and ver >= (1, 0, 109)
