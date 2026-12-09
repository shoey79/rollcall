"""A Veeam job that failed, was retried, and whose last try was stopped (owner's report, 9 Dec: the backup server
switches itself off at a set time, part-way through the retries). It's a failed backup: red, and alerted, even with
the server off. Made-up names only."""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
import types
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import agents  # noqa: E402

AGENT = APP / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if os.name == "nt" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_a_failed_run_that_will_be_retried_turns_red_if_no_retry_works():
    now = time.time()
    j = {"name": "Nightly", "result": "Failed", "retry": True, "finished": iso(now - 3600)}
    assert agents.backup_job_state(j, now) == (agents.WARN, "failed, will be retried")
    lvl, why = agents.backup_job_state({**j, "finished": iso(now - 4 * 3600)}, now)
    assert lvl == agents.CRIT and why == "failed, and no successful retry in 4 h"
    assert agents.backup_job_state({**j, "retry": False}, now) == (agents.CRIT, "failed")
    assert agents.backup_job_state({**j, "retry": False, "fails": 4}, now) == (agents.CRIT, "failed 4 times in a row")


def test_stopped_after_failures_is_a_failure_but_stopped_alone_is_not():
    now = time.time()
    lvl, why = agents.backup_job_state({"name": "Nightly", "result": "Stopped", "fails": 3, "finished": iso(now)}, now)
    assert lvl == agents.CRIT and why.startswith("failed 3 times, then the last try was stopped")
    assert agents.backup_job_state({"name": "Nightly", "result": "Stopped", "fails": 0, "finished": iso(now)}, now) == (agents.WARN, "stopped")
    assert agents.backup_job_state({"name": "Nightly", "result": "Stopped", "finished": iso(now)}, now) == (agents.WARN, "stopped")  # older agents
    assert agents.backup_job_state({"name": "Nightly", "result": "Stopped", "fails": "x", "finished": iso(now)}, now)[0] == agents.WARN


def test_the_check_and_the_report_cleaner():
    now = time.time()
    r = agents.normalize_report({"hostname": "SRV01", "checks": {"backups": {"jobs": [
        {"name": "Nightly", "result": "Stopped", "fails": 2, "finished": iso(now)},
        {"name": "Weekly", "result": "Success", "fails": "lots", "finished": iso(now)},
        {"name": "Odd", "result": "Failed", "fails": True, "retry": True, "finished": iso(now)}]}}})
    jobs = {j["name"]: j for j in r["checks"]["backups"]["jobs"]}
    assert jobs["Nightly"]["fails"] == 2 and jobs["Weekly"]["fails"] == 0 and jobs["Odd"]["fails"] == 0
    res = agents.evaluate(r, {}, now, {})
    chk = {c["key"]: c for c in res["checks"]}["backups"]
    assert chk["level"] == agents.CRIT and "Nightly: failed 2 times, then the last try was stopped" in chk["detail"]


def test_rollcall_turns_it_red_on_its_own_clock(monkeypatch):
    import main
    now = time.time()
    rep = {"checks": {"backups": {"jobs": [{"id": "j1", "name": "Nightly", "result": "Failed", "retry": True,
                                            "finished": iso(now - 4 * 3600), "session": "s1"}]}}}
    fresh = {"checks": {"backups": {"jobs": [{"id": "j2", "name": "Hourly", "result": "Failed", "retry": True,
                                              "finished": iso(now - 600), "session": "s2"}]}}}
    calls = []
    m = types.SimpleNamespace(hosts={"srv01": types.SimpleNamespace(key="srv01", name="SRV01", agent_report=rep),
                                     "srv02": types.SimpleNamespace(key="srv02", name="SRV02", agent_report=fresh),
                                     "pc01": types.SimpleNamespace(key="pc01", name="PC01", agent_report=None)})

    async def alerts(h, r):
        calls.append(("alert", h.key))

    async def reeval(h):
        calls.append(("reeval", h.key))
    m._backup_alerts, m.reevaluate = alerts, reeval
    tick = types.MethodType(main.Monitor.backup_retry_tick, m)
    asyncio.run(tick(now))
    assert calls == [("alert", "srv01"), ("reeval", "srv01")]       # the fresh failure still has time to be retried
    asyncio.run(tick(now + 60))
    assert len(calls) == 2                                             # once per failed run, not every minute


SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Reset-LogCursor', 'Get-PreviousRun', 'Get-VeeamRunIssue', 'Get-VeeamJobs', 'Limit-Text', 'ConvertTo-UtcString', 'ConvertTo-IsoText',
             'Get-VeeamLookupScript', 'Invoke-InPwsh') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$script:agentLog = @()
function Write-AgentLog($m) { $script:agentLog += $m }
function Find-Pwsh { $null }
$now = (Get-Date).ToUniversalTime()
function T([double]$h) { $now.AddHours($h).ToString('yyyy-MM-ddTHH:mm:ssZ') }
$J1 = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; $J2 = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
function Ev($id, $rec, $level, $when, [string[]]$data) {
  $xml = '<Event><EventData>' + (($data | ForEach-Object { "<Data>$_</Data>" }) -join '') + '</EventData></Event>'
  $o = [pscustomobject]@{ Id = $id; RecordId = $rec; Level = $level; TimeCreated = [DateTime]::Parse($when).ToUniversalTime(); Message = 'x'; X = $xml }
  $o | Add-Member ScriptMethod ToXml { $this.X } -PassThru
}
function S([int]$i) { '1111111{0}-1111-1111-1111-111111111111' -f $i }
$script:finished = @(
  (Ev 190 10 2 (T -6.0) @((S 1), $J1, '2', '', '', 'True', 'Nightly', "Backup job 'Nightly' finished with Failed.")),
  (Ev 190 11 2 (T -5.8) @((S 2), $J1, '2', '', '', 'True', 'Nightly', "Backup job 'Nightly' finished with Failed.")),
  (Ev 190 12 2 (T -5.6) @((S 3), $J1, '2', '', '', 'True', 'Nightly', "Backup job 'Nightly' finished with Failed.")),
  (Ev 190 13 3 (T -5.4) @((S 4), $J1, '3', '', '', 'False', 'Nightly', "Backup job 'Nightly' finished with Stopped.")),
  (Ev 190 14 2 (T -6.0) @((S 5), $J2, '2', '', '', 'True', 'Files', "Backup job 'Files' finished with Failed.")),
  (Ev 190 15 4 (T -5.9) @((S 6), $J2, '0', '', '', 'False', 'Files', "Backup job 'Files' finished with Success.")))
function Get-WinEvent { [CmdletBinding()] param($ListLog, $LogName, $FilterXPath, $MaxEvents)
  if ($ListLog) { return $true }
  if ($FilterXPath -match 'Level=2') { return @() }
  if (-not $FilterXPath -and $MaxEvents) { return @($script:finished | Sort-Object RecordId -Descending | Select-Object -First $MaxEvents) }
  return $script:finished }
function Get-Module { [CmdletBinding()] param([switch]$ListAvailable, $Name) }
$st = @{ veeam = $null; veeam_cursor = $null }
$out = @{}
$out.first = @(Get-VeeamJobs $st)
$out.again = @(Get-VeeamJobs $st)       # the same events read again: not counted twice
$out | ConvertTo-Json -Depth 8 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_counts_failed_runs_in_a_row(tmp_path):
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    for run in ("first", "again"):
        jobs = {j["name"]: j for j in out[run]}
        assert jobs["Nightly"]["result"] == "Stopped" and jobs["Nightly"]["fails"] == 3, jobs["Nightly"]
        assert jobs["Files"]["result"] == "Success" and jobs["Files"]["fails"] == 0
    lvl, why = agents.backup_job_state(jobs["Nightly"], time.time())
    assert lvl == agents.CRIT and why.startswith("failed 3 times")
