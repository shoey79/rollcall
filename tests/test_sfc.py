"""System file check (owner's request, 23 Nov): a weekly read-only sfc /verifyonly in its own scheduled task,
the result read from CBS.log; a "System files" check that's amber for violations. Windows is stood in.

Run from the repository root:  python3 -m pytest tests/test_sfc.py
"""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as A  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
PWSH = os.environ.get("PWSH") or shutil.which("pwsh")

HARNESS = r"""
$ErrorActionPreference = 'Stop'
$TaskName = 'Ping Monitor Agent'
$DataPath = '__DATA__'
$env:SystemRoot = '__ROOT__'
$global:Tasks = New-Object System.Collections.ArrayList
function ConvertTo-UtcString($Date) { ([DateTime]$Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Write-AgentLog([string]$M) { }
function Set-TaskTimeLimit($Names, $Limit) { }
function schtasks.exe { $null = $global:Tasks.Add(($args -join ' ')); $global:LASTEXITCODE = 0 }
"""


def run_ps(tmp_path, body):
    src = AGENT.read_text(encoding="utf-8-sig")
    block = re.search(r"(# System file check \(1\.0\.59\).*?)\nfunction Get-LapsStatus", src, re.S).group(1)
    data, root = tmp_path / "data", tmp_path / "win"
    data.mkdir(exist_ok=True)
    (root / "Logs" / "CBS").mkdir(parents=True, exist_ok=True)
    script = HARNESS.replace("__DATA__", str(data)).replace("__ROOT__", str(root)) + "\n" + block + "\n" + body
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr + p.stdout
    return p.stdout.strip().splitlines()[-1] if p.stdout.strip() else ""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_weekly_slot(tmp_path):
    out = run_ps(tmp_path, r"""
$c = @{ day = 0; hour = 3 }   # Sunday 03:00
$a = Get-SfcSlot $c ([DateTime]::new(2026, 11, 26, 10, 0, 0))   # a Thursday
$b = Get-SfcSlot $c ([DateTime]::new(2026, 11, 29, 2, 59, 0))   # Sunday, just before
$d = Get-SfcSlot $c ([DateTime]::new(2026, 11, 29, 3, 0, 0))    # Sunday, on the hour
"$($a.ToString('yyyy-MM-dd HH:mm'))|$($b.ToString('yyyy-MM-dd HH:mm'))|$($d.ToString('yyyy-MM-dd HH:mm'))"
""")
    assert out == "2026-11-22 03:00|2026-11-22 03:00|2026-11-29 03:00"


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_turned_on_waits_for_the_weekly_time_then_runs_and_reads_violations(tmp_path):
    # Turned on just now: not started straight away (it'd be a weekday afternoon), "never" run yet
    out = run_ps(tmp_path, r"""
$State = @{}
$c = @{ on = $true; day = [int](Get-Date).DayOfWeek; hour = (Get-Date).AddHours(-1).Hour; dism = $false; run_now = 0 }
$r = Get-SystemFileCheck $State $c
@{ r = $r; tasks = @($global:Tasks); job = $State.sfc_job } | ConvertTo-Json -Compress -Depth 5
""")
    j = json.loads(out)
    assert j["r"]["state"] == "never" and j["tasks"] == []

    # A week on (the job says it was turned on 8 days ago): due, so it starts its own task
    out = run_ps(tmp_path, r"""
$State = @{ sfc_job = (@{ state = 'never'; since = ConvertTo-UtcString ((Get-Date).AddDays(-8)) } | ConvertTo-Json -Compress) }
$c = @{ on = $true; day = [int](Get-Date).DayOfWeek; hour = (Get-Date).AddHours(-1).Hour; dism = $true; run_now = 0 }
$r = Get-SystemFileCheck $State $c
@{ r = $r; tasks = @($global:Tasks); job = $State.sfc_job; runner = (Test-Path (Join-Path $DataPath 'sfc-run.ps1')) } | ConvertTo-Json -Compress -Depth 5
""")
    j = json.loads(out)
    assert j["r"]["state"] == "running" and j["r"]["trigger"] == "schedule" and j["runner"]
    assert any("/Create /TN Ping Monitor Agent (system file check)" in t and "-Dism" in t and "/RU SYSTEM" in t for t in j["tasks"])
    assert any(t.startswith("/Run /TN Ping Monitor Agent (system file check)") for t in j["tasks"])
    job = j["job"]

    # It finished: CBS.log (local times) names two files, DISM says the store is repairable
    started = json.loads(job)["started"]
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": started, "finished": started, "sfc_exit": 0, "dism_exit": 0}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found integrity violations.\r\n".encode("utf-16-le"))
    (tmp_path / "data" / "dism-output.txt").write_text("The component store is repairable.\r\n")
    out = run_ps(tmp_path, r"""
$t = (Get-Date).AddMinutes(1).ToString('yyyy-MM-dd HH:mm:ss')
$old = (Get-Date).AddDays(-3).ToString('yyyy-MM-dd HH:mm:ss')
@("$old, Info CSI 00000001 Hashes for file member [l:9]'old01.dll' do not match.",
  "$t, Info CSI 00000002 [SR] Verifying 100 components",
  "$t, Info CSI 00000003 Hashes for file member [l:10]'scesrv.dll' do not match.",
  "$t, Info CSI 00000004 [SR] Cannot verify member file [l:9]'tquery.dll' of Microsoft-Windows-Search",
  "$t, Info CSI 00000005 [SR] Verify complete") | Set-Content (Join-Path $env:SystemRoot 'Logs\CBS\CBS.log')
$State = @{ sfc_job = '__JOB__' }
$c = @{ on = $true; day = 0; hour = 3; dism = $true; run_now = 0 }
$r = Get-SystemFileCheck $State $c
$r | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", job.replace("'", "''")))
    r = json.loads(out)
    assert r["state"] == "violations" and r["files"] == ["scesrv.dll", "tquery.dll"] and r["count"] == 2   # not the older line
    assert r["dism"]["state"] == "repairable"


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_queued_waits_for_rollcalls_go(tmp_path):
    """Agent 1.0.74: with the checks queued, the weekly time on its own doesn't start it; Rollcall's go does, once."""
    out = run_ps(tmp_path, r"""
$State = @{ sfc_job = (@{ state = 'never'; since = ConvertTo-UtcString ((Get-Date).AddDays(-8)) } | ConvertTo-Json -Compress) }
$c = @{ on = $true; day = [int](Get-Date).DayOfWeek; hour = (Get-Date).AddHours(-1).Hour; dism = $false; run_now = 0; queued = $true; go = 0 }
$wait = Get-SystemFileCheck $State $c                  # the weekly time has passed, but no go yet
$n1 = $global:Tasks.Count
$c.go = 1764150000
$r = Get-SystemFileCheck $State $c                     # its turn
$n2 = $global:Tasks.Count
$State.sfc_job = (@{ state = 'ok'; started = $r.started; finished = $r.started; trigger = 'schedule'; requested_go = 1764150000; since = $r.since } | ConvertTo-Json -Compress)
$again = Get-SystemFileCheck $State $c                 # the same go isn't run twice
@{ wait = $wait.state; n1 = $n1; r = $r; n2 = $n2; again = $again.state; n3 = $global:Tasks.Count } | ConvertTo-Json -Compress -Depth 5
""")
    j = json.loads(out)
    assert j["wait"] == "never" and j["n1"] == 0
    assert j["r"]["state"] == "running" and j["r"]["trigger"] == "schedule" and j["n2"] > 0
    assert j["again"] == "ok" and j["n3"] == j["n2"]


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_run_now_and_couldnt_run(tmp_path):
    out = run_ps(tmp_path, r"""
$State = @{}
$c = @{ on = $false; day = 0; hour = 3; dism = $false; run_now = 1764150000 }
$r = Get-SystemFileCheck $State $c
$again = Get-SystemFileCheck $State $c     # the same request isn't run twice
@{ r = $r; again = $again; n = @($global:Tasks | Where-Object { $_ -like '/Run*' }).Count; job = $State.sfc_job } | ConvertTo-Json -Compress -Depth 5
""")
    j = json.loads(out)
    assert j["r"]["state"] == "running" and j["r"]["trigger"] == "now" and j["n"] == 1
    started = json.loads(j["job"])["started"]
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": started, "finished": started, "sfc_exit": 1}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("There is a system repair pending which requires reboot to complete.\r\n".encode("utf-16-le"))
    out = run_ps(tmp_path, r"""
Set-Content (Join-Path $env:SystemRoot 'Logs\CBS\CBS.log') ''
$State = @{ sfc_job = '__JOB__' }
$r = Get-SystemFileCheck $State @{ on = $false; day = 0; hour = 3; dism = $false; run_now = 1764150000 }
$r | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", j["job"].replace("'", "''")))
    r = json.loads(out)
    assert r["state"] == "failed" and r["detail"] == "a repair is waiting for a restart"


def test_system_files_check_levels():
    clean = A.clean_sfc({"state": "violations", "started": "2026-11-22T03:00:00Z", "finished": "2026-11-22T03:21:00Z",
                         "files": ["scesrv.dll", 5], "count": 2, "dism": {"state": "repairable"}, "evil": "x"})
    assert clean["files"] == ["scesrv.dll"] and "evil" not in clean
    c = A.sfc_check(clean)
    assert c["level"] == A.WARN and "2 file(s)" in c["detail"] and "RestoreHealth" in c["detail"]
    assert A.sfc_check(A.clean_sfc({"state": "ok", "finished": "2026-11-22T03:21:00Z"}))["level"] == A.OK
    assert A.sfc_check(A.clean_sfc({"state": "failed", "detail": "a repair is waiting for a restart"}))["level"] == A.OK
    assert A.sfc_check(A.clean_sfc({"state": "never"})) is None
    # Through evaluate: the report's checks.sfc becomes a "System files" check
    out = A.evaluate({"hostname": "PC01", "os": "Windows 11", "checks": {"sfc": clean}}, {}, 1764150000.0, {})
    assert next(x for x in out["checks"] if x["key"] == "sfc")["level"] == A.WARN


def test_which_devices_run_it_and_run_now(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    sys.path.insert(0, str(ROOT / "tests"))
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "pc", "name": "PC01", "host": "10.0.1.20", "checks": []},
                                           {"id": "nas", "name": "NAS01", "host": "10.0.1.30", "checks": []}])
    m.hosts["srv"].agent_report, m.hosts["pc"].agent_report = {"workstation": False}, {"workstation": True}
    srv, pc = {"host_key": "srv", "os_family": "windows"}, {"host_key": "pc", "os_family": "windows"}
    nas = {"host_key": "nas", "os_family": "linux"}
    assert not m.sfc_config(srv)["on"]                                  # off by default
    m.opts.update(agent_sfc="servers", agent_sfc_day="wednesday", agent_sfc_hour=22)
    assert m.sfc_config(srv) == {"on": True, "day": 3, "hour": 22, "dism": False, "run_now": 0, "repair": 0, "queued": True, "go": 0}
    assert not m.sfc_config(pc)["on"] and m.sfc_config(nas) == {"on": False}
    asyncio.run(m.set_sfc(m.hosts["pc"], "on", True, False, "admin"))
    assert m.sfc_config(pc)["on"] and m.sfc_config(pc)["dism"]
    asyncio.run(m.set_sfc(m.hosts["srv"], None, None, True, "admin"))
    assert m.sfc_config(srv)["run_now"] > 0
    asyncio.run(m.set_sfc(m.hosts["pc"], "default", False, False, "admin"))
    assert m.agent_settings["hosts"]["pc"]["sfc"] == {"dism": False}


def test_details_carry_the_sfc_settings(tmp_path, monkeypatch):
    """The System files section (and its Run now) only shows when the device's details carry its sfc settings:
    they were missing from the details the dashboard asks for, so the section never appeared."""
    import time as _t
    from types import SimpleNamespace
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc", "name": "PC01", "host": "10.0.1.20", "checks": []},
                                           {"id": "nas", "name": "NAS01", "host": "10.0.1.30", "checks": []}])
    m.agents = SimpleNamespace(agents={"a1": {"host_key": "pc", "os_family": "windows"}, "a2": {"host_key": "nas", "os_family": "linux"}},
                               pending={})
    for key, aid in (("pc", "a1"), ("nas", "a2")):
        h = m.hosts[key]
        h.agent_id, h.agent_report, h.agent_seen = aid, {"hostname": key, "checks": {}}, _t.time()
    m.opts["vuln_checks"] = False
    m.software = lambda aid: None
    m.secret_findings = lambda aid: {}
    d = m.details(m.hosts["pc"], True)
    assert d["settings"]["sfc"]["on"] is False and d["settings"]["sfc"]["mode"] == "default"
    assert "sfc" not in m.details(m.hosts["nas"], True)["settings"]


# -- Repair (owner's request, 30 Nov; agent 1.0.68) ---------------------------------------------------------

@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_repair_runs_once_then_reads_what_was_repaired(tmp_path):
    # Asked to repair (and a Run now asked before it): one task, the repair, with DISM's RestoreHealth then sfc /scannow
    out = run_ps(tmp_path, r"""
$State = @{ sfc_job = (@{ state = 'violations'; started = '2026-11-29T03:00:00Z'; trigger = 'schedule'; requested_now = 0; since = '2026-11-01T00:00:00Z' } | ConvertTo-Json -Compress) }
$c = @{ on = $true; day = 0; hour = 3; dism = $false; run_now = 1764150000; repair = 1764150100 }
$r = Get-SystemFileCheck $State $c
$again = Get-SystemFileCheck $State $c
$runner = Get-Content (Join-Path $DataPath 'sfc-run.ps1') -Raw
@{ r = $r; again = $again; tasks = @($global:Tasks); job = $State.sfc_job; restore = $runner.Contains("'/RestoreHealth'"); scannow = $runner.Contains("'/scannow'") } | ConvertTo-Json -Compress -Depth 5
""")
    j = json.loads(out)
    assert j["r"]["state"] == "running" and j["r"]["trigger"] == "repair" and j["again"]["state"] == "running"
    assert j["restore"] and j["scannow"]
    creates = [t for t in j["tasks"] if t.startswith("/Create")]
    assert len(creates) == 1 and "-Repair" in creates[0] and "-Dism" not in creates[0] and "/RU SYSTEM" in creates[0]
    assert len([t for t in j["tasks"] if t.startswith("/Run")]) == 1
    job = json.loads(j["job"])
    assert job["requested_repair"] == 1764150100 and job["requested_now"] == 1764150000   # the Run now isn't run after it

    # Done: sfc fixed two files, DISM restored the store
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": job["started"], "finished": job["started"], "sfc_exit": 0, "dism_exit": 0}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found corrupt files and successfully repaired them.\r\n".encode("utf-16-le"))
    (tmp_path / "data" / "dism-output.txt").write_text("The restore operation completed successfully.\r\nThe operation completed successfully.\r\n")
    out = run_ps(tmp_path, r"""
$t = (Get-Date).AddMinutes(1).ToString('yyyy-MM-dd HH:mm:ss')
@("$t, Info CSI 00000002 Hashes for file member [l:10]'scesrv.dll' do not match.",
  "$t, Info CSI 00000003 Hashes for file member [l:9]'tquery.dll' do not match.",
  "$t, Info CSI 00000004 [SR] Repair complete") | Set-Content (Join-Path $env:SystemRoot 'Logs\CBS\CBS.log')
$State = @{ sfc_job = '__JOB__' }
$c = @{ on = $true; day = 0; hour = 3; dism = $false; run_now = 1764150000; repair = 1764150100 }
$r = Get-SystemFileCheck $State $c
@{ r = $r; job = $State.sfc_job; n = @($global:Tasks).Count } | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", j["job"].replace("'", "''")))
    k = json.loads(out)
    r = k["r"]
    assert r["state"] == "repaired" and r["trigger"] == "repair" and r["files"] == ["scesrv.dll", "tquery.dll"]
    assert r["dism"]["state"] == "restored" and k["n"] == 0                     # and it isn't started again
    assert json.loads(k["job"])["requested_repair"] == 1764150100


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_repair_that_couldnt_fix_everything(tmp_path):
    job = json.dumps({"state": "running", "started": "2026-11-30T10:00:00Z", "trigger": "repair", "requested_now": 0,
                      "requested_repair": 1764150100, "since": "2026-11-01T00:00:00Z"})
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": "2026-11-30T10:00:00Z", "finished": "2026-11-30T10:40:00Z", "sfc_exit": 0, "dism_exit": 0}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found corrupt files but was unable to fix some of them.\r\n".encode("utf-16-le"))
    (tmp_path / "data" / "dism-output.txt").write_text("Error: 0x800f081f\r\nThe source files could not be found.\r\n")
    out = run_ps(tmp_path, r"""
$t = ([DateTime]::Parse('2026-11-30T10:05:00Z')).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss')
@("$t, Info CSI 00000002 Hashes for file member [l:10]'scesrv.dll' do not match.",
  "$t, Info CSI 00000003 [SR] Cannot repair member file [l:9]'tquery.dll' of Microsoft-Windows-Search",
  "$t, Info CSI 00000004 [SR] Repair complete") | Set-Content (Join-Path $env:SystemRoot 'Logs\CBS\CBS.log')
$State = @{ sfc_job = '__JOB__' }
$r = Get-SystemFileCheck $State @{ on = $false; day = 0; hour = 3; dism = $false; run_now = 0; repair = 1764150100 }
$r | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", job))
    r = json.loads(out)
    assert r["state"] == "violations" and r["files"] == ["tquery.dll"] and r["count"] == 1 and "couldn't fix" in r["detail"]
    assert r["dism"]["state"] == "no_source"
    c = A.sfc_check(A.clean_sfc(r))
    assert c["level"] == A.WARN and "after a repair" in c["detail"] and "couldn't find the files" in c["detail"]


def test_repaired_check_and_running_wording():
    c = A.sfc_check(A.clean_sfc({"state": "repaired", "trigger": "repair", "finished": "2026-11-30T10:40:00Z", "files": ["a.dll"], "count": 1,
                                 "dism": {"state": "restored"}}))
    assert c["level"] == A.OK and "Repaired 1 file(s)" in c["detail"] and "restart" in c["detail"]
    assert A.sfc_check(A.clean_sfc({"state": "running", "trigger": "repair", "started": "2026-11-30T10:00:00Z"}))["detail"].startswith("Repairing now")
    assert "Use Repair" in A.sfc_check(A.clean_sfc({"state": "violations", "count": 1}))["detail"]


sys.path.insert(0, str(ROOT / "tests"))
from test_logsearch import ui  # noqa: E402,F401  (the fixture: a Monitor and its web app)


def test_repair_over_the_web(ui):
    """Repair is asked for once, by an editor, only on a Windows agent new enough whose last check found something."""
    import asyncio
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui
    h = m.hosts["k-rds01"]
    from types import SimpleNamespace
    h.agent_id = "a1"
    m.agents = SimpleNamespace(agents={}, pending={})
    m.agents.agents["a1"] = {"host_key": "k-rds01", "os_family": "windows", "agent_version": "1.0.67"}
    h.agent_report = {"hostname": "RDS01", "checks": {"sfc": {"state": "ok"}}}

    async def go():
        async with TestClient(TestServer(app)) as c:
            ask = lambda who="editor": c.post("/api/hosts/k-rds01/agent/sfc", json={"repair": True}, headers=AS[who])  # noqa: E731
            assert (await ask("user")).status in (401, 403)
            r = await ask()
            assert r.status == 400 and "2.0.0" in (await r.json())["error"]   # Agent 2.0: one rule
            m.agents.agents["a1"]["agent_version"] = "2.0.0"
            r = await ask()
            assert r.status == 400 and "nothing to repair" in (await r.json())["error"]
            h.agent_report["checks"]["sfc"] = {"state": "running"}
            assert (await ask()).status == 409
            h.agent_report["checks"]["sfc"] = {"state": "violations", "count": 2}
            r = await ask()
            assert r.status == 200
            assert m.sfc_config({**m.agents.agents["a1"]})["repair"] > 0
            h.agent_report["checks"]["sfc"] = {"state": "ok", "dism": {"state": "repairable"}}
            assert (await ask()).status == 200                                       # the store alone is enough
    asyncio.run(go())



# -- Files that don't count (owner's request, 30 Nov) ------------------------------------------------------

def test_ignored_files_dont_count():
    v = {"state": "violations", "finished": "2026-11-29T03:20:00Z", "files": ["LServer_PKConfig.xml", "tls_branding_config.xml"], "count": 2}
    c = A.sfc_check(A.clean_sfc(v), list(A.SFC_DEFAULT_IGNORE))
    assert c["level"] == A.OK and c["detail"].startswith("Only ignored files don't match")
    assert A.sfc_check(A.clean_sfc(v), [])["level"] == A.WARN                                   # the list emptied: it counts
    # One real file among them: amber, counting only that one, and saying the rest are ignored
    c = A.sfc_check(A.clean_sfc({**v, "files": v["files"] + ["scesrv.dll"], "count": 3}), list(A.SFC_DEFAULT_IGNORE))
    assert c["level"] == A.WARN and "in 1 file(s)" in c["detail"] and "2 ignored" in c["detail"]
    # This device's own list, case and * too
    c = A.sfc_check(A.clean_sfc({**v, "files": ["scesrv.dll", "TQuery.DLL"]}), [], ["SCESRV.dll", "tq*"])
    assert c["level"] == A.OK
    # More files than were listed (the agent lists 30): the unlisted ones still count
    c = A.sfc_check(A.clean_sfc({**v, "count": 40}), list(A.SFC_DEFAULT_IGNORE))
    assert c["level"] == A.WARN and "in 38 file(s)" in c["detail"]
    # A damaged store still counts with only ignored files
    c = A.sfc_check(A.clean_sfc({**v, "dism": {"state": "repairable"}}), list(A.SFC_DEFAULT_IGNORE))
    assert c["level"] == A.WARN and "component store damaged" in c["detail"]
    assert A.sfc_ignored("C:\\Windows\\System32\\tls_branding_config.xml", A.SFC_DEFAULT_IGNORE, []) == "settings"
    assert A.sfc_ignored("x.dll", ["x.dll"], ["X.DLL"]) == "device"


def test_evaluate_uses_both_lists():
    rep = {"hostname": "SRV01", "checks": {"sfc": {"state": "violations", "finished": "2026-11-29T03:20:00Z",
                                                   "files": ["tls_branding_config.xml", "scesrv.dll"], "count": 2}}}
    lvl = lambda opts, st=None: next(c for c in A.evaluate(rep, opts, settings=st)["checks"] if c["key"] == "sfc")["level"]  # noqa: E731
    assert lvl({}) == A.WARN                                         # the defaults apply when the option isn't set
    assert lvl({}, {"sfc_ignore": ["scesrv.dll"]}) == A.OK
    assert lvl({"agent_sfc_ignore": []}, {"sfc_ignore": ["scesrv.dll"]}) == A.WARN


def test_ignore_over_the_web(ui):
    import asyncio
    from types import SimpleNamespace
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui
    h = m.hosts["k-rds01"]
    h.agent_id = "a1"
    m.agents = SimpleNamespace(agents={"a1": {"host_key": "k-rds01", "os_family": "windows", "agent_version": "2.0.0"}}, pending={})
    h.agent_report = {"hostname": "RDS01", "checks": {"sfc": {"state": "violations", "files": ["LServer_PKConfig.xml", "scesrv.dll"], "count": 2}}}
    seen = []

    async def reeval(host):
        seen.append(host.key)
    m.reevaluate = reeval

    async def go():
        async with TestClient(TestServer(app)) as c:
            url = "/api/hosts/k-rds01/agent/sfc"
            assert (await c.post(url, json={"ignore": "scesrv.dll"}, headers=AS["user"])).status in (401, 403)
            assert (await c.post(url, json={"ignore": "a\nb"}, headers=AS["editor"])).status == 400
            assert (await c.post(url, json={"ignore": "scesrv.dll"}, headers=AS["editor"])).status == 200
            assert (await c.post(url, json={"ignore": "SCESRV.DLL"}, headers=AS["editor"])).status == 200     # not twice
            assert m.agent_settings["hosts"]["k-rds01"]["sfc"]["ignore"] == ["SCESRV.DLL"]
            assert m._host_settings(h)["sfc_ignore"] == ["SCESRV.DLL"] and seen == ["k-rds01", "k-rds01"]
            # Only ignored files left: nothing to repair
            r = await c.post(url, json={"repair": True}, headers=AS["editor"])
            assert r.status == 400 and "nothing to repair" in (await r.json())["error"]
            assert (await c.post(url, json={"unignore": "scesrv.dll"}, headers=AS["editor"])).status == 200
            assert "sfc" not in m.agent_settings["hosts"]["k-rds01"]
            assert (await c.post(url, json={"repair": True}, headers=AS["editor"])).status == 200
    asyncio.run(go())


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_newer_windows_driver_lines_name_the_file(tmp_path):
    """Windows 11 24H2 / Server 2025 log a corrupt driver as "DEPLOY [Pnp] Corrupt file: <path>", not under [SR]
    (owner's report, 8 Dec: violations with no file named). The file is named; a repair's "Repaired file" counts."""
    started = "2026-12-08T08:00:00Z"
    job = json.dumps({"state": "running", "trigger": "schedule", "started": started})
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": started, "finished": started, "sfc_exit": 0}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found integrity violations.\r\n".encode("utf-16-le"))
    body = r"""
$t = (Get-Date).AddMinutes(1).ToString('yyyy-MM-dd HH:mm:ss')
@("$t, Info CSI 00000002 [SR] Verifying 100 components",
  "$t, Info DEPLOY [Pnp] Corrupt file: C:\WINDOWS\System32\drivers\bthmodem.sys",
  "$t, Info CSI 00000005 [SR] Verify complete") | Set-Content (Join-Path $env:SystemRoot 'Logs\CBS\CBS.log')
$job = '__JOB__' | ConvertFrom-Json
Get-SfcVerdict $job (Get-Content (Join-Path $DataPath 'sfc-result.json') -Raw | ConvertFrom-Json) | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", job)
    r = json.loads(run_ps(tmp_path, body))
    assert r["state"] == "violations" and r["files"] == [r"C:\WINDOWS\System32\drivers\bthmodem.sys"] and r["count"] == 1, r
    # The repair: corrupt, then repaired
    job = json.dumps({"state": "running", "trigger": "repair", "started": started})
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found corrupt files and successfully repaired them.\r\n".encode("utf-16-le"))
    r = json.loads(run_ps(tmp_path, body.replace(job.replace('"repair"', '"schedule"'), job).replace(
        '"$t, Info CSI 00000005', '"$t, Info DEPLOY [Pnp] Repaired file: C:\\WINDOWS\\System32\\drivers\\bthmodem.sys",\n  "$t, Info CSI 00000005')))
    assert r["state"] == "repaired" and r["files"] == [r"C:\WINDOWS\System32\drivers\bthmodem.sys"], r


def test_violations_with_no_file_named_can_still_be_repaired():
    html = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert '(sf.state === "violations" && (left > 0 || !files.length))' in html


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_details_in_a_compressed_cbspersist_cab_are_read(tmp_path):
    """A long scan fills CBS.log; Windows renames it CbsPersist_<time>.log and then compresses that into a .cab,
    sometimes before the agent reads it (owner's report, 8 Dec: Windows 10 machines, violations with no file named).
    The .cab is unpacked with expand.exe (stood in here), read, and the copy deleted."""
    started = "2026-12-08T08:00:00Z"
    job = json.dumps({"state": "running", "trigger": "schedule", "started": started})
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / "sfc-result.json").write_text(json.dumps({"started": started, "finished": started, "sfc_exit": 0}))
    (tmp_path / "data" / "sfc-output.txt").write_bytes("Windows Resource Protection found integrity violations.\r\n".encode("utf-16-le"))
    body = r"""
function expand.exe { $leaf = [IO.Path]::GetFileNameWithoutExtension($args[0]); Copy-Item ($args[0] -replace '\.cab$', '.src') (Join-Path $args[2] "$leaf.log") }
$t = (Get-Date).AddMinutes(1).ToString('yyyy-MM-dd HH:mm:ss')
$dir = Join-Path $env:SystemRoot 'Logs\CBS'
@("$t, Info CSI 00000002 [SR] Verifying 100 components",
  "$t, Info CSI 00000003 Hashes for file member [l:12]'srmclient.dll' do not match.") | Set-Content (Join-Path $dir 'CbsPersist_20261208081500.src')
Set-Content (Join-Path $dir 'CbsPersist_20261208081500.cab') 'packed'
@("$t, Info CSI 00000009 [SR] Verify complete") | Set-Content (Join-Path $dir 'CBS.log')
$job = '__JOB__' | ConvertFrom-Json
$v = Get-SfcVerdict $job (Get-Content (Join-Path $DataPath 'sfc-result.json') -Raw | ConvertFrom-Json)
@{ v = $v; left = (Test-Path (Join-Path $DataPath 'cbs-unpacked')) } | ConvertTo-Json -Compress -Depth 5
""".replace("__JOB__", job)
    r = json.loads(run_ps(tmp_path, body))
    assert r["v"]["state"] == "violations" and r["v"]["files"] == ["srmclient.dll"], r
    assert r["left"] is False   # the unpacked copy is gone
