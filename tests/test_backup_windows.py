"""Backup windows (owner's request, 4 Dec): file servers log DFS-R "connection interrupted / restored" every night
while Veeam snapshots them. The Windows agent on the Veeam server reads when each job started (event 110) and when
each VM's task in it finished (event 150); Rollcall matches the VMs to its devices and treats what happens to a
device while it's being backed up as expected: labelled and muted, not alerted, as long as it recovers. Veeam itself
is stood in; names are made up."""
import asyncio
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as agentlib  # noqa: E402
import backupwin as bw  # noqa: E402
import main  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from test_ip_change_and_acks import monitor  # noqa: E402

Z = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731


def nights(now, days=5, start_h=0, length=41 * 60, vms=("FS01", "FS02"), job="File servers"):
    """A nightly job's windows over the last few days, at start_h local time."""
    lt = time.localtime(now)
    midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    out = []
    for d in range(days, 0, -1):
        s = midnight - d * 86400 + start_h * 3600
        for i, vm in enumerate(vms):
            out.append({"vm": vm, "job": job, "start": Z(s), "end": Z(s + length - (len(vms) - 1 - i) * 600), "state": "Success"})
    return out

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if sys.platform == "win32" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Reset-LogCursor', 'Get-PreviousRun', 'Get-VeeamRunIssue', 'Get-VeeamJobs', 'Limit-Text', 'ConvertTo-UtcString', 'ConvertTo-IsoText') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  if ($f) { . ([scriptblock]::Create($f.Extent.Text)) }
}
$script:agentLog = @()
function Write-AgentLog($m) { $script:agentLog += $m }
$now = (Get-Date).ToUniversalTime()
function T([double]$m) { $now.AddMinutes($m).ToString('yyyy-MM-ddTHH:mm:ssZ') }
$J1 = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; $J2 = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
function Ev($id, $rec, $when, [string[]]$data) {
  $xml = '<Event><EventData>' + (($data | ForEach-Object { "<Data>$_</Data>" }) -join '') + '</EventData></Event>'
  $o = [pscustomobject]@{ Id = $id; RecordId = $rec; Level = 4; TimeCreated = [DateTime]::Parse($when).ToUniversalTime(); Message = ''; X = $xml }
  $o | Add-Member ScriptMethod ToXml { $this.X } -PassThru
}
$script:events = @(
  (Ev 110 1 (T -60) @('s1', $J1, "Backup job 'File servers' started.")),
  (Ev 150 2 (T -55) @('s1', $J1, 'VM "FS01" task has finished with "Success" state.')),
  (Ev 150 3 (T -41) @('s1', $J1, "VM 'FS02' task has finished with 'Warning' state.")),
  (Ev 190 4 (T -40) @('s1', $J1, '0', '', '', 'False', 'File servers', "Backup job 'File servers' finished with Success.")),
  (Ev 110 5 (T -10) @('s2', $J2, "Backup job 'SQL' started.")))
$script:next = @((Ev 150 6 (T -2) @('s2', 'not-an-id', 'VM "SQL01" task has finished with "Success" state.')))
function Get-WinEvent { [CmdletBinding()] param($ListLog, $LogName, $FilterXPath, $MaxEvents)
  if ($ListLog) { return $true }; return $script:events }
$st = @{ veeam = $null; veeam_cursor = $null; veeam_win = $null }
$out = @{}
$out.jobs = @(Get-VeeamJobs $st)
$out.first = $script:veeamWindows
# The next run: only the new event (the cursor moved on); the window is still kept from the state
$script:events = $script:next
$out.second = $script:veeamWindows = $null
$null = @(Get-VeeamJobs $st)
$out.second = $script:veeamWindows
$out.log = $script:agentLog
$out | ConvertTo-Json -Depth 8 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_reads_each_vms_backup_window():
    script = SCRIPT.replace("__AGENT__", str(AGENT).replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WIN_PS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=180, env=env)
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["log"] == [], out["log"]
    assert [j["name"] for j in out["jobs"]] == ["File servers"]                       # job results as before
    w1 = out["first"]
    assert [(w["vm"], w["job"], w["state"]) for w in w1["windows"]] == [("FS01", "File servers", "Success"), ("FS02", "File servers", "Warning")]
    assert all(w["start"] < w["end"] for w in w1["windows"]) and w1["windows"][0]["start"] == w1["windows"][1]["start"]
    assert [r["job"] for r in w1["running"]] == ["SQL"]                                  # started, not finished
    w2 = out["second"]
    # The SQL VM's event doesn't carry the job's ID: it goes with the job still running
    assert [(w["vm"], w["job"]) for w in w2["windows"]] == [("FS01", "File servers"), ("FS02", "File servers"), ("SQL01", "SQL")]
    assert [r["job"] for r in w2["running"]] == ["SQL"]
    # The add-on keeps what it's sent, in shape
    rep = agentlib.normalize_report({"hostname": "VBR01", "os_family": "windows", "checks": {"backups": {"jobs": out["jobs"], "windows": w2}}})
    assert [w["vm"] for w in rep["checks"]["backups"]["windows"]["windows"]] == ["FS01", "FS02", "SQL01"]


def test_windows_kept_matched_and_learned():
    now = time.time()
    st = bw.new_store()
    data = {"windows": nights(now), "running": []}
    assert bw.merge(st, "vbr", data, now) is True and bw.merge(st, "vbr", data, now) is False   # nothing new the second time
    idx = bw.index(st)
    assert idx["fs01"] == "fs01"
    st2 = bw.new_store()
    bw.merge(st2, "vbr", {"windows": [{**w, "vm": "FS01.contoso.local"} for w in data["windows"]] + [
        {"vm": "SRV09 (old)", "job": "x", "start": Z(now - 100), "end": Z(now - 50)}]}, now)
    assert bw.index(st2)["fs01"] == "fs01.contoso.local" and bw.index(st2)["srv09"] == "srv09 (old)"
    wins = bw.windows(st, "fs01", now)
    u = bw.usual(wins, now)
    assert u and u["start"] == 0 and u["job"] == "File servers" and u["days"] == 5
    last = wins[-1]
    assert bw.label_at(wins, u, last[0] + 180, now) == "File servers backup"            # in it
    assert bw.label_at(wins, u, last[1] + 600, now) == "File servers backup"            # 10 minutes after: still
    assert bw.label_at(wins, None, last[1] + 3600, now) is None                         # an hour after: not
    # Tonight, before the Veeam server says the job's started: its usual time counts
    lt = time.localtime(now)
    tonight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 3, 0, 0, 0, -1))
    assert bw.label_at(wins, u, tonight, now) == "usual backup time (File servers)"
    assert bw.label_at(wins, u, tonight + 6 * 3600, now) is None
    # A job running now that backed it up before: an open window until its task finishes
    bw.merge(st, "vbr", {"windows": data["windows"], "running": [{"job": "File servers", "start": Z(now - 300)}]}, now)
    w = bw.windows(st, "fs01", now)
    assert w[-1][1] is None and bw.label_at(w, None, now - 60, now) == "File servers backup"
    assert bw.describe(w, u, now)["running"]["job"] == "File servers"
    assert bw.windows(st, "nope", now) == []
    # Older than 8 days: dropped
    old = {"windows": [{"vm": "OLD1", "job": "j", "start": Z(now - 9 * 86400), "end": Z(now - 9 * 86400 + 60)}], "running": []}
    bw.merge(st, "vbr", old, now)
    assert "old1" not in st["vms"]


def test_dfsr_interruptions_fold_into_one_line():
    t0 = 1796346000   # made up: 00:00
    iso = lambda s: Z(t0 + s)  # noqa: E731
    ev = [{"id": 5014, "time": iso(180), "partner": "FS02"}, {"id": 5014, "time": iso(181), "partner": "FS03"}]
    ev += [{"id": 5004, "time": iso(185 + i), "partner": p} for i, p in enumerate(["FS02", "FS03"])]
    ev += [{"id": 5004, "time": iso(190 + i), "partner": f"FS{10 + i}"} for i in range(11)]       # restored, interruption not listed
    ev += [{"id": 5002, "time": iso(-86400), "partner": "FS04"}]                                   # never came back
    ev += [{"id": 2213, "time": iso(-90000), "volume": "D:"}]
    rows = agentlib.dfsr_rows(list(reversed(ev)), lambda t: "File servers backup" if t0 <= t <= t0 + 3600 else None)
    kinds = [(r["kind"], r.get("count"), r.get("restored"), r["during"]) for r in rows]
    # One line for the night: 2 interrupted and back within seconds, 11 more restored at the same time
    assert kinds == [("blip", 2, 11, "File servers backup"), ("event", None, None, None), ("event", None, None, None)]
    blip = rows[0]
    assert blip["partners"][:2] == ["FS02", "FS03"] and len(blip["partners"]) == 13 and blip["back_s"] == 5 and blip["ids"] == [5014]
    assert rows[1]["event"]["id"] == 5002 and rows[2]["event"]["id"] == 2213
    # A partner that took over an hour to come back: one line, saying so
    long = [{"id": 5002, "time": iso(0), "partner": "BR07"}, {"id": 5004, "time": iso(4200), "partner": "BR07"}]
    r = agentlib.dfsr_rows(long)
    assert [(x["kind"], x["back_s"], x["during"]) for x in r] == [("blip", 4200, None)]
    # The check itself: a partner that came back is fine; one that didn't, after an hour, is amber
    v = {"folders": [{"name": "Shares", "group": "g", "state": 4}], "events": [e for e in ev if e["id"] != 2213], "service": "Running"}
    assert agentlib.dfsr_state(v, t0 + 7200)[0] == agentlib.OK


def test_snapshot_noise_resources_and_checkpoints():
    # Mid-afternoon yesterday: run in the early hours, "5 hours ago" fell inside last night's backup window
    now = (time.time() // 86400) * 86400 - 86400 + 15 * 3600
    st = bw.new_store()
    bw.merge(st, "vbr", {"windows": nights(now, start_h=0), "running": [{"job": "File servers", "start": Z(now - 600)}]}, now)
    wins = bw.windows(st, "fs01", now)
    settings = {"backup": {"windows": wins, "usual": bw.usual(wins, now), "now": now, "at": now}}
    rep = {"hostname": "FS01", "os_family": "windows", "checks": {}, "cpu_pct": 97, "mem_total_mb": 8000, "mem_free_mb": 4000,
           "events": {"recent": [
               {"time": Z(now - 300), "log": "System", "level": "Warning", "source": "disk", "id": 153, "message": "The IO operation was retried"},
               {"time": Z(now - 300), "log": "System", "level": "Error", "source": "Ntfs", "id": 55, "message": "corrupt"},
               {"time": Z(now - 5 * 3600), "log": "System", "level": "Warning", "source": "disk", "id": 153, "message": "retried"}]}}
    r = agentlib.evaluate(agentlib.normalize_report(rep), {**main.DEFAULTS}, now=now, settings={**settings, "cpu_recent": [97, 96, 98]})
    ev = r["notable"]["events"]
    assert (ev[0]["alert"], ev[0].get("backup")) == (False, "File servers backup")   # during the backup: shown, not alerted
    assert ev[1]["alert"] is True and not ev[1].get("backup")                          # not snapshot noise: alerts
    assert ev[2]["alert"] is True                                                      # outside the window: alerts
    res = next(c for c in r["checks"] if c["key"] == "resources")
    assert res["level"] == agentlib.OK and "during the File servers backup" in res["detail"]
    r = agentlib.evaluate(agentlib.normalize_report(rep), {**main.DEFAULTS}, now=now, settings={"cpu_recent": [97, 96, 98]})
    assert next(c for c in r["checks"] if c["key"] == "resources")["level"] == agentlib.WARN    # no backup: as before
    # Hyper-V: a backup checkpoint still there after its backup finished
    last = [w for w in wins if w[1]][-1]
    vms = [{"name": "FS02", "state": "Running", "checkpoints": 1, "oldest_checkpoint": Z(last[0] + 60), "checkpoint_type": "Recovery",
            "checkpoint_names": ["FS02 - Backup"]},
           {"name": "FS03", "state": "Running", "checkpoints": 1, "oldest_checkpoint": Z(now - 86400), "checkpoint_type": "Standard",
            "checkpoint_names": ["Before the upgrade"]}]
    w2 = bw.windows(st, "fs02", now)
    hs = {"backup": {"now": now, "vms": {"fs02": {"windows": [w for w in w2 if w[1]], "usual": None}}}}
    hv = next(c for c in agentlib.evaluate({"hostname": "HV01", "os_family": "windows", "checks": {"hyperv": vms}}, {**main.DEFAULTS}, now=now, settings=hs)["checks"]
              if c["key"] == "hyperv")
    assert hv["level"] == agentlib.WARN and "FS02: the checkpoint from its backup is still there (File servers finished" in hv["detail"] and "FS03" not in hv["detail"]
    # Replicas keep their restore points as checkpoints on purpose; and a VM without backup windows is left alone
    reps = [{"name": "FS02_replica", "state": "Off", "checkpoints": 7, "oldest_checkpoint": Z(now - 34 * 3600), "checkpoint_type": "Recovery",
             "checkpoint_names": ["Veeam Replica Restore Point"]},
            {"name": "FS02", "state": "Off", "replication": "Normal", "checkpoints": 3, "oldest_checkpoint": Z(last[0] + 60), "checkpoint_type": "Recovery",
             "checkpoint_names": ["Restore point"]},
            {"name": "APP09", "state": "Running", "checkpoints": 1, "oldest_checkpoint": Z(now - 34 * 3600), "checkpoint_type": "Recovery",
             "checkpoint_names": ["APP09 - Backup"]}]
    assert agentlib.backup_checkpoints_left(reps, hs, now) == []
    assert agentlib.backup_checkpoints_left(reps[2:], {}, now) == []
    hs["backup"]["vms"]["fs02"]["windows"] = w2   # being backed up again now: expected
    hv = next(c for c in agentlib.evaluate({"hostname": "HV01", "os_family": "windows", "checks": {"hyperv": vms}}, {**main.DEFAULTS}, now=now, settings=hs)["checks"]
              if c["key"] == "hyperv")
    assert hv["level"] == agentlib.OK


def test_missed_pings_while_backed_up_stay_amber(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "BW_PATH", tmp_path / "bw.json")
    m, sent = monitor(tmp_path, monkeypatch, [{"id": "fs01", "name": "FS01", "host": "10.0.1.21", "checks": []},
                                              {"id": "pc01", "name": "PC01", "host": "10.0.1.50", "checks": []}])
    m.agents = SimpleNamespace(agents={"v": {"id": "v", "hostname": "VBR01"}}, pending={})
    now = time.time()
    rep = agentlib.normalize_report({"hostname": "VBR01", "os_family": "windows", "checks": {"backups": {"jobs": [], "windows": {
        "windows": nights(now), "running": [{"job": "File servers", "start": Z(now - 120)}]}}}})
    m.bw_merge({"id": "v"}, rep, now)
    assert json.loads((tmp_path / "bw.json").read_text())["vms"]["fs01"]["name"] == "FS01"
    answers = {"10.0.1.21": False, "10.0.1.50": False}

    async def fake_ping(ip, *a, **k):
        return answers[ip], None

    async def fake_resolve(h):
        return h
    monkeypatch.setattr(main, "ping", fake_ping)
    monkeypatch.setattr(main, "resolve", fake_resolve)

    def chk(key, n=1):
        for _ in range(n):
            asyncio.run(m.check(m.hosts[key]))
        return m.hosts[key]
    fs = chk("fs01", 3)
    assert fs.status == main.AMBER and fs.backup_note == "File servers backup"                 # held amber, re-checking
    assert chk("pc01", 3).status == main.RED                                                     # not backed up: down as usual
    fs.fail_since = time.time() - main.BACKUP_HOLD - 1                                           # still not back 20 minutes on
    assert chk("fs01").status == main.RED
    answers["10.0.1.21"] = True
    fs = chk("fs01")
    assert fs.status == main.GREEN and not fs.backup_note and fs.fail_since is None
    # The details say when it's backed up
    v = m.backup_view(fs)
    assert v["running"]["job"] == "File servers" and v["usual"]["from"] == "00:00" and v["vm"] == "FS01"
    # A restart keeps them
    (tmp_path / "again").mkdir()
    m2, _ = monitor(tmp_path / "again", monkeypatch, [{"id": "fs01", "name": "FS01", "host": "10.0.1.21", "checks": []}])
    assert "fs01" in m2.bw["vms"]


def test_a_warning_only_about_repository_space_doesnt_alert():
    """Owner's request, 5 Dec: Veeam warns on every run once its repository is below its free-space threshold, though
    the backups themselves worked. A warning that says only that is shown, not alerted; any other warning still is."""
    now = time.time()
    job = {"source": "Backup & Replication", "name": "Servers nightly", "type": "Backup", "result": "Warning",
           "finished": Z(now - 3600), "last_success": Z(now - 3600), "runs": [Z(now - 3600 - d * 86400) for d in range(4)],
           "issue": {"session": "s1", "source": "Veeam PowerShell", "objects": [{"name": "FS01", "status": "Success", "reason": "", "details": []}],
                     "log": [{"status": "Warning", "text": "Backup repository is getting low on free disk space (803.4 GB free of 18.0 TB)"}]}}
    lvl, why = agentlib.backup_job_state(job, now)
    assert lvl == agentlib.OK and why == "backed up; warning only that the repository is low on space (803.4 GB free of 18.0 TB)"
    rep = agentlib.normalize_report({"hostname": "VBR01", "os_family": "windows", "checks": {"backups": {"jobs": [job]}}})
    bk = next(c for c in agentlib.evaluate(rep, {}, now=now, settings={})["checks"] if c["key"] == "backups")
    assert bk["level"] == agentlib.OK
    # Another warning as well: alerts as before
    job2 = {**job, "issue": {**job["issue"], "log": job["issue"]["log"] + [{"status": "Warning", "text": "Changed block tracking cannot be enabled"}]}}
    assert agentlib.backup_job_state(job2, now) == (agentlib.WARN, "finished with warnings")
    job3 = {**job, "issue": {**job["issue"], "objects": [{"name": "FS01", "status": "Warning", "reason": "Failed to truncate SQL logs", "details": []}]}}
    assert agentlib.backup_job_state(job3, now)[0] == agentlib.WARN
    # A Veeam Agent job on the computer itself gives its reason as the job's detail, not the run's log
    own = {"source": "Veeam Agent", "name": "PC01 - PC01.contoso.local", "type": "Agent backup", "result": "Warning",
           "finished": Z(now - 3600), "last_success": Z(now - 3600), "from_device": True,
           "detail": "Backup repository is getting low on free disk space (803.4 GB free of 18.0 TB)"}
    assert agentlib.backup_job_state(own, now)[0] == agentlib.OK
    assert agentlib.backup_job_state({**own, "detail": "Failed to create snapshot"}, now) == (agentlib.WARN, "finished with warnings")
    # A failed job is still red, whatever it says about space
    assert agentlib.backup_job_state({**job, "result": "Failed"}, now)[0] == agentlib.CRIT
