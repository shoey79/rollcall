"""Browser updates (owner, 11 Dec: a PC whose Chrome only updated when its About page was opened): can Chrome and Edge
update themselves here, from Google's and Microsoft's update policy and their updaters' scheduled tasks and services.
Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_browser_updates.py
"""
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
WIN_PS = shutil.which("powershell.exe") if os.name == "nt" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")
DAY = 86400
NOW = time.time()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def chrome(**kw):
    b = {"name": "Google Chrome", "version": "158.0.8127.70", "staged": "", "running": True, "policy": None, "policy_from": "",
         "check_minutes": None, "tasks": [{"name": "GoogleUpdaterTaskSystem140.0.7339.0", "state": "Ready", "last_run": iso(NOW - 3600), "result": 0}],
         "services": [{"name": "GoogleUpdaterService140.0.7339.0", "start": "Automatic"}]}
    b.update(kw)
    return b


def edge(**kw):
    b = {"name": "Microsoft Edge", "version": "143.0.3650.66", "staged": "", "running": False, "policy": None, "policy_from": "",
         "check_minutes": None, "tasks": [{"name": "MicrosoftEdgeUpdateTaskMachineUA", "state": "Ready", "last_run": iso(NOW - 7200), "result": 0}],
         "services": [{"name": "edgeupdate", "start": "Automatic"}]}
    b.update(kw)
    return b


def run(browsers, mecm=False, up=10 * DAY, opts=None, settings=None):
    checks = {"browsers": browsers}
    if mecm:
        checks["mecm"] = {"version": "5.00.9128.1000", "site": "PS1", "updates": [], "windows": []}
    r = agents.normalize_report({"hostname": "PC07", "os_family": "windows", "uptime_s": up, "collected": iso(NOW), "checks": checks})
    res = agents.evaluate(r, opts or {}, NOW, settings or {})
    return next((c for c in res["checks"] if c["key"] == "browsers"), None), r


def test_updating_by_themselves_is_fine():
    c, _ = run([chrome(), edge()])
    assert c["level"] == agents.OK and c["detail"] == "Chrome and Edge update themselves"
    c, _ = run([chrome(policy=3, policy_from="default")])            # automatic silent updates only: still updates
    assert c["level"] == agents.OK


def test_manual_updates_only_is_the_owners_case():
    c, r = run([chrome(policy=2, policy_from="app"), edge()])
    assert c["level"] == agents.WARN
    assert c["detail"] == "Chrome only updates when someone opens its About page (policy: manual updates only)"
    assert agents.browsers_stuck(r, NOW) == ["Google Chrome"]


def test_updates_off_is_fine_with_configuration_manager_only():
    c, _ = run([chrome(policy=0, policy_from="default")])
    assert c["level"] == agents.WARN and "turned off by policy, and there's no Configuration Manager client" in c["detail"]
    c, r = run([chrome(policy=0, policy_from="default")], mecm=True)
    assert c["level"] == agents.OK and "updated through Software Center" in c["detail"]
    assert agents.browsers_stuck(r, NOW) == []


def test_tasks_and_services():
    c, _ = run([chrome(tasks=[])])
    assert c["level"] == agents.WARN and "Chrome's update task is missing" in c["detail"]
    c, _ = run([chrome(tasks=[{"name": "GoogleUpdaterTaskSystem1", "state": "Disabled", "last_run": iso(NOW - 40 * DAY), "result": 0}])])
    assert "Chrome's update task is disabled" in c["detail"]
    old = [{"name": "MicrosoftEdgeUpdateTaskMachineCore", "state": "Ready", "last_run": iso(NOW - 38 * DAY), "result": 0}]
    c, _ = run([edge(tasks=old)])
    assert c["level"] == agents.WARN and "Edge's update task hasn't run since" in c["detail"]
    c, _ = run([edge(tasks=old)], up=3600)                           # just switched on after weeks off: give it a chance
    assert c["level"] == agents.OK
    c, _ = run([chrome(services=[{"name": "GoogleUpdaterService1", "start": "Disabled"}, {"name": "GoogleUpdaterInternalService1", "start": "Disabled"}])])
    assert "Chrome's update service is disabled" in c["detail"]
    c, _ = run([chrome(check_minutes=0)])
    assert "update checks are turned off by policy" in c["detail"]


def test_a_downloaded_update_is_said_not_alerted():
    c, _ = run([chrome(staged="158.0.8127.120")])
    assert c["level"] == agents.OK and c["detail"] == "Google Chrome 158.0.8127.120 is ready: it finishes when Chrome is next closed and opened"


def test_ignore_and_no_browsers():
    assert agents.clean_ignore_item("browser", "Google Chrome") == "browser:Google Chrome"
    c, _ = run([chrome(policy=2), edge()], settings={"ignore": ["browser:Google Chrome"]})
    assert c["level"] == agents.OK                                   # Ignore on Chrome's row: Edge is still judged
    c, _ = run([chrome(policy=2), edge(tasks=[])], settings={"ignore": ["browser:Google Chrome"]})
    assert c["level"] == agents.WARN and "Chrome" not in c["detail"] and "Edge's update task is missing" in c["detail"]
    assert agents.browser_check([], NOW, False, None) is None


# ---------------------------------------------------------------------------------------------------------------
# The Windows agent, with the registry, Task Scheduler and services stood in for
# ---------------------------------------------------------------------------------------------------------------
SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Get-BrowserRegValue', 'Get-BrowserFile', 'Get-BrowserUpdates', 'ConvertTo-UtcString', 'Limit-Text') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$bl = $ast.Find({ param($x) $x -is [Management.Automation.Language.AssignmentStatementAst] -and $x.Left.Extent.Text -eq '$BrowserList' }, $true)
. ([scriptblock]::Create($bl.Extent.Text))
$env:ProgramFiles = '__PF__'
${env:ProgramFiles(x86)} = '__PF86__'
# Chrome: manual updates only by Group Policy (its own value beats the default); Edge: nothing set
function Get-BrowserRegValue([string]$Path, [string]$Name) {
  if ($Path -like '*Google\Update' -and $Name -eq 'Update{8A69D345-D564-463C-AFF1-A69D9E530F96}') { return 2 }
  if ($Path -like '*Google\Update' -and $Name -eq 'UpdateDefault') { return 1 }
  return $null
}
function Get-ScheduledTask {
  @([pscustomobject]@{ TaskName = 'GoogleUpdaterTaskSystem140.0.7339.0'; TaskPath = '\GoogleSystem\GoogleUpdater\'; State = 'Ready' },
    [pscustomobject]@{ TaskName = 'MicrosoftEdgeUpdateTaskMachineUA'; TaskPath = '\'; State = 'Disabled' },
    [pscustomobject]@{ TaskName = 'Backup'; TaskPath = '\'; State = 'Ready' })
}
function Get-ScheduledTaskInfo($InputObject) { [pscustomobject]@{ LastRunTime = (Get-Date).AddHours(-2); LastTaskResult = 0 } }
function Get-Service($Name) {
  switch -Wildcard ($Name) {
    'GoogleUpdater*' { @([pscustomobject]@{ Name = 'GoogleUpdaterService140.0.7339.0'; StartType = 'Automatic' }) }
    'edgeupdate' { @([pscustomobject]@{ Name = 'edgeupdate'; StartType = 'Disabled' }) }
    'edgeupdatem' { @([pscustomobject]@{ Name = 'edgeupdatem'; StartType = 'Disabled' }) }
  }
}
function Get-Process($Name) { if ($Name -eq 'chrome') { @([pscustomobject]@{ Name = 'chrome' }) } }
Get-BrowserUpdates | ConvertTo-Json -Depth 6 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_reads_policy_tasks_and_services(tmp_path):
    pf, pf86 = tmp_path / "pf", tmp_path / "pf86"
    ch = pf / "Google" / "Chrome" / "Application"
    ed = pf86 / "Microsoft" / "Edge" / "Application"
    ch.mkdir(parents=True)
    ed.mkdir(parents=True)
    (ch / "chrome.exe").write_bytes(b"MZ")
    (ch / "new_chrome.exe").write_bytes(b"MZ")                      # an update waiting for Chrome to restart
    (ed / "msedge.exe").write_bytes(b"MZ")
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)).replace("__PF86__", str(pf86)).replace("__PF__", str(pf)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    out = out if isinstance(out, list) else [out]
    by = {b["name"]: b for b in out}
    c, e = by["Google Chrome"], by["Microsoft Edge"]
    assert c["policy"] == 2 and c["policy_from"] == "app" and c["running"] is True
    assert c["staged"] == "?" and [t["name"] for t in c["tasks"]] == ["GoogleUpdaterTaskSystem140.0.7339.0"]
    assert e["policy"] is None and e["tasks"][0]["state"] == "Disabled" and {s["start"] for s in e["services"]} == {"Disabled"}
    # And the add-on reads that as: Chrome manual only, Edge's task and service disabled
    r = agents.normalize_report({"hostname": "PC07", "os_family": "windows", "uptime_s": 10 * DAY, "collected": iso(NOW), "checks": {"browsers": out}})
    got = next(x for x in agents.evaluate(r, {}, NOW, {})["checks"] if x["key"] == "browsers")
    assert got["level"] == agents.WARN
    assert "Chrome only updates when someone opens its About page" in got["detail"]
    assert "Edge's update task is disabled" in got["detail"] and "Edge's update service is disabled" in got["detail"]


def _catalogue(rows):
    """A tiny winget catalogue (index.db) with the tables wingetidx reads."""
    import sqlite3
    con = sqlite3.connect(":memory:")
    con.executescript("""CREATE TABLE packages (id TEXT, name TEXT, latest_version TEXT, arp_min_version TEXT, arp_max_version TEXT);
        CREATE TABLE productcodes2 (productcode TEXT, package INTEGER); CREATE TABLE norm_names2 (norm_name TEXT, package INTEGER);
        CREATE TABLE norm_publishers2 (norm_publisher TEXT, package INTEGER);""")
    con.executemany("INSERT INTO packages VALUES (?, ?, ?, '', '')", rows)
    con.commit()
    return con.serialize()


def test_the_latest_version_comes_from_the_release_feeds():
    """Owner, 11 Dec: the Browser updates box shows the version to update to. The winget catalogue's Edge was three
    versions older than the one installed, so the release feeds come first, and nothing older than a device has."""
    import browserver
    import wingetidx
    chrome = {"versions": [{"name": "x", "version": "159.0.8140.12"}, {"version": "159.0.8140.9"}, {"version": "bad"}]}
    edge = [{"Product": "Beta", "Releases": [{"Platform": "Windows", "Architecture": "x64", "ProductVersion": "160.0.1.1"}]},
            {"Product": "Stable", "Releases": [{"Platform": "MacOS", "Architecture": "universal", "ProductVersion": "159.0.4402.99"},
                                               {"Platform": "Windows", "Architecture": "x64", "ProductVersion": "159.0.4402.60"},
                                               {"Platform": "Windows", "Architecture": "arm64", "ProductVersion": "159.0.4402.61"}]}]
    assert browserver.chrome_from(chrome) == "159.0.8140.12" and browserver.edge_from(edge) == "159.0.4402.60"
    # Served now, with the share of users each is offered to (as Google's feed had it on 11 Dec): an early release at
    # half a percent isn't the mainstream version, it's "rolling out"
    served = {"releases": [{"version": "158.0.8127.108", "fraction": 0.495}, {"version": "158.0.8127.109", "fraction": 0.2475},
                           {"version": "159.0.8154.58", "fraction": 0.2475}, {"version": "158.0.8127.110", "fraction": 0.005},
                           {"version": "160.0.8195.19", "fraction": 0.005}, {"version": "159.0.8154.59", "fraction": 1},
                           {"version": "159.0.8154.59", "fraction": 0}, {"version": "157.0.8103.81", "fraction": 0}]}
    assert browserver.chrome_from(served) == "159.0.8154.59" and browserver.chrome_rolling(served) == "160.0.8195.19"
    assert browserver.chrome_rolling({"releases": [{"version": "159.0.1.1", "fraction": 1}]}) is None
    assert browserver.chrome_from({"releases": [{"version": "160.0.1.1", "fraction": 0.01}, {"version": "159.0.1.1", "fraction": 0.1}]}) == "159.0.1.1"
    assert browserver.chrome_from({}) is None and browserver.edge_from("nonsense") is None

    idx = wingetidx.Index(_catalogue([("Google.Chrome", "Google Chrome", "158.0.8127.100"), ("Microsoft.Edge", "Microsoft Edge", "156.0.4314.58")]))
    assert idx.latest("google.chrome") == "158.0.8127.100" and idx.latest("Mozilla.Firefox") is None
    main = pytest.importorskip("main")
    m = main.Monitor.__new__(main.Monitor)
    m.winget, m.hosts = idx, {}
    pc = type("H", (), {})()
    pc.agent_report = {"checks": {"browsers": [{"name": "Microsoft Edge", "version": "159.0.4402.55", "staged": ""},
                                               {"name": "Google Chrome", "version": "158.0.8127.90", "staged": "158.0.8127.108"}]}}
    m.hosts = {"pc01": pc}
    # Offline: winget, but Edge raised to what a device already runs
    assert m.browser_latest() == {"Google Chrome": {"version": "158.0.8127.108", "from": "devices"},
                                  "Microsoft Edge": {"version": "159.0.4402.55", "from": "devices"}}
    m.browser_feed = {"Google Chrome": {"version": "159.0.8140.12"}, "Microsoft Edge": {"version": "159.0.4402.60"}}
    assert m.browser_latest() == {"Google Chrome": {"version": "159.0.8140.12", "from": "feed"},
                                  "Microsoft Edge": {"version": "159.0.4402.60", "from": "feed"}}
    m.browser_feed = {"Google Chrome": {"version": "158.0.8127.100", "rolling": "160.0.8195.19"}}
    assert m.browser_latest()["Google Chrome"] == {"version": "158.0.8127.100", "from": "feed", "rolling": "160.0.8195.19"}  # a device ahead doesn't raise it
    m.winget, m.browser_feed, m.hosts = None, {}, {}
    assert m.browser_latest() == {}
