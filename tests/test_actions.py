"""Actions from Rollcall (1.130): an admin asks a Windows agent device to do one of a fixed list of things. Off by
default and admins only; each action is signed with Rollcall's own key, bound to one device and expires; the agent
only knows its own list, refuses anything else, and says how far each got.

Run from the repository root:  python3 -m pytest tests/test_actions.py
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402

WINDOWS = sys.platform == "win32"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
try:
    import cryptography  # noqa: F401
    import aiohttp  # noqa: F401
    import updatesign
    HAVE = True
except ImportError:
    HAVE = False
needs_crypto = pytest.mark.skipif(not HAVE, reason="needs the add-on's packages")


def test_only_the_list_only_the_modes_one_at_a_time(tmp_path):
    q = A.Actions(tmp_path / "actions.json")
    with pytest.raises(ValueError):
        q.add("k1", "cmd /c format c:", "now", 0, 24, "owner")
    with pytest.raises(ValueError):
        q.add("k1", "restart", "now", 0, 24, "owner")            # restart closes work: idle or warn only
    with pytest.raises(ValueError):
        q.add("k1", "restart", "warn", 7, 24, "owner")           # not a warning time on the list
    with pytest.raises(ValueError):
        q.add("k1", "restart", "warn", 10, 5, "owner")           # not an expiry on the list
    a = q.add("k1", "restart", "warn", 10, 24, "owner")
    assert a["state"] == "sent" and a["warn"] == 10
    with pytest.raises(ValueError, match="already on its way"):
        q.add("k1", "restart", "idle", 0, 24, "owner")
    assert q.add("k1", "updates_scan", "now", 30, 4, "owner")["warn"] == 0   # minutes only mean something with warn
    for name in ("defender_update", "defender_scan", "chrome_update"):
        q.add("k1", name, "later" if name == "chrome_update" else "now", 0, 1, "owner")
    with pytest.raises(ValueError, match="5 actions waiting"):
        q.add("k1", "edge_update", "later", 0, 1, "owner")
    assert q.add("k2", "edge_update", "later", 0, 1, "owner")    # another device has its own five
    assert len(A.Actions(tmp_path / "actions.json").items) == 6  # kept on disk


def test_what_the_device_says_and_what_it_cant_change(tmp_path):
    q = A.Actions(tmp_path / "actions.json")
    a = q.add("k1", "updates_install", "now", 0, 1, "owner", now=1000)
    b = q.add("k1", "restart", "idle", 0, 1, "owner", now=1000)
    assert [x["id"] for x in q.pending("k1", now=1001)] == [a["id"], b["id"]]
    assert q.record("k2", [{"id": a["id"], "state": "done"}], now=1002) == []        # not that device's
    q.record("k1", [{"id": a["id"], "state": "running", "detail": "Installing 3 update(s)\x07"}], now=1002)
    assert (a["state"], a["detail"]) == ("running", "Installing 3 update(s)")
    assert q.cancel(a["id"]) is None                                                  # started: can't be called back
    assert q.cancel(b["id"])["state"] == "cancelled" and q.cancelled_ids("k1", now=1003) == [b["id"]]
    q.record("k1", [{"id": b["id"], "state": "done"}], now=1004)                      # too late: stays withdrawn
    assert b["state"] == "cancelled"
    q.record("k1", [{"id": a["id"], "state": "done", "detail": "3 of 3 installed"}, {"id": a["id"], "state": "sneaky"}], now=1005)
    assert a["state"] == "done"
    c = q.add("k1", "defender_scan", "now", 0, 1, "owner", now=1000)
    q.expire(now=1000 + 3601)
    assert c["state"] == "expired" and q.pending("k1", now=1000 + 3601) == []


def test_signed_text_names_the_device():
    a = {"id": "0123456789abcdef", "action": "restart", "mode": "warn", "warn": 10, "expires": 1700000000}
    t = A.signed_text(a, A.device_tag(hashlib.sha256(b"tok").hexdigest()))
    assert t == (b"rollcall-action/1\nid=0123456789abcdef\ndevice=" + hashlib.sha256(b"tok").hexdigest()[:16].encode()
                 + b"\naction=restart\nmode=warn\nwarn=10\nexpires=1700000000\n")
    # Agent 2.0 (1.140): one rule for Windows and Linux
    assert A.agent_can({"os_family": "windows", "agent_version": "2.0.0"})
    assert not A.agent_can({"os_family": "windows", "agent_version": "1.0.110"})
    assert A.agent_can({"os_family": "linux", "agent_version": "9.0.0"}) and not A.agent_can({"os_family": "linux", "agent_version": "1.0.37"})
    assert A.needs({"os_family": "windows", "agent_version": "1.0.60"}) == "its agent needs 2.0.0 or later (it updates itself)"
    assert A.needs({"os_family": "windows", "agent_version": "1.0.52"}) == "its agent is too old to update itself: reinstall it"
    assert A.too_old_to_update({"os_family": "linux", "agent_version": "1.0.20"}) and not A.too_old_to_update({"os_family": "linux", "agent_version": "1.0.21"})
    assert not A.too_old_to_update({"agent_kind": "sh", "agent_version": "1.0.1"})   # router agents never used the old way
    assert not A.agent_can({"os_family": "windows", "agent_kind": "sh", "agent_version": "9.0.0"})


def test_the_agent_knows_the_same_list():
    """The add-on's list and the agent's must match exactly: names and the modes each allows."""
    src = AGENT_PS.read_text(encoding="utf-8")
    block = re.search(r"\$ActionList = @\{(.*?)\n\}", src, re.S).group(1)
    agent = {m.group(1): tuple(re.findall(r"'(\w+)'", m.group(2))) for m in re.finditer(r"(\w+)\s*=\s*@\(([^)]*)\)", block)}
    assert agent == {k: v[1] for k, v in A.ACTIONS.items() if k in A.OS_ACTIONS["windows"]}
    warn = tuple(int(x) for x in re.search(r"\$ActionWarnMinutes = @\(([^)]*)\)", src).group(1).split(","))
    assert warn == A.WARN_MINUTES
    assert A._ver(re.search(r"\$AgentVersion = '([^']+)'", src).group(1)) >= A._ver(A.MIN_AGENT)


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Test-RollcallSignature', 'Get-DeviceTag', 'Get-ActionText', 'Test-ActionGood', 'Use-ActionsFile', 'Receive-RollcallActions', 'Get-SeenActions',
               'Get-ActionsDone', 'Invoke-RollcallActions', 'Set-ActionProgress', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($v in 'ActionList', 'ActionWarnMinutes') {
  $s = $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $false) | Select-Object -First 1
  . ([scriptblock]::Create($s.Extent.Text))
}
$UpdateKey = '__KEY__'
$ActionsPath = '__FILE__'; $DataPath = Split-Path -Parent $ActionsPath
$script:log = @(); $script:ran = @(); $script:reports = 0
function Write-AgentLog($m) { $script:log += $m }
function Request-Report { $script:reports++ }
function Read-State { @{ token = 'device-one-token' } }
function Invoke-ActDefenderUpdate($A) { $script:ran += "defender_update"; @{ state = 'done'; detail = 'Definitions updated' } }
function Invoke-ActRestart($A) { $script:ran += "restart:$($A.mode)"; Write-Output 'stray output'; @{ state = 'waiting'; detail = 'Waiting for nobody to be signed in (1 signed in)' } }
function Invoke-ActUpdatesScan($A) { throw 'Windows Update said no' }
$state = Read-State
$got = Get-Content -Raw '__REPLY__' | ConvertFrom-Json
Receive-RollcallActions $state @($got.actions) @()
Receive-RollcallActions $state @($got.actions) @()          # the same again: nothing new
$queued = @(Get-ActionsDone)
Receive-RollcallActions $state @() @($got.cancel)
Invoke-RollcallActions
Invoke-RollcallActions                                       # the waiting one is tried again; done ones aren't
@{ queued = $queued; done = @(Get-ActionsDone); ran = $script:ran; reports = $script:reports; log = $script:log;
   tag = (Get-DeviceTag 'device-one-token') } | ConvertTo-Json -Depth 5 -Compress
"""


@needs_crypto
@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_windows_agent_runs_only_signed_actions_for_itself(tmp_path):
    signer, other = updatesign.SigningKey(tmp_path / "a.pem"), updatesign.SigningKey(tmp_path / "b.pem")
    me = A.device_tag(hashlib.sha256(b"device-one-token").hexdigest())
    them = A.device_tag(hashlib.sha256(b"device-two-token").hexdigest())
    exp = int(time.time()) + 3600

    def act(i, name, mode="now", warn=0, key=signer, dev=me, expires=exp, **change):
        a = {"id": f"{i:016x}", "action": name, "mode": mode, "warn": warn, "expires": expires}
        a["sig"] = key.sign(A.signed_text(a, dev))
        return {**a, **change}

    acts = [act(1, "defender_update"),
            act(2, "restart", "idle"),
            act(3, "updates_scan"),
            act(4, "defender_scan", key=other),                           # not Rollcall's key
            act(5, "defender_scan", dev=them),                            # another device's
            act(6, "defender_scan", expires=int(time.time()) - 5),         # expired
            act(7, "defender_scan", mode="warn", warn=5),                  # a mode it can't have
            {**act(8, "restart", "idle"), "action": "updates_install", "mode": "now"},  # changed on the way
            act(9, "evil", "now"),                                        # signed, but not on the agent's list
            act(10, "defender_scan")]                                     # good, but withdrawn before it ran
    (tmp_path / "reply.json").write_text(json.dumps({"actions": acts[:5], "cancel": [f"{10:016x}"]}))
    # five at a time from one reply: the rest in another
    script = (PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__KEY__", signer.public())
              .replace("__FILE__", str(tmp_path / "actions.json").replace("'", "''")).replace("__REPLY__", str(tmp_path / "reply.json").replace("'", "''")))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    run = lambda s: subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", s], capture_output=True, text=True, timeout=300, env=env)
    p = run(script)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["tag"] == me
    st = {r["id"]: r for r in out["done"]}
    assert [r["state"] for r in out["queued"]] == ["waiting", "waiting", "waiting", "failed", "failed"]
    assert st[f"{1:016x}"]["state"] == "done" and st[f"{1:016x}"]["detail"] == "Definitions updated"
    assert st[f"{2:016x}"]["state"] == "waiting"
    assert st[f"{3:016x}"] == {"id": f"{3:016x}", "state": "failed", "detail": "Windows Update said no"}
    assert "signature" in st[f"{4:016x}"]["detail"] and "signature" in st[f"{5:016x}"]["detail"]
    assert out["ran"] == ["defender_update", "restart:idle", "restart:idle"]   # waiting: tried at the next run too
    assert out["reports"] == 2                                                 # asked for a report after each finished one

    (tmp_path / "actions.json").unlink()
    (tmp_path / "reply.json").write_text(json.dumps({"actions": acts[5:], "cancel": [f"{10:016x}"]}))
    p = run(script)
    assert p.returncode == 0, p.stderr[-2000:]
    st = {r["id"]: r for r in json.loads(p.stdout.strip().splitlines()[-1])["done"]}
    assert "expired" in st[f"{6:016x}"]["detail"]
    assert "not a way" in st[f"{7:016x}"]["detail"]
    assert "signature" in st[f"{8:016x}"]["detail"]
    assert "doesn't know" in st[f"{9:016x}"]["detail"]
    assert st[f"{10:016x}"] == {"id": f"{10:016x}", "state": "failed", "detail": "Withdrawn in Rollcall"}
    assert json.loads(p.stdout.strip().splitlines()[-1])["ran"] in ([], None)

    # One left "running" by a run that stopped part way (a restart mid-install): the next run says so
    rows = json.loads((tmp_path / "actions.json").read_text(encoding="utf-8-sig"))
    rows[0].update(state="running", detail="Installing 3 update(s)")
    (tmp_path / "actions.json").write_text(json.dumps(rows))
    (tmp_path / "reply.json").write_text(json.dumps({"actions": [], "cancel": []}))
    p = run(script)
    assert p.returncode == 0, p.stderr[-2000:]
    st = {r["id"]: r for r in json.loads(p.stdout.strip().splitlines()[-1])["done"]}
    assert st[rows[0]["id"]]["state"] == "failed" and "Stopped before it finished" in st[rows[0]["id"]]["detail"]


@needs_crypto
@pytest.mark.skipif(not PWSH or WINDOWS, reason="the real Windows agent in PowerShell 7 on Linux (Windows: the CI job has its own)")
def test_end_to_end_through_the_real_add_on(tmp_path):
    """The real add-on and the real Windows agent: off by default and admins only; once on, an action reaches the
    device signed for it, the agent queues it and says so, runs it in its own task and reports the result."""
    from test_update_signing_e2e import Addon, WindowsAgent, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        agent = WindowsAgent(tmp_path)
        agent.installed = agent.data / "RollcallAgent.ps1"
        st, body = call(f"{addon.ui}/api/agents/script?os=windows&server={addon.agent_url}", headers=UI)
        assert st == 200
        agent.installed.write_bytes(body)
        agent.run()
        addon.approve_all()
        p = agent.run()
        key = addon.agent()["host_key"]
        info = addon.api(f"/api/actions?key={key}")
        assert info["enabled"] is False and info["can"] is True, (info, agent.log()[-2000:], p.stderr[-1000:])
        st, body = call(addon.ui + "/api/actions", {"key": key, "action": "defender_update", "mode": "now"}, UI, "POST")
        assert st == 400 and b"turned off" in body                                   # off by default
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        st, body = call(addon.ui + "/api/actions", {"key": key, "action": "format_disk", "mode": "now"}, UI, "POST")
        assert st == 400
        r = addon.api("/api/actions", {"key": key, "action": "defender_update", "mode": "now", "hours": 1}, "POST")
        agent.run()                                                                   # gets it: queued
        q = json.loads((agent.data / "actions.json").read_text(encoding="utf-8-sig"))
        q = q if isinstance(q, list) else [q]
        assert [(x["id"], x["state"]) for x in q] == [(r["id"], "queued")]
        assert "Rollcall asked for: defender_update (now)" in agent.log()
        agent.run()                                                                   # says it's waiting
        assert addon.api(f"/api/actions?key={key}")["items"][0]["state"] == "waiting"
        # The actions task (Windows starts it; here, by hand): no Defender on Linux, so it fails, and says why
        p = subprocess.run([*_pwsh_cmd(agent), "-Action", "RunActions"], capture_output=True, text=True, timeout=300, env=_env(agent))
        assert p.returncode == 0, p.stderr[-2000:]
        agent.run()
        item = addon.api(f"/api/actions?key={key}")["items"][0]
        assert item["state"] == "failed" and item["detail"] and item["by"], item
        assert "Action defender_update: failed" in agent.log()
    finally:
        addon.stop()


def _pwsh_cmd(agent):
    return [PWSH, "-NoLogo", "-NoProfile", "-File", str(agent.installed), "-DataPath", str(agent.data)]


def _env(agent):
    return {**os.environ, "PATH": f"{agent.bin}{os.pathsep}{os.environ.get('PATH', '')}"}


@pytest.mark.skipif(not WINDOWS or not PWSH, reason="Windows only: asks the real Edge updater, as Edge's About page does")
def test_the_browser_updater_answers_when_asked_directly():
    """Owner, 11 Dec: "Already up to date" with a newer Chrome out. Running the updater only wakes it (and it skips
    a check it did recently); the agent now asks it through its COM interface, as the About page does. On GitHub's
    Windows machines: Edge's updater answers a check (update available, none, or an error code), without installing."""
    script = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Invoke-BrowserOnDemand' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($f.Extent.Text))
try { $null = New-Object -ComObject 'MicrosoftEdgeUpdate.Update3WebMachine' } catch { 'no-com'; return }
$r = Invoke-BrowserOnDemand @{ process = 'msedge'; app = '{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}' } -CheckOnly
"state $($r.value) $($r.version)"
""".replace("__AGENT__", str(AGENT_PS).replace("'", "''"))
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=400,
                       env={k: v for k, v in os.environ.items() if k != "PSModulePath"})
    if "no-com" in p.stdout:
        pytest.skip("Edge's updater isn't registered on this machine")
    assert p.returncode == 0, p.stderr[-2000:]
    line = next(x for x in p.stdout.splitlines() if x.startswith("state "))
    assert int(line.split()[1]) in (4, 16, 17), line


PS_KEPT = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Test-RollcallSignature', 'Get-DeviceTag', 'Get-ActionText', 'Test-ActionGood', 'Use-ActionsFile', 'Receive-RollcallActions', 'Get-SeenActions', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($v in 'ActionList', 'ActionWarnMinutes') {
  $s = $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $false) | Select-Object -First 1
  . ([scriptblock]::Create($s.Extent.Text))
}
$UpdateKey = '__KEY__'
$ActionsPath = '__FILE__'; $DataPath = Split-Path -Parent $ActionsPath
function Write-AgentLog($m) { }
$state = @{ token = 'device-one-token' }
$got = Get-Content -Raw '__REPLY__' | ConvertFrom-Json
Receive-RollcallActions $state @($got.actions) @()
# As the actions task does before running each: read back from actions.json, checked again
$kept = Use-ActionsFile $null
@($kept | ForEach-Object { [ordered]@{ id = $_.id; state = $_.state; detail = $_.detail; again = (Test-ActionGood $_ 'device-one-token') } }) | ConvertTo-Json -Depth 4 -Compress
"""


@needs_crypto
@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_every_signed_field_is_kept_for_the_actions_task(tmp_path):
    """Owner, 28 Dec: "Upgrade Windows from your ISO ... Not run: it didn't have a good signature for this device". The
    agent checked it when it came, then kept only some fields for the actions task, whose second check then failed."""
    signer = updatesign.SigningKey(tmp_path / "a.pem")
    me = A.device_tag(hashlib.sha256(b"device-one-token").hexdigest())
    exp = int(time.time()) + 3600
    acts = []
    for i, (name, mode, extra) in enumerate((("fu_iso", "now", {"sha256": "ab" * 32, "size": 9_412_345_678}),   # over 4 GB
                                             ("sc_install", "now", {"sc": "ScopeId_X/SUM_1"}),
                                             ("shutdown", "warn", {"warn": 5}),
                                             ("defender_update", "now", {})), 1):
        a = {"id": f"{i:016x}", "action": name, "mode": mode, "warn": 0, "expires": exp, **extra}
        a["sig"] = signer.sign(A.signed_text(a, me))
        acts.append(a)
    (tmp_path / "reply.json").write_text(json.dumps({"actions": acts}))
    script = (PS_KEPT.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__KEY__", signer.public())
              .replace("__FILE__", str(tmp_path / "actions.json").replace("'", "''")).replace("__REPLY__", str(tmp_path / "reply.json").replace("'", "''")))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    rows = json.loads(p.stdout.strip().splitlines()[-1])
    assert [(r["state"], r["again"]) for r in rows] == [("queued", "")] * 4, rows
