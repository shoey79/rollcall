"""Start a VM through its Hyper-V host (1.147, owner 29 Dec: "since VMs don't have WoL, can I power them on via RC if
the Hyper-V host is running the agent?"): the host's agent is asked, by the VM's exact name, which is signed; only a VM
the host's own report lists, and only while it's off, saved or paused. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_vm_start.py
"""
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402
import schedules as S  # noqa: E402

AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
PWSH = shutil.which("pwsh") or shutil.which("powershell")
WINDOWS = os.name == "nt"


def test_the_action():
    assert A.ACTIONS["vm_start"][1] == ("now",) and "vm_start" in A.OS_ACTIONS["windows"] and "vm_start" not in A.OS_ACTIONS["linux"]
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.30"}, "vm_start") == "its agent needs 2.1.31 or later for this"
    assert "vm_start" in S.ACTIONS
    for bad in ("", " ", "PC01\nwarn=5", "x" * 101, "PC\x0001"):
        with pytest.raises(ValueError):
            A.clean_vm(bad)
    assert A.clean_vm("PC01 (test)") == "PC01 (test)"


def test_signed_with_its_name(tmp_path):
    acts = A.Actions(tmp_path / "a.json")
    a = acts.add("srv01", "vm_start", "now", 0, 1, "admin", vm="PC01")
    assert a["vm"] == "PC01" and b"\nvm=PC01\n" in A.signed_text(a, "0123456789abcdef")
    acts.add("srv01", "vm_start", "now", 0, 1, "admin", vm="PC02")          # another VM on the same host: fine
    with pytest.raises(ValueError, match="already on its way"):
        acts.add("srv01", "vm_start", "now", 0, 1, "admin", vm="PC01")
    with pytest.raises(ValueError, match="Which virtual machine"):
        acts.add("srv01", "vm_start", "now", 0, 1, "admin")
    b = acts.add_many(["pc03", "pc04"], "vm_start", "now", 0, 1, "admin", {"pc04": "already running"}, route={"pc03": ("srv01", "PC03")})
    got = acts.batch_items(b)
    assert [(x["key"], x["vm"]) for x in got] == [("srv01", "PC03")] and b["skipped"] == [{"key": "pc04", "why": "already running"}]


def test_through_the_add_on(tmp_path):
    from test_update_signing_e2e import Addon, call, UI
    addon = Addon(tmp_path / "addon").start()
    try:
        key = addon.enrol_key("windows", addon.agent_url)
        tok = secrets.token_hex(32)
        call(addon.agent_url + "/agent/enrol", {"enrol_key": key, "token": tok, "hostname": "SRV01", "os": "windows", "os_family": "windows", "ips": ["127.0.0.1"]})
        addon.approve_all()
        auth = {"Authorization": "Bearer " + tok}
        rep = {"hostname": "SRV01", "os_family": "windows", "agent_version": "2.1.31", "roles": ["Hyper-V"],
               "checks": {"hyperv": [{"name": "PC01", "state": "Off", "status": "Operating normally"},
                                     {"name": "SRV02", "state": "Running", "status": "Operating normally"}]}}
        call(addon.agent_url + "/agent/report", rep, auth)
        addon.api("/api/settings", {"values": {"agent_actions": True}}, "POST")
        st, raw = call(addon.ui + "/api/hosts", {"name": "PC01", "host": "192.0.2.10", "checks": []}, UI, "POST")
        assert st in (200, 201), raw
        st, raw = call(addon.ui + "/api/status", None, UI)
        pc = next(h for h in json.loads(raw)["hosts"] if h["name"] == "PC01")
        host = next(h for h in json.loads(raw)["hosts"] if h["name"] == "SRV01")
        assert pc["vm_power"] == {"host": "SRV01", "host_key": host["key"], "vm": "PC01", "state": "Off", "why": ""}
        assert "vm_start" not in [x["action"] for x in addon.api(f"/api/actions?key={host['key']}")["list"]]   # not in the menu
        for vm, msg in (("SRV02", b"it's running"), ("PC09", b"doesn't list a virtual machine called that")):
            st, raw = call(addon.ui + "/api/actions", {"key": host["key"], "action": "vm_start", "mode": "now", "hours": 1, "vm": vm}, UI, "POST")
            assert st == 400 and msg in raw, raw
        st, raw = call(addon.ui + "/api/actions/many", {"keys": [pc["key"]], "action": "vm_start", "mode": "now", "hours": 1}, UI, "POST")
        assert st == 400
        addon.api("/api/actions", {"key": host["key"], "action": "vm_start", "mode": "now", "hours": 1, "vm": "PC01"}, "POST")
        st, raw = call(addon.agent_url + "/agent/report", rep, auth)
        mine = json.loads(raw)["actions"]
        assert mine[0]["action"] == "vm_start" and mine[0]["vm"] == "PC01" and mine[0]["sig"]
        assert addon.api(f"/api/actions?key={host['key']}")["items"][0]["label"] == "Start a virtual machine: PC01"
        # A schedule names the VM device; its host is asked
        sc = addon.api("/api/schedules", {"name": "Start PC01", "action": "vm_start", "mode": "now", "hours": 1,
                                          "target": {"kind": "devices", "keys": [pc["key"]]}, "when": {"repeat": "weekly", "days": [1, 2, 3, 4, 5], "time": "06:00"}}, "POST")["schedule"]
        r = addon.api(f"/api/schedules/{sc['id']}/run", {}, "POST")
        assert r["batch"]["devices"] == 0 and r["batch"]["skipped_n"] == 1   # PC01's start is already on its way
        addon.api("/api/actions/" + mine[0]["id"] + "/cancel", {}, "POST")
        r = addon.api(f"/api/schedules/{sc['id']}/run", {}, "POST")
        assert r["batch"]["devices"] == 1 and r["schedule"]["last"]["sent"] == 1
        st, raw = call(addon.agent_url + "/agent/report", rep, auth)
        assert [x["vm"] for x in json.loads(raw)["actions"]] == ["PC01"]      # sent to the host, for PC01
    finally:
        addon.stop()


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Invoke-ActVmStart', 'Get-ActionText', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$script:vms = @(
  [pscustomobject]@{ Name = 'PC01'; State = 'Off'; Id = '1' },
  [pscustomobject]@{ Name = 'pc01'; State = 'Off'; Id = '2' },
  [pscustomobject]@{ Name = 'PC02'; State = 'Saved'; Id = '3' },
  [pscustomobject]@{ Name = 'PC03'; State = 'Running'; Id = '4' },
  [pscustomobject]@{ Name = 'PC*'; State = 'Off'; Id = '5' })
$script:did = New-Object Collections.ArrayList
function Get-VM($Id) { if ($Id) { $script:vms | Where-Object { $_.Id -eq $Id } } else { $script:vms } }
function Start-VM($VM) { [void]$script:did.Add("start $($VM.Name)"); $VM.State = 'Running' }
function Resume-VM($VM) { [void]$script:did.Add("resume $($VM.Name)"); $VM.State = 'Running' }
function Start-Sleep { }
$out = [ordered]@{}
$a = [pscustomobject]@{ id = '0123456789abcdef'; action = 'vm_start'; mode = 'now'; warn = 0; expires = 9999999999; vm = 'PC01' }
$out.text = [Text.Encoding]::UTF8.GetString((Get-ActionText $a 'feedfeedfeedfeed'))
$out.one = Invoke-ActVmStart $a
$a.vm = 'PC02'; $out.saved = Invoke-ActVmStart $a
$a.vm = 'PC03'; $out.running = Invoke-ActVmStart $a
$a.vm = 'PC*'; $out.star = Invoke-ActVmStart $a
$a.vm = 'PC09'; $out.none = Invoke-ActVmStart $a
$a.vm = "PC01`nx"; $out.bad = Invoke-ActVmStart $a
$out.did = @($script:did)
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_starts_only_that_vm():
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    same = {"id": "0123456789abcdef", "action": "vm_start", "mode": "now", "warn": 0, "expires": 9999999999, "vm": "PC01"}
    assert out["text"] == A.signed_text(same, "feedfeedfeedfeed").decode()   # the agent checks exactly what Rollcall signed
    assert out["one"] == {"state": "done", "detail": "Started PC01"}          # exact, case and all: not pc01
    assert out["saved"]["detail"] == "Started PC02 (from its saved state)"
    assert out["running"]["detail"] == "PC03 was already running"
    assert out["star"]["detail"] == "Started PC*"                             # a name, never a wildcard
    assert out["none"]["state"] == "failed" and out["bad"]["state"] == "failed"
    assert out["did"] == ["start PC01", "start PC02", "start PC*"]


def test_agent_source():
    src = AGENT_PS.read_text(encoding="utf-8")
    assert "vm_start        = @('now')" in src and "'vm_start' { Invoke-ActVmStart $next }" in src
    assert all(ord(c) < 128 for c in src)
