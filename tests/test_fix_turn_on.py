"""Turning on a fix that the update installed but a setting left off, from Rollcall (1.135, owner 17 Dec)."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as A  # noqa: E402
import patchfix as P  # noqa: E402

WINDOWS = sys.platform == "win32"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
SRC = AGENT_PS.read_text(encoding="utf-8")


def test_actions_name_only_the_fix(tmp_path):
    acts = A.Actions(tmp_path / "a.json")
    with pytest.raises(ValueError, match="Which fix"):
        acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="rm -rf")
    a = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")
    assert A.signed_text(a, "0123456789abcdef").decode().endswith("expires=%d\nfix=cert_padding\n" % int(a["expires"]))
    acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="spectre")                 # another fix: fine
    with pytest.raises(ValueError, match="already"):
        acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")
    with pytest.raises(ValueError, match="can't be undone"):
        acts.add("pc01", "fix_undo", "now", 0, 24, "admin", fix="secure_boot")
    assert A.why_not({"os_family": "windows", "agent_version": "1.0.100"}, "fix_on") == "its agent needs 2.0.0 or later (it updates itself)"
    assert A.why_not({"os_family": "linux", "agent_version": "2.0.0"}, "fix_on") == "not on Linux"


def test_rollcall_and_the_agent_agree():
    """Every fix Rollcall lists, the agent has, writing what the confirmation says; and it signs the same text."""
    table = SRC[SRC.index("$FixTable = @{"):SRC.index("$FixUndoPath")]
    keys = re.findall(r"^    ([a-z_]+)\s+= @\{", table, re.M)
    assert sorted(keys) == sorted(P.BY_KEY)
    for k, f in P.BY_KEY.items():
        block = table[table.index(f"    {k} "):]
        block = block[:block.index("}") + 1] if k != "cert_padding" else block[:block.index("'1')) }") + 7]
        for name in re.findall(r"'([A-Za-z0-9]+)', '(?:DWord|String)'", block):
            assert name in f["turn_on"], (k, name)
        assert ("restart = $true" in block) == f["restart"], k
        assert ("undo = $false" in block) == (not f["undo"]), k
        assert f["risk"] and f["turn_on"]
    assert "fix_on          = @('now')" in SRC and "fix_undo        = @('now')" in SRC
    assert "if ([string]$A.action -eq 'fix_on' -or [string]$A.action -eq 'fix_undo') { $t += \"fix=$([string]$A.fix)`n\" }" in SRC
    assert "'fix_on' { Invoke-ActFixOn $next }" in SRC and "'fix_undo' { Invoke-ActFixUndo $next }" in SRC


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Invoke-ActFixOn', 'Invoke-ActFixUndo', 'Get-FixUndo', 'Get-FixValueName', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$s = $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$FixTable' }, $false) | Select-Object -First 1
. ([scriptblock]::Create($s.Extent.Text))
$FixUndoPath = '__UNDO__'
# A pretend registry: path|name -> value
$script:reg = @{ 'HKLM:\SYSTEM\CurrentControlSet\Control\Print|RpcAuthnLevelPrivacyEnabled' = 0
                 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerIntegrity' = 1 }
$script:pt = 1
function Get-BrowserRegValue([string]$Path, [string]$Name) { $script:reg["$Path|$Name"] }
function Set-FixValue([string]$Path, [string]$Name, [string]$Kind, $Value) { if ($null -eq $Value) { $script:reg.Remove("$Path|$Name") } else { $script:reg["$Path|$Name"] = $Value } }
function Get-Item { [pscustomobject]@{} | Add-Member -MemberType ScriptMethod -Name GetValueKind -Value { 'DWord' } -PassThru }
function Get-CimInstance { [pscustomobject]@{ ProductType = $script:pt } }
$out = [ordered]@{}
$out.padding = Invoke-ActFixOn @{ fix = 'cert_padding' }
$out.padding_reg = $script:reg['HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck']
$out.spooler = Invoke-ActFixOn @{ fix = 'spooler_privacy' }
$out.spooler_gone = -not $script:reg.ContainsKey('HKLM:\SYSTEM\CurrentControlSet\Control\Print|RpcAuthnLevelPrivacyEnabled')
$out.ldap_ws = Invoke-ActFixOn @{ fix = 'ldap_signing' }                 # a workstation: not a DC
$script:pt = 2
$out.ldap = Invoke-ActFixOn @{ fix = 'ldap_signing' }
$out.ldap_reg = $script:reg['HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerIntegrity']
$out.unknown = Invoke-ActFixOn @{ fix = 'evil' }
$out.undo_spooler = Invoke-ActFixUndo @{ fix = 'spooler_privacy' }
$out.spooler_back = $script:reg['HKLM:\SYSTEM\CurrentControlSet\Control\Print|RpcAuthnLevelPrivacyEnabled']
$out.undo_ldap = Invoke-ActFixUndo @{ fix = 'ldap_signing' }
$out.ldap_back = $script:reg['HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters|LDAPServerIntegrity']
$out.undo_padding = Invoke-ActFixUndo @{ fix = 'cert_padding' }
$out.padding_back = $script:reg.ContainsKey('HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config|EnableCertPaddingCheck')
$out.undo_again = Invoke-ActFixUndo @{ fix = 'cert_padding' }
$out.undo_sb = Invoke-ActFixUndo @{ fix = 'secure_boot' }
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_turns_on_and_puts_back(tmp_path):
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__UNDO__", str(tmp_path / "fix-undo.json").replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    o = json.loads(p.stdout.strip().splitlines()[-1])
    assert o["padding"]["state"] == "done" and o["padding_reg"] == "1"
    assert "EnableCertPaddingCheck = 1, EnableCertPaddingCheck (Wow6432Node) = 1" in o["padding"]["detail"]   # owner 18 Dec
    assert "removed EnableCertPaddingCheck, removed EnableCertPaddingCheck (Wow6432Node)" in o["undo_padding"]["detail"]
    assert o["spooler"]["state"] == "done" and o["spooler_gone"] and "restart" in o["spooler"]["detail"]
    assert o["ldap_ws"]["state"] == "failed" and "domain controllers" in o["ldap_ws"]["detail"]
    assert o["ldap"]["state"] == "done" and o["ldap_reg"] == 2
    assert o["unknown"]["state"] == "failed"
    assert o["undo_spooler"]["state"] == "done" and o["spooler_back"] == 0          # the 0 that was there, put back
    assert o["undo_ldap"]["state"] == "done" and o["ldap_back"] == 1
    assert o["undo_padding"]["state"] == "done" and o["padding_back"] is False      # it wasn't there before
    assert o["undo_again"]["state"] == "failed" and o["undo_sb"]["state"] == "failed"


def test_fixes_counted_with_vulnerabilities(tmp_path):
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []}])
    h = m.hosts["pc01"]
    h.agent_report = {"os_family": "windows", "workstation": True, "fixes": {"cert_padding": 0, "wow64": False}}
    assert [f["key"] for f in m.fixes_off(h)] == ["cert_padding"]
    assert "plus 1 CVE whose fix is installed but not turned on" in m._with_fixes("No known vulnerabilities", m.fixes_off(h))
    m.agent_settings["hosts"].setdefault("pc01", {})["ignore"] = ["fix:cert_padding"]
    assert m.fixes_off(h) == []
    mp.undo()


def test_turned_on_list_and_what_the_agent_is_sent(tmp_path):
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []}])
    m.opts["agent_actions"] = True
    m.actions = A.Actions(tmp_path / "actions-own.json")     # its own, not shared with other tests
    agent = {"os_family": "windows", "agent_version": "2.0.0", "host_key": "pc01", "token_hash": "ab" * 32}
    acts = m.actions
    a = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")
    acts.record("pc01", [{"id": a["id"], "state": "done", "detail": "Turned on"}])
    assert [f["fix"] for f in m.fixes_turned_on("pc01")] == ["cert_padding"]
    u = acts.add("pc01", "fix_undo", "now", 0, 24, "admin", fix="cert_padding")
    acts.record("pc01", [{"id": u["id"], "state": "done", "detail": "Put back"}])
    assert m.fixes_turned_on("pc01") == []
    a2 = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="spectre")
    import main
    mp.setattr(main.SIGNER, "sign", lambda b: "sig:" + b.decode())
    out = m.actions_for(agent)
    mp.undo()
    sent = [x for x in out["actions"] if x["id"] == a2["id"]][0]
    assert sent["fix"] == "spectre" and sent["sig"].endswith("fix=spectre\n")


def test_sending_needs_a_listed_fix_and_the_tested_tick(tmp_path):
    import asyncio
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []}])
    m.hosts["pc01"].agent_report = {"os_family": "windows", "workstation": True, "fixes": {"cert_padding": 0, "wow64": False}}
    m.opts["agent_actions"] = True
    m.actions = A.Actions(tmp_path / "actions-own.json")     # its own, not shared with other tests
    m.agents = type("Ag", (), {"agents": {"a1": {"os_family": "windows", "agent_version": "2.0.0", "host_key": "pc01", "token_hash": "ab" * 32}}})()
    mp.setattr(m, "messages_now", lambda keys: asyncio.sleep(0, result=False))
    mp.setattr(main, "SUPERVISOR_TOKEN", "")
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            post = lambda **b: c.post("/api/actions", json={"key": "pc01", "mode": "now", "hours": 24, **b})
            r1 = await post(action="fix_on", fix="cert_padding")                    # not ticked
            r2 = await post(action="fix_on", fix="spectre", tested=True)            # not listed here (a workstation)
            r3 = await post(action="fix_on", fix="cert_padding", tested=True)
            r4 = await post(action="fix_undo", fix="spooler_privacy")              # never turned on from Rollcall
            r5 = await c.post("/api/actions/many", json={"keys": ["pc01"], "action": "fix_on", "mode": "now", "hours": 24})
            m.actions = A.Actions(tmp_path / "actions-again.json")
            r6 = await post(action="fix_on", fix="cert_padding")                   # ticked once: not asked again
            return [(r.status, (await r.json()).get("error", "")) for r in (r1, r2, r3, r4, r5, r6)]
    out = asyncio.run(go())
    mp.undo()
    assert out[0][0] == 400 and "tested" in out[0][1]
    assert out[1][0] == 400 and "isn't listed" in out[1][1]
    assert out[2][0] == 200
    assert out[3][0] == 400 and "wasn't turned on" in out[3][1]
    assert out[4][0] == 400 and "one device at a time" in out[4][1]
    assert out[5][0] == 200 and m.agent_settings["fixes_tested"]["cert_padding"]["by"]


def test_the_fix_row_shows_its_last_turn_on(tmp_path):
    """Owner 17 Dec: pressed Turn on and nothing showed. The row shows the latest request's state."""
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []}])
    m.actions = A.Actions(tmp_path / "actions-own.json")
    acts = m.actions
    assert m.fix_sent("pc01") == {}
    a = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")
    assert m.fix_sent("pc01")["cert_padding"]["state"] == "sent"
    acts.record("pc01", [{"id": a["id"], "state": "running", "detail": ""}])
    assert m.fix_sent("pc01")["cert_padding"]["state"] == "running"
    acts.record("pc01", [{"id": a["id"], "state": "failed", "detail": "Access denied"}])
    s = m.fix_sent("pc01")["cert_padding"]
    assert s["state"] == "failed" and s["detail"] == "Access denied" and s["by"] == "admin"
    acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")    # tried again: the newest counts
    assert m.fix_sent("pc01")["cert_padding"]["state"] == "sent"
    h = m.hosts["pc01"]
    h.agent_report = {"os_family": "windows", "workstation": True, "fixes": {"cert_padding": 0, "wow64": False}}
    from types import SimpleNamespace
    if m.agents is None:
        m.agents = SimpleNamespace(agents={})
    f = [x for x in m.details(h, True)["fixes"] if x["key"] == "cert_padding"][0]
    assert f["sent"]["state"] == "sent"
    mp.undo()


def test_page_shows_the_fix_state():
    html = (Path(__file__).resolve().parents[1] / "rollcall/app/web/index.html").read_text(encoding="utf-8")
    assert "function fixCell(" in html and "waiting for the agent" in html and "fixPoll(0)" in html


def test_secure_boot_error_is_readable():
    """Owner 18 Dec: "InProgress, error 2147942405" said nothing. Now the code is in hex with what it means."""
    assert P.sb_error(2147942405) == "0x80070005 (access denied)"
    assert P.sb_error(-2147024891) == "0x80070005 (access denied)"      # the same, read as a signed DWORD
    assert P.sb_error("2147942419") == "0x80070013 (write protected)"
    assert P.sb_error(0x80070001) == "0x80070001"
    f = P.findings({"sb_on": 1, "sb_status": "InProgress", "sb_error": 2147942405, "cert_padding": 1}, False, False)
    assert [x["now"] for x in f if x["key"] == "secure_boot"] == ["InProgress, error 0x80070005 (access denied)"]
    html = (Path(__file__).resolve().parents[1] / "rollcall/app/web/index.html").read_text(encoding="utf-8")
    assert "but Windows couldn't finish it." in html


def test_off_again_and_undone(tmp_path):
    """Owner 18 Dec: turned on, then an in-place upgrade reset it and an Undo ran; the row stayed "Turned on" with no
    Turn on button. Now a done Undo clears it, and a report 15 minutes after a Turn on that still shows it off says so."""
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "10.0.1.1", "checks": []}])
    m.actions = A.Actions(tmp_path / "actions-own.json")
    acts = m.actions
    a = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")
    acts.record("pc01", [{"id": a["id"], "state": "done", "detail": "Turned on"}])
    at = m.fix_sent("pc01")["cert_padding"]["at"]
    assert m.fix_sent("pc01", at + 300)["cert_padding"]["state"] == "done"         # the next report or so: still done
    assert m.fix_sent("pc01", at + 1000)["cert_padding"]["state"] == "off_again"   # later and still listed as off
    assert m.fix_sent("pc01", None)["cert_padding"]["state"] == "done"
    b = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="secure_boot")
    acts.record("pc01", [{"id": b["id"], "state": "done", "detail": "Turned on"}])
    assert m.fix_sent("pc01", at + 5000)["secure_boot"]["state"] == "done"         # Windows takes restarts for this one
    u = acts.add("pc01", "fix_undo", "now", 0, 24, "admin", fix="cert_padding")
    assert m.fix_sent("pc01")["cert_padding"]["state"] == "done"                     # Undo not done yet
    acts.record("pc01", [{"id": u["id"], "state": "done", "detail": "Put back"}])
    assert "cert_padding" not in m.fix_sent("pc01")                                  # undone: Turn on shows again
    c = acts.add("pc01", "fix_on", "now", 0, 24, "admin", fix="cert_padding")        # and it can be sent again
    assert m.fix_sent("pc01")["cert_padding"]["state"] == "sent" and c
    mp.undo()
    html = (Path(__file__).resolve().parents[1] / "rollcall/app/web/index.html").read_text(encoding="utf-8")
    assert 'if (s.state === "off_again")' in html
    ps = (Path(__file__).resolve().parents[1] / "rollcall/app/agent/RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "function Get-FixValueName" in ps and '"$Name (Wow6432Node)"' in ps
