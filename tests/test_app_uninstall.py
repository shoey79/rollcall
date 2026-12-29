"""Uninstalling a program from Rollcall (owner, 25 Dec: "the ability to UNINSTALL apps from computers, an example is the
VLC player where both 32 and 64 bit versions existed"). Rollcall names one entry from the device's software list;
the agent finds how to remove it silently from the computer's own registry. Names and versions are made up.

Run from the repository root:  python3 -m pytest tests/test_app_uninstall.py
"""
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
APPS = [{"name": "VLC media player", "version": "3.0.21", "arch": "x64", "scope": "machine", "code": "VLC media player"},
        {"name": "VLC media player", "version": "3.0.18", "arch": "x86", "scope": "machine", "code": "VLC media player"},
        {"name": "Zoom Workplace", "version": "6.2.0", "arch": "", "scope": "user", "code": "ZoomUMX", "user": "alex"},
        {"name": "Rollcall Agent", "version": "2.1.12", "arch": "x64", "scope": "machine", "code": "RollcallAgent"},
        {"name": "7-Zip 24.08 (x64 edition)", "version": "24.08.00.0", "arch": "x64", "scope": "machine",
         "code": "{23170F69-40C1-2702-2408-000001000000}"}]


def test_only_a_listed_program_for_the_whole_computer():
    e = A.uninstall_entry(APPS, "VLC media player", "VLC media player", "x86")
    assert e == {"app": "VLC media player", "version": "3.0.18", "code": "VLC media player", "arch": "x86"}   # the 32-bit one
    with pytest.raises(ValueError, match="one user only"):
        A.uninstall_entry(APPS, "Zoom Workplace", "ZoomUMX", "")
    with pytest.raises(ValueError, match="Rollcall's own agent"):
        A.uninstall_entry(APPS, "Rollcall Agent", "RollcallAgent", "x64")
    with pytest.raises(ValueError, match="isn't in this device's software list"):
        A.uninstall_entry(APPS, "VLC media player", "VLC media player", "arm64")
    with pytest.raises(ValueError, match="isn't in this device's software list"):
        A.uninstall_entry(APPS, "Something", "..\\..\\Run", "x64")


def test_the_action_is_signed_with_the_entry_and_one_at_a_time(tmp_path):
    assert A.ACTIONS["app_uninstall"] == ("Uninstall an app", ("idle", "warn", "now"))
    assert "app_uninstall" in A.OS_ACTIONS["windows"] and "app_uninstall" not in A.OS_ACTIONS["linux"]
    assert "app_uninstall" in A.ONE_AT_A_TIME and "app_uninstall" in A.SOFTWARE_ONLY and A.ACTION_MIN["app_uninstall"] == "2.1.12"
    acts = A.Actions(tmp_path / "a.json")
    entry = A.uninstall_entry(APPS, "VLC media player", "VLC media player", "x86")
    a = acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app=entry)
    t = A.signed_text(a, "0123456789abcdef").decode()
    assert t.endswith("app=VLC media player\nversion=3.0.18\ncode=VLC media player\narch=x86\n")
    with pytest.raises(ValueError, match="already on its way"):
        acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app=entry)
    acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app=A.uninstall_entry(APPS, "VLC media player", "VLC media player", "x64"))  # the other copy
    with pytest.raises(ValueError, match="Which program"):
        acts.add("pc02", "app_uninstall", "now", 0, 24, "admin", app={})
    # The agent builds the same text to check the signature
    assert "if ([string]$A.action -eq 'app_uninstall') { $t += \"app=$([string]$A.app)`nversion=$([string]$A.version)`ncode=$([string]$A.code)`narch=$([string]$A.arch)`n\" }" in AGENT
    assert "foreach ($f in 'app', 'version', 'code', 'arch') { $item[$f] = [string]$a.$f }" in AGENT
    assert "'app_uninstall' { Invoke-ActAppUninstall $next }" in AGENT and "app_uninstall   = @('idle', 'warn', 'now')" in AGENT


def test_server_checks_the_list_and_page_button():
    src = (APP / "main.py").read_text(encoding="utf-8")
    assert 'app = actlib.uninstall_entry(monitor.software(h.agent_id).get("apps") or []' in src
    assert '**({k: a.get(k) or "" for k in actlib.UNINSTALL_FIELDS} if a["action"] == "app_uninstall" else {}),' in src
    assert "and k not in actlib.SELF_ONLY and k not in actlib.SOFTWARE_ONLY and k not in actlib.VM_ACTIONS]" in src     # not a plain Actions button
    assert "data-appuninst=" in PAGE and 'action: "app_uninstall", app: b.dataset.appname, code: b.dataset.appuninst' in PAGE
    assert 'a.scope !== "user" && a.code && !/rollcall/i.test(a.name)' in PAGE


PS = shutil.which("pwsh")


def ps(script):
    fns = AGENT[AGENT.index("function Split-CommandLine"):AGENT.index("function Invoke-ActAppUninstall")]
    p = subprocess.run([PS, "-NoProfile", "-NonInteractive", "-Command", fns + "\n" + script], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    return p.stdout


@pytest.mark.skipif(not PS, reason="needs pwsh")
def test_how_each_kind_is_removed_silently(tmp_path):
    nsis = tmp_path / "uninstall.exe"
    nsis.write_bytes(b"MZ" + b"\0" * 5000 + b"Nullsoft Install System v3.09" + b"\0" * 100)
    inno = tmp_path / "unins000.exe"
    inno.write_bytes(b"MZ" + b"\0" * 100)
    plain = tmp_path / "remove.exe"
    plain.write_bytes(b"MZ" + b"\0" * 100)
    out = ps(f"""
$r = @()
$r += Get-UninstallCommand ([pscustomobject]@{{ UninstallString = 'MsiExec.exe /X{{23170F69-40C1-2702-2408-000001000000}}'; WindowsInstaller = 1 }}) '{{23170F69-40C1-2702-2408-000001000000}}'
$r += Get-UninstallCommand ([pscustomobject]@{{ UninstallString = '"{nsis}"' }}) 'VLC media player'
$r += Get-UninstallCommand ([pscustomobject]@{{ UninstallString = '"{inno}"' }}) 'Thing_is1'
$r += Get-UninstallCommand ([pscustomobject]@{{ UninstallString = '"{plain}" /remove'; QuietUninstallString = '"{plain}" /remove /quiet' }}) 'Other'
$r | ForEach-Object {{ [pscustomobject]@{{ how = $_.how; args = $_.args; file = (Split-Path -Leaf $_.file) }} }} | ConvertTo-Json -Compress
'none=' + [string]($null -eq (Get-UninstallCommand ([pscustomobject]@{{ UninstallString = '"{plain}"' }}) 'Asks'))
""")
    got = json.loads(out.splitlines()[0])
    assert got[0] == {"how": "Windows Installer", "args": "/x {23170F69-40C1-2702-2408-000001000000} /qn /norestart", "file": "msiexec.exe"}
    assert got[1] == {"how": "NSIS", "args": "/S", "file": "uninstall.exe"}
    assert got[2] == {"how": "Inno Setup", "args": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART", "file": "unins000.exe"}
    assert got[3] == {"how": "its quiet uninstall", "args": "/remove /quiet", "file": "remove.exe"}
    assert out.splitlines()[1] == "none=True"   # an uninstaller that would wait for clicks isn't run


def test_agent_checks_before_removing():
    fn = AGENT[AGENT.index("function Invoke-ActAppUninstall"):AGENT.index("# Turning on a fix that needs a setting")]
    assert "isn't installed any more" in fn and "nothing was removed" in fn and "Refresh its software list" in fn
    assert "doesn't say how to uninstall it without someone clicking through it" in fn
    assert "for ($i = 0; $i -lt 90 -and (Test-Path -LiteralPath $path); $i++)" in fn   # done when the entry has gone
    assert "'HKLM:\\SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall'" in AGENT   # 32-bit from its own key
    assert "[\\\\/*?\\r\\n]" in AGENT
    import re
    v = tuple(int(x) for x in re.search(r"\$AgentVersion = '([\d.]+)'", AGENT).group(1).split("."))
    assert v >= (2, 1, 12)   # uninstall arrived in 2.1.12
