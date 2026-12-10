"""Key rotation (#22): the KRBTGT age as a setting, the Entra Seamless SSO key's age, and fixed ASP.NET machine keys
on IIS servers, checked against Microsoft's list of publicly disclosed keys on the server itself. Made-up names and
made-up keys only.

Run from the repository root:  python3 -m pytest tests/test_key_rotation.py
"""
import hashlib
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


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def report(checks):
    return {"hostname": "DC01", "os_family": "windows", "checks": checks}


def check(res, key):
    return next((c for c in res["checks"] if c["key"] == key), None)


# ---------------------------------------------------------------------------------------------------------------
# KRBTGT and Seamless SSO, on the PDC emulator
# ---------------------------------------------------------------------------------------------------------------
def test_krbtgt_age_is_a_setting():
    now = time.time()
    dm = {"domain": "contoso.local", "krbtgt_pwd_set": iso(now - 100 * DAY), "groups": []}
    r = agents.normalize_report(report({"domain": dm}))
    assert check(agents.evaluate(r, {}, now, {}), "domain")["level"] == agents.OK            # 100 days: fine at 180
    c = check(agents.evaluate(r, {"agent_krbtgt_days": 90}, now, {}), "domain")
    assert c["level"] == agents.WARN and "KRBTGT password last reset 100 days ago" in c["detail"]


def test_seamless_sso_key_age():
    now = time.time()
    base = {"domain": "contoso.local", "krbtgt_pwd_set": iso(now - 10 * DAY), "groups": []}
    # Not set up: nothing said about it
    r = agents.normalize_report(report({"domain": dict(base)}))
    c = check(agents.evaluate(r, {}, now, {}), "domain")
    assert c["level"] == agents.OK and "Seamless SSO" not in c["detail"]
    # Rolled over 12 days ago: fine, and said
    r = agents.normalize_report(report({"domain": {**base, "sso_pwd_set": iso(now - 12 * DAY)}}))
    assert r["checks"]["domain"]["sso_pwd_set"]
    c = check(agents.evaluate(r, {}, now, {}), "domain")
    assert c["level"] == agents.OK and "Seamless SSO key rolled over 12 days ago" in c["detail"]
    # 45 days: amber at Microsoft's 30, fine with a 60-day setting
    r = agents.normalize_report(report({"domain": {**base, "sso_pwd_set": iso(now - 45 * DAY)}}))
    c = check(agents.evaluate(r, {}, now, {}), "domain")
    assert c["level"] == agents.WARN and "Seamless SSO key (AZUREADSSOACC) last rolled over 45 days ago" in c["detail"]
    assert check(agents.evaluate(r, {"agent_sso_key_days": 60}, now, {}), "domain")["level"] == agents.OK


# ---------------------------------------------------------------------------------------------------------------
# ASP.NET machine keys: the add-on's side
# ---------------------------------------------------------------------------------------------------------------
def test_microsoft_list_is_shipped_and_sent_only_when_needed():
    ver, hashes = agents.machine_key_list()
    hs = hashes.split(",")
    assert ver.startswith("Microsoft ") and len(hs) > 7000 and all(len(h) == 16 for h in hs)
    assert len(set(hs)) == len(hs)
    fixed = {"files": 3, "keys": [{"file": r"C:\inetpub\wwwroot\web.config", "site": "Default Web Site", "keys": "validation", "since": iso(time.time())}]}
    assert agents.machine_key_list_due(report({"machine_keys": fixed}))
    assert not agents.machine_key_list_due(report({"machine_keys": {**fixed, "list": ver}}))       # already has it
    assert not agents.machine_key_list_due(report({"machine_keys": {"files": 3, "keys": []}}))      # nothing to compare
    assert not agents.machine_key_list_due(report({}))


def test_machine_key_levels():
    now = time.time()
    ver = agents.machine_key_list()[0]
    k = lambda f, age, disclosed=False: {"file": f, "site": "Intranet", "keys": "validation and decryption",  # noqa: E731
                                         "since": iso(now - age * DAY), "disclosed": disclosed}
    ev = lambda keys, opts=None: check(agents.evaluate(agents.normalize_report(report(  # noqa: E731
        {"machine_keys": {"files": 5, "list": ver, "keys": keys}})), opts or {}, now, {}), "machinekeys")
    # None fixed
    c = ev([])
    assert c["level"] == agents.OK and "No fixed ASP.NET machine keys (5 configuration file(s) checked)" == c["detail"]
    # Fixed but recent (Exchange, SharePoint and farms need one): fine, and said
    c = ev([k(r"D:\Sites\Intranet\web.config", 20)])
    assert c["level"] == agents.OK and "1 fixed machine key(s), none disclosed or older than 180 days" in c["detail"]
    # Unchanged past the setting: amber; the age check can be turned off
    c = ev([k(r"D:\Sites\Intranet\web.config", 20), k(r"D:\Sites\Old\web.config", 400)])
    assert c["level"] == agents.WARN and c["detail"].startswith(r"Fixed ASP.NET machine key unchanged for 400 days in Intranet (D:\Sites\Old\web.config)")
    assert ev([k(r"D:\Sites\Old\web.config", 400)], {"agent_machine_key_days": 0})["level"] == agents.OK
    # On Microsoft's list: red, whatever its age
    c = ev([k(r"D:\Sites\Old\web.config", 400), k(r"D:\Sites\Shop\web.config", 2, True)])
    assert c["level"] == agents.CRIT and "Publicly disclosed ASP.NET machine key in Intranet (D:\\Sites\\Shop\\web.config)" in c["detail"]
    # The check never carries a key: only files, sites and dates
    assert "validationKey" not in json.dumps(c)


def test_ignoring_a_machine_key_file():
    assert agents.clean_ignore_item("machinekey", r"D:\Sites\Shop\web.config") == r"machinekey:D:\Sites\Shop\web.config"
    ign = agents.Ignore([r"machinekey:D:\Sites\Shop\web.config"])
    now = time.time()
    mk = {"files": 2, "list": "x", "keys": [{"file": r"D:\Sites\Shop\web.config", "site": "Shop", "keys": "validation", "since": iso(now), "disclosed": True}]}
    assert agents.machine_key_state(mk, now, 180, ign)[0] == agents.OK


# ---------------------------------------------------------------------------------------------------------------
# ASP.NET machine keys: the Windows agent's side, with IIS's appcmd stood in for
# ---------------------------------------------------------------------------------------------------------------
KEY_LEAKED = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"   # made up; put on the "disclosed" list below
KEY_OWN = "0F1E2D3C4B5A69788796A5B4C3D2E1F00F1E2D3C4B5A69788796A5B4C3D2E1F0"
KEY_DEC = "11223344556677889900AABBCCDDEEFF11223344556677889900AABB"
KEY_NEW = "FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210FEDCBA9876543210"

SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Get-MachineKeyFiles', 'Get-MachineKeys', 'ConvertTo-UtcString') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$DataPath = '__DATA__'
$env:windir = '__WIN__'
function Invoke-AppCmd([string[]]$Arguments) { return (Get-Content -Raw '__VDIRS__') }
$State = @{}
$out = [ordered]@{}
$out.first = Get-MachineKeys $State
$out.seen = $State.mk_seen
# The list arrives (as the report's reply would bring it): the next run says which key is disclosed
Set-Content -LiteralPath (Join-Path $DataPath 'disclosed-keys.txt') -Value @('Microsoft test', '__LEAKED__') -Encoding ASCII
$out.second = Get-MachineKeys $State
# A file rewritten with the same key keeps its age; a new key starts again
(Get-Item '__SHOP__').LastWriteTimeUtc = (Get-Date).ToUniversalTime()
Set-Content -LiteralPath '__INTRA__' -Value (Get-Content -Raw '__INTRA__').Replace('__OWN__', '__NEW__')
$out.third = Get-MachineKeys $State
$out | ConvertTo-Json -Depth 6 -Compress
"""


def _web_config(key_v, key_d=None, auto=False):
    mk = '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />' if auto else \
        f'<machineKey validationKey="{key_v}"' + (f' decryptionKey="{key_d}"' if key_d else "") + ' validation="HMACSHA256" />'
    return f'<?xml version="1.0"?>\n<configuration>\n  <system.web>\n    {mk}\n  </system.web>\n</configuration>\n'


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_finds_fixed_keys_and_compares_them_itself(tmp_path):
    data, win = tmp_path / "data", tmp_path / "win"
    data.mkdir()
    cfg = win / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "Config"
    cfg.mkdir(parents=True)
    (cfg / "machine.config").write_text(_web_config(None, auto=True))                       # AutoGenerate: not fixed
    (cfg / "web.config").write_text("<configuration><system.web /></configuration>")
    shop, intra, plain = tmp_path / "sites" / "shop", tmp_path / "sites" / "intranet", tmp_path / "sites" / "plain"
    for d in (shop, intra, plain):
        d.mkdir(parents=True)
    (shop / "web.config").write_text(_web_config(KEY_LEAKED))
    (intra / "web.config").write_text(_web_config(KEY_OWN, KEY_DEC))
    (plain / "web.config").write_text("<configuration />")
    old = time.time() - 300 * DAY
    os.utime(shop / "web.config", (old, old))
    vdirs = tmp_path / "vdirs.xml"
    vdirs.write_text('<?xml version="1.0"?>\n<appcmd>\n'
                     f'<VDIR VDIR.NAME="Shop/" APP.NAME="Shop/" path="/" physicalPath="{shop}" />\n'
                     f'<VDIR VDIR.NAME="Intranet/" APP.NAME="Intranet/" path="/" physicalPath="{intra}" />\n'
                     f'<VDIR VDIR.NAME="Intranet/docs" APP.NAME="Intranet/" path="/docs" physicalPath="{plain}" />\n'
                     f'<VDIR VDIR.NAME="Gone/" APP.NAME="Gone/" path="/" physicalPath="{tmp_path / "missing"}" />\n</appcmd>\n')
    leaked = hashlib.sha256(KEY_LEAKED.upper().encode()).hexdigest().upper()[:16]
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)).replace("__DATA__", str(data)).replace("__WIN__", str(win))
                 .replace("__VDIRS__", str(vdirs)).replace("__LEAKED__", leaked).replace("__SHOP__", str(shop / "web.config"))
                 .replace("__INTRA__", str(intra / "web.config")).replace("__OWN__", KEY_OWN).replace("__NEW__", KEY_NEW))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    raw = p.stdout.strip().splitlines()[-1]
    out = json.loads(raw)
    # No key, in any form a person could use, in what the agent sends or keeps
    for k in (KEY_LEAKED, KEY_OWN, KEY_DEC, KEY_NEW):
        assert k not in raw and k.lower() not in raw.lower()
    first = out["first"]
    assert first["files"] == 5 and "list" not in first                 # machine.config, root web.config, three sites' files
    by = {Path(k["file"]).parent.name: k for k in first["keys"]}
    assert set(by) == {"shop", "intranet"}                              # AutoGenerate and no machineKey: not listed
    assert by["shop"]["site"] == "Shop" and by["shop"]["keys"] == "validation"
    assert by["intranet"]["keys"] == "validation and decryption"
    assert "disclosed" not in by["shop"]                                # no list yet: not said either way
    assert abs(agents._ts(by["shop"]["since"]) - old) < 5              # the age starts from the file's last change
    # With Microsoft's list: the leaked key is found, the own one isn't
    second = {Path(k["file"]).parent.name: k for k in out["second"]["keys"]}
    assert out["second"]["list"] == "Microsoft test"
    assert second["shop"]["disclosed"] is True and second["intranet"]["disclosed"] is False
    # Rewritten with the same key: still 300 days old. A new key: the count starts again (the file's new date)
    third = {Path(k["file"]).parent.name: k for k in out["third"]["keys"]}
    assert third["shop"]["since"] == by["shop"]["since"]
    assert agents._ts(third["intranet"]["since"]) > time.time() - 3600
    # And the add-on reads it as expected: red for the disclosed key
    r = agents.normalize_report(report({"machine_keys": out["second"]}))
    c = check(agents.evaluate(r, {}, time.time(), {}), "machinekeys")
    assert c["level"] == agents.CRIT and "Shop" in c["detail"]


DENIED = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Get-MachineKeyFiles', 'Get-MachineKeys', 'ConvertTo-UtcString') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }.GetNewClosure(), $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$DataPath = '__DATA__'
$env:windir = '__WIN__'
function Invoke-AppCmd([string[]]$Arguments) { return (Get-Content -Raw '__VDIRS__') }
# What SYSTEM met on one server (owner, 10 Dec): a folder it may not look in, and a file it may not read
function Test-Path {
  param([string]$LiteralPath, $PathType)
  if ($LiteralPath -like '*locked*') { throw [UnauthorizedAccessException]'Access is denied' }
  Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}
function Get-Content {
  param([string]$LiteralPath, [switch]$Raw)
  if ($LiteralPath -like '*private*') { throw [UnauthorizedAccessException]"Access to the path '$LiteralPath' is denied." }
  Microsoft.PowerShell.Management\Get-Content @PSBoundParameters
}
$State = @{}
Get-MachineKeys $State | ConvertTo-Json -Depth 6 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_a_folder_system_cannot_read_doesnt_stop_the_check(tmp_path):
    data, win = tmp_path / "data", tmp_path / "win"
    data.mkdir()
    (win / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "Config").mkdir(parents=True)
    shop, locked, private = tmp_path / "shop", tmp_path / "locked", tmp_path / "private"
    for d in (shop, locked, private):
        d.mkdir()
        (d / "web.config").write_text(_web_config(KEY_OWN))
    vdirs = tmp_path / "vdirs.xml"
    vdirs.write_text('<?xml version="1.0"?>\n<appcmd>\n'
                     f'<VDIR VDIR.NAME="Shop/" physicalPath="{shop}" />\n'
                     f'<VDIR VDIR.NAME="Files/" physicalPath="{locked}" />\n'
                     f'<VDIR VDIR.NAME="Intranet/" physicalPath="{private}" />\n</appcmd>\n')
    f = tmp_path / "t.ps1"
    f.write_text(DENIED.replace("__AGENT__", str(AGENT)).replace("__DATA__", str(data)).replace("__WIN__", str(win))
                 .replace("__VDIRS__", str(vdirs)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    raw = p.stdout.strip().splitlines()[-1]
    out = json.loads(raw)
    assert KEY_OWN not in raw
    # The readable site is still checked...
    assert [Path(k["file"]).parent.name for k in out["keys"]] == ["shop"] and out["files"] == 1
    # ...and the two it couldn't read are named, with why
    un = {u["site"]: u for u in out["unreadable"]}
    assert set(un) == {"Files", "Intranet"} and all("denied" in u["error"] for u in un.values())
    r = agents.normalize_report(report({"machine_keys": out}))
    assert len(r["checks"]["machine_keys"]["unreadable"]) == 2
    c = check(agents.evaluate(r, {}, time.time(), {}), "machinekeys")
    assert c["level"] == agents.OK and "couldn't read 2 file(s)" in c["detail"]



@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_a_folder_on_another_server_is_counted_not_listed(tmp_path):
    # Owner, 10 Dec: a virtual folder on another server, which this server's account may not read, sat under
    # "Couldn't read" on every report. Now it's counted; a local folder SYSTEM may not read is still listed.
    data, win = tmp_path / "data", tmp_path / "win"
    data.mkdir()
    (win / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "Config").mkdir(parents=True)
    shop, private = tmp_path / "shop", tmp_path / "private"
    for d in (shop, private):
        d.mkdir()
        (d / "web.config").write_text(_web_config(KEY_OWN))
    vdirs = tmp_path / "vdirs.xml"
    vdirs.write_text('<?xml version="1.0"?>\n<appcmd>\n'
                     f'<VDIR VDIR.NAME="Shop/" physicalPath="{shop}" />\n'
                     f'<VDIR VDIR.NAME="Intranet/" physicalPath="{private}" />\n'
                     '<VDIR VDIR.NAME="Shop/files" physicalPath="\\\\SRV02\\locked-files" />\n</appcmd>\n')
    f = tmp_path / "t.ps1"
    f.write_text(DENIED.replace("__AGENT__", str(AGENT)).replace("__DATA__", str(data)).replace("__WIN__", str(win))
                 .replace("__VDIRS__", str(vdirs)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["remote_unchecked"] == 1
    assert [u["site"] for u in out["unreadable"]] == ["Intranet"]          # the local one is still a problem to show
    assert [Path(k["file"]).parent.name for k in out["keys"]] == ["shop"]
    r = agents.normalize_report(report({"machine_keys": out}))
    assert r["checks"]["machine_keys"]["remote_unchecked"] == 1
