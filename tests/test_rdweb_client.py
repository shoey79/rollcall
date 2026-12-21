"""The Remote Desktop web client (1.139, owner 21 Dec): which version an RD Web Access server publishes to users, and
whether Microsoft has a newer one. Amber, never red, and Ignore turns it off. Made-up versions and names only."""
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
sys.path.insert(0, str(ROOT / "tests"))
import agents  # noqa: E402
import rdweb  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
WIN_PS = shutil.which("powershell.exe") if os.name == "nt" else None
PWSH = WIN_PS or os.environ.get("PWSH") or shutil.which("pwsh")
NOW = time.time()

CATALOG = {"packages": [
    {"packageId": "rdwebclient", "version": "1.0.24.0", "url": "https://example.invalid/a.zip"},
    {"packageId": "rdwebclient", "version": "2.1.0.0", "url": "https://example.invalid/b.zip", "minRDWebClientManagementVersion": "1.0.4"},
    {"packageId": "rdwebclient", "version": "2.0.9.0-preview", "url": "https://example.invalid/c.zip"},
    {"version": "not a version"}]}


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_versions_and_the_catalogue():
    assert rdweb.vkey("1.0.24.0") == (1, 0, 24, 0) and rdweb.vkey("2.0.9.0-preview") == (2, 0, 9, 0) and rdweb.vkey("x") == ()
    assert rdweb.vkey("1.0.24.0") < rdweb.vkey("1.0.100.0")                     # by number, not as text
    assert rdweb.from_catalog(CATALOG) == {"version": "2.1.0.0", "min_module": "1.0.4"}
    assert rdweb.from_catalog({}) is None and rdweb.from_catalog("nonsense") is None


def rw(*packages, module="1.0.4"):
    return rdweb.clean({"packages": [{"version": v, "published": p} for v, p in packages], "module": module,
                        "production_set": True, "test_set": True})


@pytest.mark.parametrize("server,latest,update,line", [
    (rw(("1.0.24.0", ["Production"])), {"version": "2.1.0.0"}, True, "update available: 2.1.0.0 (users get 1.0.24.0)"),
    (rw(("1.0.24.0", ["Production"]), ("2.1.0.0", ["Test"])), {"version": "2.1.0.0"}, True,
     "update available: 2.1.0.0 (users get 1.0.24.0); 2.1.0.0 is on the test page, ready to publish"),
    (rw(("1.0.24.0", ["Production"]), module="1.0.1"), {"version": "2.1.0.0", "min_module": "1.0.4"}, True,
     "update available: 2.1.0.0 (users get 1.0.24.0); it needs RDWebClientManagement 1.0.4 or later (this server has 1.0.1)"),
    (rw(("2.1.0.0", ["Production", "Test"])), {"version": "2.1.0.0"}, False, "Users get 2.1.0.0, the newest"),
    (rw(("2.1.0.0", ["Production"])), None, False, "Users get 2.1.0.0"),
    (rw(("2.1.0.0", []),), {"version": "2.1.0.0"}, False, "Web client 2.1.0.0 is installed but not published to users"),
    (rw(), {"version": "2.1.0.0"}, False, "Web client management is installed, but no web client package is"),
])
def test_what_it_says(server, latest, update, line):
    assert rdweb.state(server, latest) == (update, line)


def test_clean_keeps_only_versions_and_known_places():
    got = rdweb.clean({"packages": [{"version": "1.0.24.0", "published": "Production"}, {"version": "x"},
                                    {"version": "2.1.0.0", "published": ["Test", "Elsewhere"]}, "junk"], "module": "evil; rm"})
    assert got["packages"] == [{"version": "2.1.0.0", "published": ["Test"]}, {"version": "1.0.24.0", "published": ["Production"]}]
    assert got["module"] is None and rdweb.clean("nope") is None


def check(server, settings=None):
    r = agents.normalize_report({"hostname": "RDWEB01", "os_family": "windows", "uptime_s": 86400, "collected": iso(NOW),
                                 "checks": {"rdweb": server}})
    r["checks"]["rdweb"]["latest"] = {"version": "2.1.0.0"}
    return next(x for x in agents.evaluate(r, {}, NOW, settings or {})["checks"] if x["key"] == "rdweb")


def test_amber_and_ignore():
    old = {"packages": [{"version": "1.0.24.0", "published": ["Production"]}], "module": "1.0.4"}
    c = check(old)
    assert c["level"] == agents.WARN and c["label"] == "RD web client" and "update available" in c["detail"]
    assert check(old, {"ignore": ["update:RD web client"]})["level"] == agents.OK
    assert check({"packages": [{"version": "2.1.0.0", "published": ["Production"]}]})["level"] == agents.OK


def test_rollcall_reads_the_catalogue_only_when_needed_and_never_goes_backwards(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "RDWEB_FEED_PATH", tmp_path / "rdweb.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "rdweb01", "name": "RDWEB01", "host": "10.0.1.20", "checks": []}])
    assert m._rdweb_servers() == [] and m.rdweb_latest() is None
    m.hosts["rdweb01"].agent_report = {"checks": {"rdweb": {"packages": [{"version": "2.2.0.0", "published": []}]}}}
    assert m.rdweb_latest() == {"version": "2.2.0.0", "from": "your servers"}
    m.rdweb_feed = {"version": "2.1.0.0", "min_module": "1.0.4"}
    assert m.rdweb_latest()["version"] == "2.2.0.0"                     # Microsoft's list is behind what's installed
    m.rdweb_feed = {"version": "2.3.0.0", "min_module": "1.0.4"}
    assert m.rdweb_latest() == {"version": "2.3.0.0", "from": "Microsoft", "min_module": "1.0.4"}
    assert m.rdweb_latest({"packages": [{"version": "9.0.0.0"}]})["version"] == "9.0.0.0"


def test_the_page_has_its_section():
    assert 'sect("RD web client"' in PAGE and 'rdweb: ["software", "RD web client"]' in PAGE
    assert 'ignBtn("update", "RD web client"' in PAGE


SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
$f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq 'Get-RdWebClient' }, $true)
. ([scriptblock]::Create($f.Extent.Text))
$env:ProgramFiles = '__PF__'
$env:windir = '__WIN__'
function Get-Module { [pscustomobject]@{ Name = 'RDWebClientManagement'; Version = [version]'1.0.4' }; [pscustomobject]@{ Name = 'RDWebClientManagement'; Version = [version]'1.0.1' } }
$none = Get-RdWebClient
$env:ProgramFiles = '__PF2__'
$got = Get-RdWebClient
@{ none = ($null -eq $none); got = $got } | ConvertTo-Json -Depth 6 -Compress
"""

APPHOST = """<?xml version="1.0" encoding="UTF-8"?>
<configuration><system.applicationHost><sites><site name="Default Web Site" id="1">
  <application path="/"><virtualDirectory path="/" physicalPath="%SystemDrive%\\inetpub\\wwwroot" /></application>
  <application path="/RDWeb" applicationPool="RDWebAccess">
    <virtualDirectory path="/" physicalPath="C:\\Windows\\Web\\RDWeb" />
    <virtualDirectory path="/webclient" physicalPath="%RDPF%\\RemoteDesktopWeb\\Internal\\Clients\\aaa111\\content" />
    <virtualDirectory path="/webclient/config" physicalPath="%RDPF%\\RemoteDesktopWeb\\Internal\\Config" />
    <virtualDirectory path="/webclient-test" physicalPath="%RDPF%\\RemoteDesktopWeb\\Internal\\Clients\\bbb222\\content\\" />
  </application>
</site></sites></system.applicationHost></configuration>"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_reads_packages_and_what_iis_publishes(tmp_path):
    pf, win = tmp_path / "pf", tmp_path / "win"
    clients = pf / "RemoteDesktopWeb" / "Internal" / "Clients"
    for folder, ver in (("aaa111", "1.0.24.0"), ("bbb222", "2.1.0.0"), ("ccc333", "1.0.11.0")):
        (clients / folder / "content").mkdir(parents=True)
        (clients / folder / "manifest.json").write_text(json.dumps({"version": ver}))
    (clients / "broken").mkdir()
    (clients / "broken" / "manifest.json").write_text("{not json")
    cfg = win / "System32" / "inetsrv" / "config"
    cfg.mkdir(parents=True)
    os.environ["RDPF"] = str(pf)
    (cfg / "applicationHost.config").write_text(APPHOST)
    f = tmp_path / "t.ps1"
    f.write_text(SCRIPT.replace("__AGENT__", str(AGENT)).replace("__PF2__", str(pf)).replace("__PF__", str(tmp_path / "nothing"))
                 .replace("__WIN__", str(win)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120, env={**os.environ, "RDPF": str(pf)})
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["none"] is True                                           # not an RD Web Access server: nothing sent
    got = rdweb.clean(out["got"])
    assert got["module"] == "1.0.4" and got["production_set"] and got["test_set"]
    assert got["packages"] == [{"version": "2.1.0.0", "published": ["Test"]}, {"version": "1.0.24.0", "published": ["Production"]},
                               {"version": "1.0.11.0", "published": []}]
    assert rdweb.state(got, {"version": "2.1.0.0"}) == (True, "update available: 2.1.0.0 (users get 1.0.24.0); 2.1.0.0 is on the test page, ready to publish")


def test_the_agent_is_still_ascii_and_newer():
    src = AGENT.read_text(encoding="utf-8")
    import re
    ver = tuple(int(x) for x in re.search(r"\$AgentVersion = '([\d.]+)'", src).group(1).split("."))
    assert all(ord(ch) < 128 for ch in src) and ver >= (1, 0, 108)
    assert "$rdw = Measure-Step 'rd web client' { Get-RdWebClient }" in src


# -- The buttons (1.140, owner 21 Dec): install the newest on the test page, then publish it to users ------------------

def test_the_actions_are_only_for_a_server_with_the_web_client():
    import actions as A
    for k in ("rdweb_test", "rdweb_publish"):
        assert k in A.ACTIONS and k in A.OS_ACTIONS["windows"] and k not in A.OS_ACTIONS["linux"]
        assert k in A.ONE_AT_A_TIME and k in A.RDWEB_ONLY and A.ACTION_MIN[k] == "1.0.110"
    assert A.has_rdweb({"checks": {"rdweb": {"packages": []}}}) and not A.has_rdweb({"checks": {}}) and not A.has_rdweb(None)
    win = {"os": "Windows Server 2022", "os_family": "windows"}
    assert "1.0.110" in A.why_not({**win, "agent_version": "1.0.109"}, "rdweb_test")
    assert A.why_not({**win, "agent_version": "1.0.110"}, "rdweb_publish") == ""


def test_the_page_offers_the_right_button():
    assert 'actBtn(null, "rdweb_test", `Install ${L.version} on the test page…`)' in PAGE
    assert 'actBtn(null, "rdweb_publish", `Publish ${onTest} to users…`)' in PAGE


ACT = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Invoke-ActRdWeb', 'Limit-Text') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$RdWebSeconds = 900
$script:states = @()
$script:ran = @()
function Set-ActionProgress($A, $D) { }
function Request-Report { }
function Write-AgentLog($t) { }
function Get-RdWebClient { $s = $script:states[0]; if ($script:states.Count -gt 1) { $script:states = @($script:states[1..($script:states.Count - 1)]) }; $s }
function Invoke-ToolCapture($Exe, $Arguments, $Seconds) {
  $i = [array]::IndexOf($Arguments, '-EncodedCommand')
  $script:ran += [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($Arguments[$i + 1]))
  @{ missing = $false; out = "done"; code = 0; ms = 5; timedout = $false }
}
function P($v, $pub) { [pscustomobject]@{ version = $v; published = $pub } }
$a = [pscustomobject]@{ id = '1' }
$out = [ordered]@{}
$script:states = @($null);                                                                  $out.none = Invoke-ActRdWeb $a 'Test'
$script:states = @([pscustomobject]@{ module = $null; packages = @() });                    $out.nomod = Invoke-ActRdWeb $a 'Test'
$script:states = @([pscustomobject]@{ module = '1.0.4'; packages = @((P '1.0.24.0' @('Production'))) }, [pscustomobject]@{ module = '1.0.4'; packages = @((P '2.1.0.0' @('Test')), (P '1.0.24.0' @('Production'))) })
$out.test = Invoke-ActRdWeb $a 'Test'
$script:states = @([pscustomobject]@{ module = '1.0.4'; packages = @((P '1.0.24.0' @('Production'))) }); $out.notest = Invoke-ActRdWeb $a 'Production'
$script:states = @([pscustomobject]@{ module = '1.0.4'; packages = @((P '2.1.0.0' @('Test')), (P '1.0.24.0' @('Production'))) }, [pscustomobject]@{ module = '1.0.4'; packages = @((P '2.1.0.0' @('Test', 'Production'))) })
$out.publish = Invoke-ActRdWeb $a 'Production'
$out.ran = $script:ran
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_runs_microsofts_commands_and_publishes_what_was_tested(tmp_path):
    f = tmp_path / "a.ps1"
    f.write_text(ACT.replace("__AGENT__", str(AGENT)))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)],
                       capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["none"]["state"] == "failed" and "isn't installed" in out["none"]["detail"]
    assert out["nomod"]["state"] == "failed" and "Install-Module RDWebClientManagement -Scope AllUsers" in out["nomod"]["detail"]
    assert out["test"] == {"state": "done", "detail": "2.1.0.0 is on the test page (/RDWeb/webclient-test). Try it, then publish it to users"}
    assert out["notest"]["state"] == "failed" and out["notest"]["detail"] == "Nothing is on the test page to publish"
    assert out["publish"] == {"state": "done", "detail": "Users now get 2.1.0.0"}
    test_cmd, pub_cmd = out["ran"]
    assert "Tls12" in test_cmd and "Install-RDWebClientPackage;" in test_cmd and "Publish-RDWebClientPackage -Type Test -Latest" in test_cmd
    assert "Publish-RDWebClientPackage -Type Production -Version 2.1.0.0;" in pub_cmd and "Install-RDWebClientPackage" not in pub_cmd
