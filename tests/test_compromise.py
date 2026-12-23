"""Compromise check (1.130; owner, 11 Dec): each Windows device's first list is its normal; anything new after that is
listed until marked Expected (here or everywhere); a few things are red whenever found; several new things within an
hour go red together; protections switched off count until switched back on.

Run from the repository root:  python3 -m pytest tests/test_compromise.py
"""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import compromise as C  # noqa: E402

WINDOWS = sys.platform == "win32"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
MS = "Microsoft Windows"


def listing(**change):
    base = {"items": [{"k": "service", "n": "Spooler", "c": r"C:\Windows\System32\spoolsv.exe", "x": "Auto as LocalSystem", "s": MS},
                      {"k": "service", "n": "VeeamTransportSvc", "c": r"C:\Program Files\Veeam\VeeamTransportSvc.exe", "x": "Auto as LocalSystem", "s": "Veeam Software Group GmbH"},
                      {"k": "task", "n": r"\GoogleSystem\GoogleUpdater", "c": r"C:\Program Files (x86)\Google\updater.exe --wake", "x": "SYSTEM", "s": "Google LLC"},
                      {"k": "run", "n": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\SecurityHealth", "c": r"C:\Windows\system32\SecurityHealthSystray.exe", "s": MS}],
            "access": [{"n": "sethc.exe", "signer": MS, "orig": "sethc.exe"}, {"n": "utilman.exe", "signer": MS, "orig": "utilman.exe"}],
            "wdigest": None, "rdp": False, "firewall": [{"n": "Domain", "on": True}, {"n": "Public", "on": True}],
            "defender": {"realtime": True, "tamper": True, "exclusions": [{"t": "path", "v": r"D:\SQLData", "gpo": True}]}, "hidden_users": []}
    base.update(change)
    return C.normalize(base)


def test_the_first_list_is_the_normal_then_anything_new_counts(tmp_path):
    s = C.Store(tmp_path)
    d = s.update("a1", listing(), "h1", now=1000)
    assert d["baseline_at"] == 1000 and d["new"] == {} and C.check(d)["level"] == C.OK
    assert "Nothing new since this device's normal" in C.check(d)["detail"]
    items = listing()["items"] + [{"k": "service", "n": "WinSysHelper", "c": r"C:\ProgramData\WinSys\svchelper.exe", "x": "Auto as LocalSystem", "s": ""}]
    d = s.update("a1", listing(items=items), "h2", now=5000)
    f = C.findings(d)
    assert [(x["title"], x["level"]) for x in f] == [("New service", C.WARN)]
    assert "runs from ProgramData" in f[0]["detail"] and "isn't signed" in f[0]["detail"]
    # The same service pointed at another program: changed, and new again
    items2 = [dict(i, c=r"C:\Users\Public\x.exe") if i["n"] == "Spooler" else i for i in items]
    d = s.update("a1", listing(items=items2), "h3", now=5100)
    assert any(x["title"] == "New service (changed: it ran something else before)" for x in C.findings(d))
    assert C.check(d)["level"] == C.WARN
    # Expected on this device: part of its normal
    keys = [x["key"] for x in C.findings(d)]
    assert s.expect("a1", keys) == 2 and C.findings(s.get("a1")) == []
    s.cache.clear()                                                         # kept on disk
    assert C.findings(s.get("a1")) == [] and s.get("a1")["hash"] == "h3"


def test_red_at_once_and_several_together(tmp_path):
    s = C.Store(tmp_path)
    bad = [{"n": "sethc.exe", "signer": "", "orig": "cmd.exe"}, {"n": "utilman.exe", "signer": MS, "orig": "utilman.exe"}]
    d = s.update("a1", listing(access=bad, wdigest=1), "h1", now=1000)      # even in the first list
    assert {x["title"] for x in C.findings(d)} == {"Accessibility tool replaced", "Windows set to keep passwords readable in memory"}
    assert C.access_bad({"n": "utilman.exe", "signer": None, "orig": "utilman2.exe.mui"}) is None   # Windows' own: couldn't check the signature
    assert C.access_bad({"n": "sethc.exe", "signer": None, "orig": "cmd.exe"})                         # but it's really cmd.exe
    assert C.access_bad({"n": "osk.exe", "signer": "", "orig": "osk.exe"}) == "not signed"
    assert all(x["level"] == C.CRIT for x in C.findings(d)) and C.check(d)["level"] == C.CRIT
    d = s.update("a1", listing(), "h2", now=2000)                            # put right: gone
    assert C.findings(d) == []
    # Three new things within the hour go red together (one alone is amber)
    extra = [{"k": "task", "n": r"\Microsoft\Windows\Maintenance\SysCheck", "c": "powershell -w hidden -enc " + "JABjAD0A" * 4, "x": "SYSTEM", "s": MS},
             {"k": "wmi", "n": "Updater", "c": "cmd /c evil", "x": "CommandLineEventConsumer"}]
    d = s.update("a1", listing(items=listing()["items"] + extra[:1]), "h3", now=3000)
    assert [x["level"] for x in C.findings(d)] == [C.WARN]
    assert "an encoded PowerShell command" in C.findings(d)[0]["odd"] and "a hidden window" in C.findings(d)[0]["odd"]
    excl = {"realtime": True, "tamper": True, "exclusions": [{"t": "path", "v": r"C:\ProgramData\WinSys", "gpo": False}]}
    d = s.update("a1", listing(items=listing()["items"] + extra, defender=excl), "h4", now=3300)
    assert sorted(x["level"] for x in C.findings(d)) == [C.CRIT] * 3


def test_protections_switched_off_count_until_back_on(tmp_path):
    s = C.Store(tmp_path)
    s.update("a1", listing(rdp=True), "h1", now=1000)                        # RDP on in its normal: fine
    d = s.update("a1", listing(rdp=True, firewall=[{"n": "Domain", "on": False}, {"n": "Public", "on": True}],
                               defender={"realtime": False, "tamper": True, "exclusions": []}), "h2", now=2000)
    assert sorted(x["title"] for x in C.findings(d)) == ["Defender's real-time protection turned off", "Firewall turned off (Domain profile)"]
    d = s.update("a1", listing(rdp=True), "h3", now=3000)                     # back on: cleared by itself
    assert C.findings(d) == []
    d = s.update("a1", listing(rdp=True, defender={"realtime": False, "tamper": True, "exclusions": []}), "h4", now=4000)
    s.expect("a1", [x["key"] for x in C.findings(d)])                         # another antivirus took over: expected
    assert C.findings(s.update("a1", listing(rdp=True, defender={"realtime": False, "tamper": True, "exclusions": []}), "h5", now=5000)) == []


def test_expected_everywhere(tmp_path):
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    veeam = {"k": "service", "n": "VeeamDeploySvc", "c": r"C:\Windows\Veeam\VeeamDeploymentSvc.exe", "x": "Auto as LocalSystem", "s": "Veeam Software Group GmbH"}
    d = s.update("a1", listing(items=listing()["items"] + [veeam]), "h2", now=2000)
    assert len(C.findings(d)) == 1 and C.findings(d, ["service:veeam*"]) == []
    assert C.check(d, ["service:Veeam*"])["level"] == C.OK
    d = s.update("a1", listing(items=listing()["items"] + [veeam, dict(veeam, n="VeeamOther")]), "h3", ["service:Veeam*"], now=3000)
    assert "service|veeamother|" not in " ".join(d["new"])                   # matched as it arrived: straight into the normal


def test_the_add_on_keeps_each_devices_normal(tmp_path, monkeypatch):
    main = pytest.importorskip("main")
    from test_ip_change_and_acks import monitor
    from types import SimpleNamespace
    monkeypatch.setattr(main, "IOC_DIR", tmp_path / "ioc")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv", "name": "SRV05", "host": "10.0.1.15", "checks": []}])
    m.ioc = C.Store(tmp_path / "ioc")
    h = m.hosts["srv"]
    h.agent_id = "a1"
    m.agents = SimpleNamespace(agents={"a1": {"id": "a1", "host_key": "srv", "os_family": "windows"}})
    m.ioc.update("a1", listing(), "h1", now=1000)
    m.ioc.update("a1", listing(wdigest=1), "h2", now=2000)
    c = m.compromise_check(h)
    assert c["level"] == "crit" and c["detail"].startswith("Windows set to keep passwords readable in memory")
    v = m.compromise_view(h)
    assert v["findings"][0]["kind"] == "wdigest" and v["counts"]["service"] == 2
    m.opts["compromise_check"] = False
    assert m.compromise_check(h) is None


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Get-ExePath', 'Get-IocSigner', 'Resolve-IocFile', 'Get-IocHash', 'Get-IocReport', 'Limit-Text', 'Get-BrowserRegValue') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$s = $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq '$IocAccessTools' }, $false) | Select-Object -First 1
. ([scriptblock]::Create($s.Extent.Text))
$DataPath = '__DATA__'
$script:errs = @(); function Add-CollectorError($c, $e) { $script:errs += "$c" }
$r = Get-IocReport
ConvertTo-Json -InputObject $r -Depth 5 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_lists_what_it_finds(tmp_path):
    """On Windows (CI), a real list from a real machine: services and tasks, the accessibility tools signed by
    Microsoft, Defender and the firewall read. Elsewhere it runs without failing, with what little there is."""
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__DATA__", str(tmp_path).replace("'", "''"))
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=600,
                       env={k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")})
    assert p.returncode == 0, p.stderr[-3000:]
    raw = json.loads(p.stdout.strip().splitlines()[-1])
    ioc = C.normalize(raw)
    assert ioc is not None
    if WINDOWS:
        kinds = {i["k"] for i in ioc["items"]}
        assert {"service", "task"} <= kinds, kinds
        assert any(i["n"].lower() == "eventlog" for i in ioc["items"] if i["k"] == "service")
        assert ioc["access"] and all(C.access_bad(a) is None for a in ioc["access"]), ioc["access"]
        assert ioc["firewall"]
        assert (tmp_path / "ioc-signers.json").exists()
        d = C.Store(tmp_path / "s").update("ci", ioc, "x")
        assert C.findings(d) == [], C.findings(d)                             # a clean machine's first list: nothing to say


def test_web_shells_and_updates(tmp_path):
    s = C.Store(tmp_path)
    s.update("ex", listing(), "h1", now=1000)
    shell = {"p": r"C:\Program Files\Microsoft\Exchange Server\V15\FrontEnd\HttpProxy\owa\auth\errorEE.aspx", "z": 2048, "t": "2026-12-11T03:12:00Z",
             "ev": "new", "site": "Default Web Site", "r": ["aspx_eval"]}
    page = {"p": r"C:\inetpub\Shop\checkout.aspx", "z": 900, "t": "2026-12-11T09:00:00Z", "ev": "changed", "site": "Shop"}
    upload = {"p": r"C:\inetpub\Shop\wp-content\uploads\2026\12\cache.php", "z": 300, "t": "2026-12-10T22:40:00Z", "ev": "new", "site": "Shop", "r": ["php_in_uploads", "php_eval"]}
    bulk = {"p": r"C:\Program Files\Microsoft\Exchange Server\V15\ClientAccess\ecp", "ev": "bulk", "n": 412, "site": "Exchange Back End"}
    fresh = s.web("ex", {"roots": [r"C:\inetpub\wwwroot"], "files": 8412, "unchecked": 0, "events": [shell, page, upload, bulk]}, now=2000)
    assert len(fresh) == 3
    f = {x["name"]: x for x in C.findings(s.get("ex"))}
    assert f[shell["p"]]["title"] == "Web page that looks like a web shell" and f[shell["p"]]["level"] == C.CRIT
    assert "runs whatever it's sent" in f[shell["p"]]["detail"] and "2,048 bytes" in f[shell["p"]]["detail"]
    assert f[upload["p"]]["level"] == C.CRIT and "uploads folder" in f[upload["p"]]["detail"]
    assert f[page["p"]]["title"] == "Changed web page"
    assert s.get("ex")["web_updates"][0]["n"] == 412 and s.get("ex")["web"]["files"] == 8412
    assert s.web("ex", {"files": 8412, "events": [shell]}, now=3000) == []              # sent again: once only
    s.expect("ex", [f[page["p"]]["key"]])
    assert len(C.findings(s.get("ex"))) == 2
    s.update("ex", listing(), "h2", now=4000)                                            # an ordinary list later: still there
    assert len(C.findings(s.get("ex"))) == 2 and not any(x["gone"] for x in C.findings(s.get("ex")))


PS_WEB = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Test-WebFile', 'Get-WebFilesReport', 'Limit-Text', 'ConvertTo-UtcString') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($v in 'WebExt') {
  $s = $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and "$($args[0].Left)" -eq "`$$v" }, $false) | Select-Object -First 1
  . ([scriptblock]::Create($s.Extent.Text))
}
$DataPath = '__DATA__'
$rules = Get-Content -Raw '__RULES__' | ConvertFrom-Json
$wr = [ordered]@{}; foreach ($p in $rules.web.PSObject.Properties) { $wr[$p.Name] = [string]$p.Value }
$r = Get-WebFilesReport @('__SITE__') -RuleSet $wr
ConvertTo-Json -InputObject $r -Depth 5 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_finds_new_pages_and_web_shells(tmp_path):
    """The agent's own scan of a site folder: the first look is the normal, except pages that match a rule; after
    that new and changed pages, and many at once as one update line. File contents never leave it."""
    site, data = tmp_path / "site", tmp_path / "data"
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(json.dumps({"web": C.WEB_RULES, "ps": C.PS_RULES}))
    (site / "wp-content" / "uploads").mkdir(parents=True)
    data.mkdir()
    (site / "default.aspx").write_text("<%@ Page Language=\"C#\" %><html>Hello</html>")
    (site / "readme.txt").write_text("not a page")
    (site / "old.aspx").write_text('<%@ Page Language="Jscript"%><%eval(Request.Item["x"],"unsafe");%>')   # already there
    run = lambda: subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                                  PS_WEB.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__DATA__", str(data).replace("'", "''"))
                                  .replace("__SITE__", str(site).replace("'", "''")).replace("__RULES__", str(rules_file).replace("'", "''"))],
                                 capture_output=True, text=True, timeout=300,
                                 env={k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")})
    p = run()
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["first"] is True and out["files"] == 2
    ev = out["events"] if isinstance(out["events"], list) else [out["events"]]
    assert [(Path(e["p"]).name, e["ev"], e.get("r")) for e in ev] == [("old.aspx", "new", ["aspx_eval"])]   # a shell is never "normal"
    (data / "web-pending.json").unlink()                                              # as after a report got through
    sep = "\\" if WINDOWS else "/"
    (site / "wp-content" / "uploads" / "cache.php").write_text("<?php @eval($_POST['p']); ?>")
    (site / "default.aspx").write_text("<%@ Page Language=\"C#\" %><html>Hello again</html>")
    p = run()
    out = json.loads(p.stdout.strip().splitlines()[-1])
    ev = sorted(out["events"] if isinstance(out["events"], list) else [out["events"]], key=lambda e: e["p"])
    got = [(Path(e["p"]).name, e["ev"], sorted(e.get("r") or [])) for e in ev]
    assert ("default.aspx", "changed", []) in got
    assert ("cache.php", "new", ["php_eval"] + (["php_in_uploads"] if WINDOWS else [])) in got, got
    assert "eval" not in json.dumps(out).replace("php_eval", "").replace("aspx_eval", "")   # no file contents sent
    (data / "web-pending.json").unlink()
    # Rules that change: every page is read again, and an old page that now matches is sent as a match
    (data / "web-index.json").write_text((data / "web-index.json").read_text(encoding="utf-8-sig").replace('"|rules":""', '"|rules":"old"'))
    (site / "default.aspx").write_text('<%@ Page Language="Jscript"%><%eval(Request.Item["y"],"unsafe");%>')
    out = json.loads(run().stdout.strip().splitlines()[-1])
    ev = out["events"] if isinstance(out["events"], list) else [out["events"]]
    assert ("default.aspx", "changed", ["aspx_eval"]) in [(Path(e["p"]).name, e["ev"], e.get("r")) for e in ev]
    (data / "web-pending.json").unlink()
    for i in range(25):
        (site / f"p{i}.aspx").write_text("x")
    out = json.loads(run().stdout.strip().splitlines()[-1])
    ev = out["events"] if isinstance(out["events"], list) else [out["events"]]
    assert [(e["ev"], e.get("n")) for e in ev] == [("bulk", 25)]                        # an update: one line


def test_suspicious_powershell(tmp_path):
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    hits = [{"r": "download_run", "p": r"C:\Temp\x.ps1", "n": 2, "t": "2026-12-11T10:00:00Z"},
            {"r": "cred_dump", "p": "", "n": 1, "t": "2026-12-11T10:01:00Z"}, {"r": "rm -rf", "p": "", "n": 1}]
    fresh = s.powershell("a1", hits, now=2000)
    assert [e["name"] for e in fresh] == ["download_run", "cred_dump"]
    f = {x["name"]: x for x in C.findings(s.get("a1"))}
    assert f["cred_dump"]["level"] == C.CRIT and f["cred_dump"]["title"] == "Credential dumping in PowerShell"
    assert "typed, or run without a script file" in f["cred_dump"]["detail"] and "never the script" in f["cred_dump"]["detail"]
    assert f["download_run"]["level"] == C.WARN and r"in C:\Temp\x.ps1; 2 time(s)" in f["download_run"]["detail"]
    s.powershell("a1", hits[:1], now=2100)                                              # seen again: counted, not new
    assert "4 time(s)" in {x["name"]: x for x in C.findings(s.get("a1"))}["download_run"]["detail"]
    s.expect("a1", [f["download_run"]["key"]])
    assert s.powershell("a1", hits[:1], now=2200) == [] and len(C.findings(s.get("a1"))) == 1


@pytest.mark.skipif(not WINDOWS or not PWSH, reason="Windows only: writes to PowerShell's own log")
def test_the_agent_spots_a_suspicious_script_block():
    """On GitHub's Windows machines: a harmless script block containing an AMSI-bypass marker (PowerShell logs
    those as suspicious whether or not script block logging is on) is found, by rule name only."""
    marker = "AmsiUtils"
    script = r"""
$ErrorActionPreference = 'Stop'
# Script block logging on for this test (GitHub's machines run as an administrator), then a new PowerShell writes the block
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
$had = Test-Path $k
if (-not $had) { $null = New-Item -Path $k -Force }
Set-ItemProperty -Path $k -Name EnableScriptBlockLogging -Value 1 -Type DWord
try {
  & powershell.exe -NoProfile -NonInteractive -Command ('$x = "' + 'Amsi' + 'Utils' + ' rollcall-ci-test"; $x.Length') | Out-Null
} finally { if ($had) { Remove-ItemProperty -Path $k -Name EnableScriptBlockLogging -ErrorAction SilentlyContinue } else { Remove-Item -Path $k -Force -ErrorAction SilentlyContinue } }
Start-Sleep -Seconds 5
$n = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104; StartTime = (Get-Date).AddMinutes(-10) } -ErrorAction SilentlyContinue).Count
[Console]::Error.WriteLine("4104 events in the last 10 minutes: $n")
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Get-PsRuleHits', 'Get-IocRules', 'Limit-Text', 'ConvertTo-UtcString') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$DataPath = 'C:\nowhere'
$st = @{ ps_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - 600; ioc_rules = '__BLOB__' }
ConvertTo-Json -InputObject @(Get-PsRuleHits $st) -Depth 4 -Compress
""".replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__BLOB__", C.rules_blob()[1])
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=300,
                       env={k: v for k, v in os.environ.items() if k != "PSModulePath"})
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1] or "[]")
    out = out if isinstance(out, list) else [out]
    assert any(h["r"] == "amsi_bypass" for h in out), (p.stdout[-1000:], p.stderr[-500:])
    assert marker not in json.dumps([{k: v for k, v in h.items() if k != "p"} for h in out])   # the script itself isn't sent


def test_known_bad_addresses(tmp_path, monkeypatch):
    import badlist as B
    feodo = [{"ip_address": "198.51.100.23", "port": 443, "malware": "QakBot"}, {"ip_address": "10.0.1.5", "malware": "x"}]
    tfox = {"data": [{"ioc": "203.0.113.45:8080", "ioc_type": "ip:port", "malware_printable": "Cobalt Strike", "threat_type": "botnet_cc"},
                     {"ioc": "evil.example", "ioc_type": "domain"}]}
    bad = {**B.from_feodo(feodo), **B.from_threatfox(tfox)}
    assert bad == {"198.51.100.23": {"what": "QakBot botnet controller", "src": "Feodo Tracker"},
                   "203.0.113.45": {"what": "Cobalt Strike (botnet cc)", "src": "ThreatFox"}}
    line = 'device="SFW" log_type="Firewall" log_subtype="Allowed" src_ip="10.0.1.12" dst_ip="198.51.100.23" dst_port="443"'
    assert B.in_line(line, bad) == ["198.51.100.23"] and B.inside(line) == ["10.0.1.12"]
    assert B.in_line("1198.51.100.234 connected", bad) == []

    main = pytest.importorskip("main")
    from test_ip_change_and_acks import monitor
    from types import SimpleNamespace
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc12", "name": "PC12", "host": "10.0.1.12", "checks": []},
                                            {"id": "fw", "name": "FW01", "host": "10.0.1.1", "checks": []}])
    m.ioc = C.Store(tmp_path / "ioc")
    pc = m.hosts["pc12"]
    pc.agent_id = "a12"
    m.agents = SimpleNamespace(agents={"a12": {"id": "a12", "host_key": "pc12", "os_family": "windows"}})
    m.ioc.update("a12", listing(), "h1", now=1000)
    m.badlist = bad
    m.publish_soon = lambda h: None
    m._bad_in_syslog(m.hosts["fw"], 2000, line)
    m._bad_in_syslog(m.hosts["fw"], 2100, line)
    f = C.findings(m.ioc.get("a12"))
    assert len(f) == 1 and f[0]["level"] == C.CRIT and f[0]["title"] == "Talking to a known-bad address"
    assert "QakBot botnet controller, from Feodo Tracker): in FW01's log (allowed)" in f[0]["detail"] and "2 time(s)" in f[0]["detail"]
    m.bad_seen(pc, "203.0.113.45", "connected to it from this device", "2026-12-11T10:00:00Z")
    assert len(C.findings(m.ioc.get("a12"))) == 2


def test_rollcalls_own_tasks_dont_count(tmp_path):
    """Owner, 11 Dec: the check listed the agent's own scheduled tasks when the agent changed them."""
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    mine = [{"k": "task", "n": r"\Rollcall Agent (actions)", "c": r'powershell.exe -NoProfile -File "C:\ProgramData\Rollcall\RollcallAgent.ps1" -Action RunActions', "x": "SYSTEM", "s": ""},
            {"k": "task", "n": r"\Rollcall Agent", "c": r'powershell.exe -File "C:\ProgramData\Rollcall\RollcallAgent.ps1" -Extra', "x": "SYSTEM"},
            {"k": "service", "n": "RollcallService", "c": r"C:\ProgramData\Rollcall\RollcallService.exe", "x": "Auto as LocalSystem", "s": ""},
            {"k": "task", "n": r"\Rollcall user step 1a2b3c4d", "c": r"C:\Windows\System32\taskkill.exe /IM chrome.exe", "x": r"CONTOSO\jsmith"}]
    fake = [{"k": "task", "n": r"\Rollcall Agent (update)", "c": r"C:\Users\Public\x.exe", "x": "SYSTEM"},              # the name alone isn't enough
            {"k": "task", "n": r"\Rollcall user step 1a2b3c4d", "c": r"C:\Users\Public\x.exe", "x": "SYSTEM"}]
    d = s.update("a1", listing(items=listing()["items"] + mine + fake), "h2", now=2000)
    assert sorted(x["detail"].split(" runs ")[1][:22] for x in C.findings(d)) == [r"C:\Users\Public\x.exe ", r"C:\Users\Public\x.exe "]
    d["new"]["task|\\rollcall agent|x"] = {"kind": "task", "name": r"\Rollcall Agent", "cmd": r"C:\ProgramData\Rollcall\RollcallAgent.ps1", "extra": "", "first": 1500}
    d = s.update("a1", listing(items=listing()["items"] + mine + fake), "h3", now=3000)   # one listed before: cleared
    assert len(C.findings(d)) == 2


def test_per_user_services_follow_their_template(tmp_path):
    """Owner, 11 Dec: AarSvc_216594, CDPUserSvc_216594 and a dozen more listed as new at each sign-in: Windows makes
    a copy of each per-user service for whoever signs in, with a new suffix each time."""
    tmpl = [{"k": "service", "n": n, "c": r"C:\WINDOWS\system32\svchost.exe -k " + g, "x": "Manual as ", "s": MS}
            for n, g in (("AarSvc", "AarSvcGroup -p"), ("CDPUserSvc", "UnistackSvcGroup"))]
    s = C.Store(tmp_path)
    s.update("a1", listing(items=listing()["items"] + tmpl + [dict(t, n=t["n"] + "_3f2a1") for t in tmpl]), "h1", now=1000)
    d = s.update("a1", listing(items=listing()["items"] + tmpl + [dict(t, n=t["n"] + "_216594") for t in tmpl]), "h2", now=2000)
    assert C.findings(d) == []
    lone = {"k": "service", "n": "Updater_1a2b", "c": r"C:\Users\Public\u.exe", "x": "Auto as LocalSystem"}   # no template: still new
    d = s.update("a1", listing(items=listing()["items"] + tmpl + [lone]), "h3", now=3000)
    assert [x["name"] for x in C.findings(d)] == ["Updater_1a2b"]
    assert C.describe({"kind": "service", "name": "X", "cmd": "x.exe", "extra": "Manual as "})[1] == "X: x.exe (Manual)."
    # Ones listed before this: cleared at the next list
    d["new"]["service|aarsvc_9999|x"] = {"kind": "service", "name": "AarSvc_9999", "cmd": "x", "extra": "", "first": 2500}
    d = s.update("a1", listing(items=listing()["items"] + tmpl + [lone]), "h4", now=4000)
    assert [x["name"] for x in C.findings(d)] == ["Updater_1a2b"]


def test_the_agent_names_no_attack_tools():
    """Owner, 11 Dec: Defender blocked agent 1.0.91 as "malicious content" because its rules named attack tools. The
    rules live in the add-on and reach the agent signed and Base64; the agent itself must name none of them."""
    src = AGENT_PS.read_text(encoding="utf-8").lower()
    words = ["mimikatz", "sekurlsa", "lsadump", "kerberos::", "amsiutils", "amsiinitfailed", "amsiscanbuffer", "virtualalloc",
             "createremotethread", "writeprocessmemory", "kerberoast", "sharphound", "bloodhound", "gpppassword", "minidump",
             "base64_decode", "gzinflate", "shell_exec", "proc_open", "preg_replace", "downloadstring", "sharefinder", '"unsafe"']
    assert [w for w in words if w in src] == []


def test_rules_reach_the_agent_signed(tmp_path):
    """The rules travel as Base64 JSON, signed with Rollcall's key; the agent keeps them as they came."""
    import base64
    v, blob = C.rules_blob()
    doc = json.loads(base64.b64decode(blob))
    assert doc == {"web": C.WEB_RULES, "ps": C.PS_RULES} and len(v) == 12
    assert all(w not in blob.lower() for w in ("mimikatz", "amsiutils"))      # nothing readable on disk either


def test_old_per_user_entries_go_without_a_new_list(tmp_path):
    """Owner, 11 Dec: the per-user services were still listed hours later; the device hadn't sent a new list since
    (nothing on it changed), so the clean-up never ran. They go as soon as the page is shown."""
    s = C.Store(tmp_path)
    tmpl = {"k": "service", "n": "AarSvc", "c": r"C:\WINDOWS\system32\svchost.exe -k AarSvcGroup -p", "x": "Manual as ", "s": MS}
    s.update("a1", listing(items=listing()["items"] + [tmpl]), "h1", now=1000)
    d = s.get("a1")
    for n in ("AarSvc_216594", "CDPUserSvc_216594"):
        d["new"][f"service|{n.lower()}|x"] = {"kind": "service", "name": n, "cmd": "x", "extra": "Manual as ", "first": 2000}
    d["known"]["service|cdpusersvc|y"] = 1000
    d["new"]["task|\\rollcall agent|z"] = {"kind": "task", "name": r"\Rollcall Agent", "cmd": r"C:\ProgramData\Rollcall\RollcallAgent.ps1", "extra": "", "first": 2000}
    d["new"]["service|updater_1a2b|z"] = {"kind": "service", "name": "Updater_1a2b", "cmd": "u.exe", "extra": "", "first": 2000}
    assert [f["name"] for f in C.findings(d)] == ["Updater_1a2b"]
    assert C.findings(d)[0]["level"] == C.WARN                                          # and no longer red as a crowd


def test_windows_per_user_services_without_their_template():
    """Owner, 11 Dec: still listed. Windows doesn't show the agent the templates, so Windows' own are known by name,
    as long as they run a program from Windows' System32 folder."""
    s = C.Store(Path(__import__("tempfile").mkdtemp()))
    s.update("a1", listing(), "h1", now=1000)
    win = [{"k": "service", "n": f"{n}_5f67cf", "c": r"C:\Windows\system32\svchost.exe -k " + g, "x": "Manual as ", "s": MS}
           for n, g in (("CaptureService", "LocalService -p"), ("cbdhsvc", "ClipboardSvcGroup -p"), ("UnistoreSvc", "UnistackSvcGroup"))]
    win.append({"k": "service", "n": "CredentialEnrollmentManagerUserSvc_5f67cf", "c": r"C:\WINDOWS\system32\CredentialEnrollmentManager.exe", "x": "Manual as "})
    fake = [{"k": "service", "n": "CDPUserSvc_1a2b3c", "c": r"C:\Users\Public\cdp.exe", "x": "Auto as LocalSystem"}]   # a Windows name, but not Windows' program
    d = s.update("a1", listing(items=listing()["items"] + win + fake), "h2", now=2000)
    assert [f["name"] for f in C.findings(d)] == ["CDPUserSvc_1a2b3c"]


def test_apps_updating_themselves_arent_new(tmp_path):
    """Owner, 12 Dec: Edge, Copilot and OneDrive kept alarming when they updated: their tasks, services and Run keys
    carry a version, an ID or a user's SID. Compared without those; a different signer still counts."""
    def items(v, guid, sid):
        return listing()["items"] + [
            {"k": "task", "n": f"\\MicrosoftEdgeUpdateTaskMachineUA{{{guid}}}", "c": r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe /ua /installsource scheduler", "x": "SYSTEM", "s": "Microsoft Corporation"},
            {"k": "task", "n": f"\\OneDrive Standalone Update Task-{sid}", "c": rf"C:\Users\jsmith\AppData\Local\Microsoft\OneDrive\OneDriveStandaloneUpdater.exe", "x": "CONTOSO\\jsmith", "s": "Microsoft Corporation"},
            {"k": "service", "n": f"GoogleUpdaterService{v}", "c": rf'"C:\Program Files (x86)\Google\GoogleUpdater\{v}\updater.exe" --system --windows-service', "x": "Auto as LocalSystem", "s": "Google LLC"},
            {"k": "service", "n": "MicrosoftEdgeElevationService", "c": rf'"C:\Program Files (x86)\Microsoft\Edge\Application\{v}\elevation_service.exe"', "x": "Manual as LocalSystem", "s": "Microsoft Corporation"},
            {"k": "run", "n": r"HKU\S-1-5-21-111-222-333-1001\Software\Microsoft\Windows\CurrentVersion\Run\MicrosoftEdgeAutoLaunch_" + guid.replace("-", "")[:32].upper(),
             "c": rf'"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe" --no-startup-window', "s": "Microsoft Corporation"}]
    s = C.Store(tmp_path)
    s.update("a1", listing(items=items("159.0.8140.0", "11111111-2222-3333-4444-555555555555", "S-1-5-21-111-222-333-1001")), "h1", now=1000)
    d = s.update("a1", listing(items=items("160.0.8195.19", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "S-1-5-21-111-222-333-1001")), "h2", now=2000)
    assert C.findings(d) == []
    # The same Google service, now not signed by Google: that counts
    bad = items("160.0.8195.19", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "S-1-5-21-111-222-333-1001")
    bad[-3] = dict(bad[-3], s="")
    d = s.update("a1", listing(items=bad), "h3", now=3000)
    f = C.findings(d)
    assert len(f) == 1 and "no longer signed by Google LLC" in f[0]["title"] and "Signed by nobody now" in f[0]["detail"]


def test_a_normal_saved_before_is_rekeyed(tmp_path):
    """A device's normal from 1.130 (keys with the versions in): read as the new keys, and anything listed that's only
    a newer version of something in it goes."""
    old = {"baseline_at": 1000, "known": {"task|\\microsoftedgeupdatetaskmachineua{11111111-2222-3333-4444-555555555555}|x.exe": 1000},
           "new": {"task|\\microsoftedgeupdatetaskmachineua{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}|x.exe":
                   {"kind": "task", "name": "\\MicrosoftEdgeUpdateTaskMachineUA{aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}", "cmd": "x.exe", "extra": "", "first": 2000},
                   "service|evil|c:\\users\\public\\e.exe": {"kind": "service", "name": "evil", "cmd": "c:\\users\\public\\e.exe", "extra": "", "first": 2000}}}
    (tmp_path / "a1.json").write_text(json.dumps(old))
    d = C.Store(tmp_path).get("a1")
    assert [f["name"] for f in C.findings(d)] == ["evil"] and d["keyv"] == C.KEYV
    assert json.loads((tmp_path / "a1.json").read_text())["keyv"] == C.KEYV


def test_findings_split_into_lines(tmp_path):
    """Owner 18 Dec: a finding laid out as name, path, details, why it's alerting (then when it was found)."""
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    items = listing()["items"] + [
        {"k": "service", "n": "WinSysHelper", "c": r"C:\ProgramData\WinSys\svchelper.exe", "x": "Manual as LocalSystem", "s": ""},
        {"k": "task", "n": r"\Updater", "c": r"C:\Tools\up.exe", "x": "SYSTEM", "s": "Contoso Ltd"}]
    f = {x["name"]: x for x in C.findings(s.update("a1", listing(items=items), "h2", now=5000))}
    p = f["WinSysHelper"]["parts"]
    assert p["name"] == "WinSysHelper" and p["path"] == r"C:\ProgramData\WinSys\svchelper.exe"
    assert p["info"] == "Manual as LocalSystem" and len(p["why"]) == 1 and p["why"][0].startswith("Stands out: ")
    assert "isn't signed" in p["why"][0]
    assert f[r"\Updater"]["parts"] == {"name": r"\Updater", "path": r"C:\Tools\up.exe", "info": "Runs as SYSTEM", "why": []}
    assert "WinSysHelper: " in f["WinSysHelper"]["detail"]                 # alerts keep the one sentence
    html = (APP / "web" / "index.html").read_text(encoding="utf-8")
    assert "function cpParts(" in html and "${cpParts(x)}" in html


def test_microsoft_store_programs_count_as_signed(tmp_path):
    """Owner 18 Dec: WsaService.exe in a Microsoft Store package flagged as "its program isn't signed"."""
    wsa = r'"C:\Program Files\WindowsApps\MicrosoftCorporationII.WindowsSubsystemForAndroid_2407.40000.4.0_x64__8wekyb3d8bbwe\WsaService\WsaService.exe"'
    other = r'"C:\Program Files\WindowsApps\SomeVendor.App_1.0.0.0_x64__abcdefghijklm\app.exe"'
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    items = listing()["items"] + [{"k": "service", "n": "WsaService", "c": wsa, "x": "Manual as LocalSystem", "s": ""},
                                  {"k": "service", "n": "OtherSvc", "c": other, "x": "Manual as LocalSystem", "s": ""}]
    f = {x["name"]: x for x in C.findings(s.update("a1", listing(items=items), "h2", now=5000))}
    assert "isn't signed" not in f["WsaService"]["detail"] and f["WsaService"]["odd"] == []
    assert "isn't signed" in f["OtherSvc"]["detail"]                       # another publisher: as before
    assert not C.ms_store_program({"c": r"C:\Program Files\WindowsApps\X_1_x64__8wekyb3d8bbwe\..\..\Temp\a.exe"})
    assert not C.ms_store_program({"c": r"C:\Temp\X_1_x64__8wekyb3d8bbwe\a.exe"})
    assert C.ms_store_program({"p": r"C:\Program Files\WindowsApps\Microsoft.Foo_1_x64__cw5n1h2txyewy\foo.exe", "c": ""})


def test_the_self_service_icon_doesnt_count(tmp_path):
    """Owner, 23 Dec: the Self Service icon's task was listed as a new scheduled task with an unsigned program. Only
    that program in Program Files\\Rollcall, run with nothing after it."""
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1", now=1000)
    tray = r"C:\Program Files\Rollcall\RollcallTray.exe"
    mine = [{"k": "task", "n": r"\Rollcall Agent (self-service icon)", "c": tray, "x": "Users", "s": ""},
            {"k": "run", "n": "Rollcall Self Service", "c": f'"{tray}"', "x": "HKLM", "s": ""}]
    fake = [{"k": "task", "n": r"\Rollcall Agent (self-service icon)", "c": tray + " -e evil", "x": "Users", "s": ""},
            {"k": "run", "n": "Rollcall Self Service", "c": r"C:\Users\Public\RollcallTray.exe", "x": "HKCU", "s": ""}]
    d = s.update("a1", listing(items=listing()["items"] + mine + fake), "h2", now=2000)
    assert len(C.findings(d)) == 2
    # One listed before this change: cleared at the next list
    d["new"]["task|\\rollcall agent (self-service icon)|x"] = {"kind": "task", "name": r"\Rollcall Agent (self-service icon)", "cmd": tray, "extra": "", "first": 1500}
    d["new"]["run|rollcall self service|x"] = {"kind": "run", "name": "Rollcall Self Service", "cmd": f'"{tray}"', "extra": "", "first": 1500}
    d = s.update("a1", listing(items=listing()["items"] + mine + fake), "h3", now=3000)
    assert len(C.findings(d)) == 2
