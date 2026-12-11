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
foreach ($n in 'Get-ExePath', 'Get-IocSigner', 'Get-IocReport', 'Limit-Text', 'Get-BrowserRegValue') {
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
