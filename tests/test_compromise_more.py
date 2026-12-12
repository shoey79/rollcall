"""The rest of the compromise check (owner, 11 Dec; built 1.131): known-bad files (the SHA-256 of what each device
starts by itself, against abuse.ch's lists), requests to flagged web pages from the site's IIS logs, "Seen together"
across devices, and the known-bad lists in the offline data bundle. Made-up names and documentation addresses only.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import badlist as B  # noqa: E402
import compromise as C  # noqa: E402
import offline as O  # noqa: E402
from test_compromise import listing, MS  # noqa: E402

WINDOWS = sys.platform == "win32"
PWSH = shutil.which("powershell.exe") if WINDOWS else (os.environ.get("PWSH") or shutil.which("pwsh"))
AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
BAD = "a" * 64
GOOD = "b" * 64


def test_the_lists_of_known_bad_files():
    tf = {"data": [{"ioc": BAD.upper(), "ioc_type": "sha256_hash", "malware_printable": "ExampleRAT"},
                   {"ioc": "192.0.2.7:443", "ioc_type": "ip:port", "malware_printable": "ExampleBot"}]}
    assert B.hashes_from_threatfox(tf) == {BAD: {"what": "ExampleRAT", "src": "ThreatFox"}}
    csv = ('################\n# MalwareBazaar recent\n"first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess","mime_type","signature"\n'
           f'"2026-12-12 10:00:00","{GOOD}","x","y","someone","invoice.exe","exe","application/x-dosexec","ExampleStealer"\n'
           '"2026-12-12 10:00:00","nothex","x","y","someone","a.exe","exe","x","n/a"\n')
    assert B.hashes_from_bazaar(csv) == {GOOD: {"what": "ExampleStealer", "src": "MalwareBazaar", "name": "invoice.exe"}}
    now = time.time()
    kept = B.keep_hashes({"c" * 64: {"what": "old", "src": "x", "at": now - 31 * 86400}, BAD: {"what": "r", "src": "x", "at": now - 5 * 86400}},
                         {GOOD: {"what": "s", "src": "y"}}, now)
    assert set(kept) == {BAD, GOOD} and kept[BAD]["at"] == now - 5 * 86400       # 30 days kept; older dropped


def test_a_known_bad_program_is_red(tmp_path):
    s = C.Store(tmp_path)
    items = [{"k": "service", "n": "Spooler", "c": r"C:\Windows\System32\spoolsv.exe", "x": "Auto as LocalSystem", "s": MS, "h": GOOD, "p": r"C:\Windows\System32\spoolsv.exe"},
             {"k": "run", "n": r"HKLM\...\Run\Helper", "c": r"C:\ProgramData\Helper\helper.exe", "x": "", "s": "", "h": BAD.upper(), "p": r"C:\ProgramData\Helper\helper.exe"},
             {"k": "task", "n": r"\Bad\x", "c": "x.exe", "x": "SYSTEM", "h": "not-a-hash"}]
    ioc = listing(items=items)
    assert ioc["items"][1]["h"] == BAD and "h" not in ioc["items"][2]           # only real SHA-256s kept
    d = s.update("a1", ioc, "h1")
    assert {v["h"] for v in d["hashes"].values()} == {GOOD, BAD}
    e = s.badfile("a1", next(v for v in d["hashes"].values() if v["h"] == BAD), {"what": "ExampleRAT", "src": "ThreatFox"})
    assert e and e["red"] and s.badfile("a1", {"h": BAD}, {"what": "x"}) is None    # once per file
    f = C.findings(s.get("a1"))
    assert f[0]["title"] == "Known-bad program starts by itself" and f[0]["level"] == C.CRIT and BAD in f[0]["detail"]


def test_requests_to_a_flagged_page(tmp_path):
    s = C.Store(tmp_path)
    s.update("a1", listing(), "h1")
    s.web("a1", {"files": 3, "roots": [r"C:\inetpub\wwwroot"], "events": [
        {"p": r"C:\inetpub\wwwroot\aspnet_client\x.aspx", "z": 900, "t": "2026-12-12T09:00:00Z", "ev": "new", "site": "Default Web Site", "r": ["aspx_eval"]},
        {"p": r"C:\inetpub\wwwroot\new.aspx", "z": 100, "t": "2026-12-12T09:00:00Z", "ev": "new", "site": "Default Web Site"}]})
    n = s.web_hits("a1", [{"p": r"C:\inetpub\wwwroot\aspnet_client\x.aspx", "url": "/aspnet_client/x.aspx", "n": 14, "post": 3,
                           "ips": ["198.51.100.20", "192.0.2.66"], "first": "2026-12-11T01:00:00Z", "last": "2026-12-12T08:30:00Z"},
                          {"p": r"C:\inetpub\wwwroot\new.aspx", "url": "/new.aspx", "n": 0, "post": 0, "ips": []}],
                    {"192.0.2.66": {"what": "botnet"}})
    assert n == 2
    f = {x["name"]: x for x in C.findings(s.get("a1"))}
    shell = f[r"C:\inetpub\wwwroot\aspnet_client\x.aspx"]
    assert "Asked for 14 time(s) in the last week (3 sending something) from 198.51.100.20, 192.0.2.66" in shell["detail"]
    assert "192.0.2.66 is on a known-bad list" in shell["detail"] and shell["level"] == C.CRIT
    assert "Not asked for in the last week" in f[r"C:\inetpub\wwwroot\new.aspx"]["detail"]


def test_seen_together(tmp_path):
    """The same new service on three devices within a day: one group; a fourth two days later is counted apart;
    something on one device only isn't a group."""
    s = C.Store(tmp_path)
    t0 = time.time() - 5 * 86400
    rogue = {"k": "service", "n": "WinSysHelper", "c": r"C:\ProgramData\WinSys\svchelper.exe", "x": "Auto as LocalSystem", "s": ""}
    for i, (aid, later) in enumerate((("a1", 0), ("a2", 3600), ("a3", 7200), ("a4", 3 * 86400))):
        s.update(aid, listing(), "h0", now=t0)
        s.update(aid, listing(items=listing()["items"] + [rogue]), "h1", now=t0 + 86400 + later)
    s.update("a5", listing(), "h0", now=t0)
    s.update("a5", listing(items=listing()["items"] + [{**rogue, "n": "OnlyHere"}]), "h1", now=t0 + 86400)
    per = [(a, a.upper(), s.get(a)) for a in ("a1", "a2", "a3", "a4", "a5")]
    g = C.seen_together(per)
    assert len(g) == 1 and [d["name"] for d in g[0]["devices"]] == ["A1", "A2", "A3"] and g[0]["others"] == 1, g
    assert g[0]["title"].startswith("New service") and g[0]["what"] == "WinSysHelper"


def test_the_offline_bundle_carries_the_known_bad_lists(tmp_path):
    vd, wg = tmp_path / "vulns", tmp_path / "winget.msix"
    vd.mkdir()
    (vd / "meta.json").write_text("{}")
    bad = tmp_path / "known_bad.json"
    bad.write_text(json.dumps({"ips": {"192.0.2.7": {"what": "ExampleBot", "src": "Feodo Tracker"}, "not-an-ip": {"what": "x"}},
                               "hashes": {BAD: {"what": "ExampleRAT", "src": "ThreatFox", "at": 1}}, "info": {"feodo": {"n": 1, "at": 5}, "error": "x"}}))
    m = O.export_bundle(tmp_path / "b.zip", vd, wg, {}, "1.131.0", bad)
    assert m["badlist"]["ips"] == 2 and m["badlist"]["hashes"] == 1
    assert "known-bad.json" in zipfile.ZipFile(tmp_path / "b.zip").namelist()
    # On an airgapped one: put in place, cleaned
    other = tmp_path / "other"
    other.mkdir()
    got = O.import_bundle(tmp_path / "b.zip", other / "vulns", other / "w.msix", other / "w.json", other / "known_bad.json")
    assert got["imported"]["badlist"] is True
    d = json.loads((other / "known_bad.json").read_text())
    assert list(d["ips"]) == ["192.0.2.7"] and list(d["hashes"]) == [BAD] and "error" not in d["info"]


PS_FN = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in __FUNCS__) {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
$DataPath = '__DATA__'
"""


def _ps(body, funcs, data):
    script = PS_FN.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__DATA__", str(data).replace("'", "''")) \
        .replace("__FUNCS__", ", ".join(f"'{f}'" for f in funcs)) + body
    return subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script], capture_output=True, text=True, timeout=300,
                          env={k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")})


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_hashes_each_program_once(tmp_path):
    import hashlib
    exe = tmp_path / "helper.exe"
    exe.write_bytes(b"MZ made-up program")
    body = f"""
$cache = @{{}}; $b = 5
$f = Get-Item -LiteralPath '{exe}'
$h1 = Get-IocHash $f $cache ([ref]$b)
$h2 = Get-IocHash $f $cache ([ref]$b)
$z = 0; $none = Get-IocHash (Get-Item -LiteralPath '{tmp_path / "other.exe"}' -ErrorAction SilentlyContinue) $cache ([ref]$z)
[ordered]@{{ h1 = $h1; h2 = $h2; budget = $b; none = $none }} | ConvertTo-Json -Compress
"""
    (tmp_path / "other.exe").write_bytes(b"x")
    p = _ps(body, ["Get-IocHash"], tmp_path)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["h1"] == hashlib.sha256(b"MZ made-up program").hexdigest() == out["h2"]
    assert out["budget"] == 4 and out["none"] is None        # the second time from the cache; none left: not read


@pytest.mark.skipif(not WINDOWS or not PWSH, reason="Windows paths: reads a made-up IIS site's log the way the agent does there")
def test_the_agent_reads_the_sites_log_for_flagged_pages(tmp_path):
    site, logs, data = tmp_path / "wwwroot", tmp_path / "logs", tmp_path / "data"
    (site / "aspnet_client").mkdir(parents=True)
    (logs / "W3SVC1").mkdir(parents=True)
    data.mkdir()
    shell = site / "aspnet_client" / "x.aspx"
    shell.write_text("x")
    (data / "web-index.json").write_text(json.dumps({str(shell): "1|1|aspx_eval", str(site / "default.aspx"): "1|1|", "|rules": "v1"}))
    (logs / "W3SVC1" / "u_ex261212.log").write_text(
        "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip sc-status\n"
        "2026-12-12 08:00:00 10.0.1.5 GET /default.aspx - 443 - 10.0.1.50 200\n"
        "2026-12-12 08:30:00 10.0.1.5 POST /aspnet_client/x.aspx - 443 - 198.51.100.20 200\n"
        "2026-12-12 09:00:00 10.0.1.5 GET /aspnet_client/X.aspx - 443 - 192.0.2.66 200\n")
    vdir = f'<appcmd><VDIR VDIR.NAME="Default Web Site/" physicalPath="{site}" /></appcmd>'
    sitex = f'<appcmd><SITE SITE.NAME="Default Web Site" SITE.ID="1"><site><logFile directory="{logs}" /></site></SITE></appcmd>'
    body = f"""
function Invoke-AppCmd([string[]]$Arguments) {{ if ($Arguments[1] -eq 'vdir') {{ return '{vdir}' }} else {{ return '{sitex}' }} }}
@(Get-WebHits) | ConvertTo-Json -Compress -Depth 4
"""
    p = _ps(body, ["Get-WebHits", "Limit-Text"], data)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    out = out if isinstance(out, list) else [out]
    assert len(out) == 1 and out[0]["url"] == "/aspnet_client/x.aspx" and out[0]["n"] == 2 and out[0]["post"] == 1, out
    assert sorted(out[0]["ips"]) == ["192.0.2.66", "198.51.100.20"] and out[0]["last"] == "2026-12-12T09:00:00Z"
