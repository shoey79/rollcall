"""DC health checks from Rollcall (1.138, owner 19-20 Dec): a fixed list of checks a DC's agent runs, the outcome of
each worked out by Rollcall in plain words, and the output kept for a log view. Names are made up (CONTOSO)."""
import base64
import gzip
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import dchealth as D  # noqa: E402

AGENT_PS = APP / "agent" / "RollcallAgent.ps1"
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
PWSH = shutil.which("pwsh") or shutil.which("powershell")
WINDOWS = os.name == "nt"

DCDIAG_OK = ""   # /q prints nothing when every test passes
DCDIAG_BAD = """
         ......................... DC01 failed test SystemLog
         Starting test: DNS
         ......................... DC01 failed test DNS
         ......................... DC01 failed test DNS
"""
DCDIAG_V = """
         Starting test: Connectivity
         ......................... DC01 passed test Connectivity
         Starting test: Advertising
         ......................... DC01 passed test Advertising
         ......................... DC01 passed test Replications
"""
DCDIAG_FATAL = "Ldap search capability attribute search failed on server DC01, return value = 81\n"
REPLSUM_OK = """Replication Summary Start Time: 2026-12-20 10:00:00

Beginning data collection for replication summary, this may take awhile:
  ......

Source DSA          largest delta    fails/total %%   error
 DC01                      04m:12s    0 /  10    0
 DC02                      03m:58s    0 /  10    0

Destination DSA     largest delta    fails/total %%   error
 DC01                      03m:58s    0 /  10    0
 DC02                      04m:12s    0 /  10    0
"""
REPLSUM_BAD = """Source DSA          largest delta    fails/total %%   error
 DC01                      04m:12s    0 /  10    0
 DC02                   >60 days       5 /   5  100  (1722) The RPC server is unavailable.

Destination DSA     largest delta    fails/total %%   error
 DC01                   >60 days       5 /  10   50  (1722) The RPC server is unavailable.
"""
SHOWREPL_BAD = """Repadmin: running command /showrepl against full DC localhost
Site1\\DC01
DSA Options: IS_GC

==== INBOUND NEIGHBORS ======================================

DC=contoso,DC=local
    Site2\\DC02 via RPC
        DSA object GUID: 00000000-0000-0000-0000-000000000002
        Last attempt @ 2026-12-20 09:58:01 failed, result 1722 (0x6ba):
            The RPC server is unavailable.
        12 consecutive failure(s).
        Last success @ 2026-12-19 22:01:15.
"""
QUEUE = "Repadmin: running command /queue against full DC localhost\n\nQueue contains 0 items.\n"
FSMO = """Schema master               DC01.contoso.local
Domain naming master        DC01.contoso.local
PDC                         DC01.contoso.local
RID pool manager            DC02.contoso.local
Infrastructure master       DC02.contoso.local
The command completed successfully.
"""
W32TM = """DC01.contoso.local *** PDC ***[192.168.1.10:123]:
    ICMP: 0ms delay
    NTP: +0.0000000s offset from DC01.contoso.local
        RefID: time.example.net [203.0.113.5]
        Stratum: 2
DC02.contoso.local[192.168.1.11:123]:
    ICMP: 1ms delay
    NTP: -0.0123456s offset from DC01.contoso.local
"""
W32TM_BAD = W32TM.replace("-0.0123456s", "+412.5000000s")
W32TM_ERR = W32TM.replace("    NTP: -0.0123456s offset from DC01.contoso.local", "    NTP: error ERROR_TIMEOUT - no response from server in 1000ms")
NLTEST = """           DC: \\\\DC01.contoso.local
      Address: \\\\192.168.1.10
     Dom Guid: 00000000-0000-0000-0000-000000000001
     Dom Name: contoso.local
  Forest Name: contoso.local
 Dc Site Name: Site1
Our Site Name: Site1
        Flags: PDC GC DS LDAP KDC TIMESERV GTIMESERV WRITABLE DNS_DC DNS_DOMAIN DNS_FOREST CLOSE_SITE FULL_SECRET WS DS_8
The command completed successfully
"""
NLTEST_BAD = "Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN\n"


def o(key, text, **k):
    return D.outcome(key, {"out": text, **k})


@pytest.mark.parametrize("key,text,level,summary", [
    ("dcdiag", DCDIAG_OK, "ok", "dcdiag: no errors"),
    ("dcdiag", DCDIAG_BAD, "fail", "dcdiag: 2 tests failed: SystemLog, DNS"),
    ("dcdiag", DCDIAG_FATAL, "fail", "dcdiag couldn't test this DC: Ldap search capability attribute search failed on server DC01, return value = 81"),
    ("dcdiag_full", DCDIAG_V, "ok", "dcdiag: all 3 tests passed"),
    ("dns", "", "ok", "DNS: no errors"),
    ("dns", DCDIAG_BAD, "fail", "DNS: 2 tests failed: SystemLog, DNS"),
    ("replsummary", REPLSUM_OK, "ok", "No replication errors (2 DCs, 20 links)"),
    ("replsummary", REPLSUM_BAD, "fail", "5 of 15 replication links failing: DC02: 1722 The RPC server is unavailable."),
    ("showrepl", "Repadmin: running command /showrepl against full DC localhost\n", "ok", "No replication errors"),
    ("showrepl", SHOWREPL_BAD, "fail", "1 replication link failing: DC02 (Site2): 1722 The RPC server is unavailable."),
    ("queue", QUEUE, "ok", "Replication queue is empty"),
    ("queue", QUEUE.replace("0 items", "7 items"), "warn", "7 items waiting to replicate"),
    ("fsmo", FSMO, "ok", "schema, naming, PDC: DC01; RID, infrastructure: DC02"),
    ("fsmo", FSMO.replace("DC02.contoso.local", "DC01.contoso.local"), "ok", "All 5 roles on DC01"),
    ("time", W32TM, "ok", "Time within 0.012s across 2 DCs"),
    ("time", W32TM_BAD, "fail", "DC02 is +412.5s out (Kerberos allows 300s)"),
    ("time", W32TM_ERR, "warn", "DC02 (ERROR_TIMEOUT) didn't answer over NTP"),
    ("dsgetdc", NLTEST, "ok", "Found DC01 in Site1 (PDC, GC)"),
    ("dsgetdc", NLTEST_BAD, "fail", "Couldn't find a DC: Getting DC name failed: Status = 1355 0x54b ERROR_NO_SUCH_DOMAIN"),
])
def test_each_check_in_plain_words(key, text, level, summary):
    r = o(key, text)
    assert (r["level"], r["summary"]) == (level, summary)
    assert r["label"] == D.TESTS[key][0] and r["command"] == D.TESTS[key][1]


def test_a_missing_tool_or_a_check_that_ran_too_long():
    assert o("fsmo", "", missing=True)["summary"] == "netdom isn't on this DC"
    r = o("dns", "partial", timedout=True, ms=600000)
    assert r["level"] == "error" and r["summary"] == "Stopped after 10 minutes without finishing"


def test_the_overall_line():
    good = [o("queue", QUEUE), o("fsmo", FSMO)]
    assert D.overall(good) == "All 2 checks passed"
    bad = good + [o("time", W32TM_BAD)]
    assert D.overall(bad) == "1 of 3 checks found problems: DC02 is +412.5s out (Kerberos allows 300s)"
    two = D.overall(good + [o("showrepl", SHOWREPL_BAD), o("dsgetdc", NLTEST_BAD)])
    assert ".;" not in two and two.startswith("2 of 4 checks found problems: 1 replication link failing")


def test_only_checks_from_the_list():
    assert D.clean_tests(["time", "dcdiag"]) == ["dcdiag", "time"]   # in the list's order
    for bad in ([], ["dcdiag", "format c:"], None):
        with pytest.raises(ValueError):
            D.clean_tests(bad)


def test_the_action_is_signed_with_its_checks(tmp_path):
    acts = A.Actions(tmp_path / "a.json")
    a = acts.add("dc01", "dc_health", "now", 0, 4, "admin", tests=["time", "dcdiag"])
    assert a["tests"] == ["dcdiag", "time"]
    assert b"\ntests=dcdiag,time\n" in A.signed_text(a, "0123456789abcdef")
    with pytest.raises(ValueError):
        acts.add("dc02", "dc_health", "now", 0, 4, "admin", tests=["rm"])
    assert "dc_health" in A.DC_ONLY and "dc_health" in A.ONE_AT_A_TIME
    agent = {"os": "Windows Server 2022", "os_family": "windows", "agent_version": "1.0.106"}
    assert "1.0.107" in A.why_not(agent, "dc_health") and A.why_not({**agent, "agent_version": "1.0.107"}, "dc_health") == ""


def payload(rid, results):
    raw = json.dumps(results).encode()
    return {"id": rid, "at": time.time(), "gz": base64.b64encode(gzip.compress(raw)).decode()}


def test_rollcall_keeps_each_run_and_sets_the_actions_line(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "dc01", "name": "DC01", "host": "10.0.1.10", "checks": []}])
    m.dch = D.DcHealth(tmp_path / "dch")
    assert not (tmp_path / "dch").exists()   # nothing made until a run comes in
    m.actions = A.Actions(tmp_path / "acts.json")
    act = m.actions.add("dc01", "dc_health", "now", 0, 4, "admin", tests=["queue", "time"])
    agent = {"id": "a1", "host_key": "dc01", "hostname": "DC01"}
    m._dc_health_in(agent, payload(act["id"], [{"key": "queue", "out": QUEUE, "code": 0, "ms": 300},
                                               {"key": "time", "out": W32TM_BAD, "code": 0, "ms": 1200},
                                               {"key": "nonsense", "out": "x"}]), "", time.time())
    runs = m.dch.summary("dc01")
    assert len(runs) == 1 and [r["key"] for r in runs[0]["results"]] == ["queue", "time"] and runs[0]["by"] == "admin"
    assert "output" not in runs[0]
    assert m.dch.output("dc01", act["id"])["output"]["time"] == W32TM_BAD
    assert act["state"] == "done" and act["detail"] == "1 of 2 checks found problems: DC02 is +412.5s out (Kerberos allows 300s)"
    # the agent says it has a run Rollcall doesn't: the reply asks for it again
    m._dc_health_in(agent, None, "ffffffffffffffff", time.time())
    assert "a1" in m.want_dch
    m._dc_health_in(agent, None, act["id"], time.time())   # one it has: nothing more
    # only the last few runs are kept
    for i in range(D.KEEP_RUNS + 2):
        m.dch.add("dc01", f"r{i}", time.time() + i, [{"key": "queue", "out": QUEUE}])
    assert len(m.dch.runs("dc01")) == D.KEEP_RUNS


def test_the_page_has_its_window():
    assert 'data-dch="1">Health checks…' in PAGE and '<dialog id="dchDlg"' in PAGE
    assert 'action: "dc_health", tests' in PAGE and "function dchOutput(" in PAGE
    assert 'ALOG.mode === "dch" ? dchOutput(' in PAGE


def test_the_agent_knows_the_same_checks():
    src = AGENT_PS.read_text(encoding="utf-8")
    assert "dc_health       = @('now')" in src and "'dc_health' { Invoke-ActDcHealth $next }" in src
    for k in D.TESTS:
        assert f"\n    {k} " in src.split("$DcHealthTests = [ordered]@{")[1].split("}")[0], k
    assert all(ord(c) < 128 for c in src)


PS = r"""
$ErrorActionPreference = 'Stop'
$src = Get-Content -Raw -Encoding UTF8 '__AGENT__'
$ast = [Management.Automation.Language.Parser]::ParseInput($src, [ref]$null, [ref]$null)
foreach ($n in 'Invoke-ActDcHealth', 'Get-DcHealthReport', 'Get-ActionText', 'Limit-Text') {
  $f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq $n }, $true) | Select-Object -First 1
  . ([scriptblock]::Create($f.Extent.Text))
}
foreach ($v in $ast.FindAll({ $args[0] -is [Management.Automation.Language.AssignmentStatementAst] -and $args[0].Left.Extent.Text -eq '$DcHealthTests' }, $true)) {
  . ([scriptblock]::Create($v.Extent.Text))
}
$DataPath = '__TMP__'
$DcHealthPath = Join-Path $DataPath 'dc-health.json'
$DcHealthMaxChars = 2000000; $DcHealthSeconds = 600
$script:pt = 2
$script:ran = New-Object Collections.ArrayList
function Get-CimInstance($ClassName) { if ($ClassName -eq 'Win32_ComputerSystem') { [pscustomobject]@{ Domain = 'contoso.local' } } else { [pscustomobject]@{ ProductType = $script:pt } } }
function Set-ActionProgress($A, $D) { }
function Invoke-ToolCapture($Exe, $Arguments, $Seconds) { [void]$script:ran.Add("$Exe $($Arguments -join ' ')"); @{ missing = $false; out = "out of $Exe"; code = 0; ms = 5; timedout = $false } }
$out = [ordered]@{}
$a = [pscustomobject]@{ id = '0123456789abcdef'; action = 'dc_health'; mode = 'now'; warn = 0; expires = 9999999999; tests = @('dsgetdc', 'queue', 'evil') }
$out.text = [Text.Encoding]::UTF8.GetString((Get-ActionText $a 'feedfeedfeedfeed'))
$out.res = Invoke-ActDcHealth $a
$out.ran = @($script:ran)
$state = @{ dch_sent = $null }; $rep = [ordered]@{}
Get-DcHealthReport $state $rep
$out.id = $rep.dc_health_id; $out.gz = $rep.dc_health.gz
$state.dch_sent = '0123456789abcdef'; $rep2 = [ordered]@{}
Get-DcHealthReport $state $rep2
$out.again = $rep2.Contains('dc_health')
$script:pt = 1
$out.member = Invoke-ActDcHealth $a
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_the_agent_runs_only_listed_checks_and_sends_the_output_once(tmp_path):
    script = PS.replace("__AGENT__", str(AGENT_PS).replace("'", "''")).replace("__TMP__", str(tmp_path).replace("'", "''"))
    env = {k: v for k, v in os.environ.items() if not (WINDOWS and k == "PSModulePath")}
    p = subprocess.run([PWSH, "-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
                       capture_output=True, text=True, timeout=300, env=env)
    assert p.returncode == 0, p.stderr[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["text"].endswith("tests=dsgetdc,queue,evil\n")      # signed as sent; only listed ones run
    same = {"id": "0123456789abcdef", "action": "dc_health", "mode": "now", "warn": 0, "expires": 9999999999,
            "tests": ["dsgetdc", "queue", "evil"]}
    assert out["text"] == A.signed_text(same, "feedfeedfeedfeed").decode()   # the agent checks exactly what Rollcall signed
    assert out["res"]["state"] == "done" and "Ran 2 check(s)" in out["res"]["detail"]
    assert out["ran"] == ["repadmin.exe /queue", "nltest.exe /dsgetdc:contoso.local"]   # the list's order, domain filled in
    got = D.unpack({"gz": out["gz"]})
    assert [r["key"] for r in got] == ["queue", "dsgetdc"] and got[0]["out"] == "out of repadmin.exe"
    assert out["id"] == "0123456789abcdef" and out["again"] is False
    assert out["member"]["state"] == "failed"
