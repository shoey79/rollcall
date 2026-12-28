"""Self Service (1.141, owner 22 Dec): the Rollcall icon by the clock on the Windows workstations an admin chooses.
Rollcall decides everything and signs it; the agent hands each user only what's theirs and runs only what Rollcall
signed for that computer. Made-up names and addresses only.

Run from the repository root:  python3 -m pytest tests/test_selfservice.py
"""
import asyncio
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import actions as actlib  # noqa: E402
import main  # noqa: E402
import selfservice as S  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
PWSH = shutil.which("pwsh") or shutil.which("powershell")
NOW = 1_800_000_000.0
WIN = {"os": "Microsoft Windows 11 Enterprise", "os_family": "windows"}


# -- the rules ------------------------------------------------------------------------------------------------------

def test_settings_are_checked():
    c = S.clean({"on": True, "groups": ["Finance laptops", "Finance laptops"], "hosts": ["PC01"], "allow": ["restart", "sfc_scan"],
                 "limit": 5, "apps": {"Google Chrome": "sc", "Notepad++": "detect"}}, S.defaults())
    # restart was taken out of Self Service (owner, 24 Dec): an old setting allowing it is dropped, not refused
    assert c["on"] and c["groups"] == ["Finance laptops"] and c["allow"] == ["sfc_scan"] and c["apps"] == {"Google Chrome": "sc"}
    for bad in ({"allow": ["format_disk"]}, {"limit": 0}, {"limit": 61}, {"apps": {"X": "sometimes"}}, {"hosts": "PC01"}, {"groups": [""]}):
        with pytest.raises(ValueError):
            S.clean(bad, S.defaults())
    assert S.defaults()["on"] is False                      # off until an admin turns it on


def test_only_chosen_workstations():
    cfg = S.clean({"on": True, "groups": ["Office 2"], "hosts": ["PC01"]}, S.defaults())
    assert S.why_not(cfg, WIN, "pc01", "PC01", "") == ""
    assert S.why_not(cfg, WIN, "pc31", "PC31", "Office 2") == ""
    assert "not one of the computers chosen" in S.why_not(cfg, WIN, "pc12", "PC12", "")
    for os_name in ("Microsoft Windows Server 2022 Standard", "Microsoft Windows Server 2019 Datacenter"):   # RD and shared servers too
        assert "never servers" in S.why_not(cfg, {"os": os_name, "os_family": "windows"}, "pc01", "PC01", "")
    assert S.why_not({**cfg, "on": False}, WIN, "pc01", "PC01", "") == "Self Service is off"


def test_password_files_only_for_their_own_profile():
    assert S.profile_of(r"C:\Users\jsmith\Documents\logins.xlsx") == ("jsmith", r"Documents\logins.xlsx")
    for p in (r"C:\Users\Public\Documents\shared.txt", r"D:\Shares\Finance\passwords.txt", r"C:\ProgramData\app\config.ini",
              r"\\SRV01\share\x.txt", r"C:\Users\Default\a.txt"):
        assert S.profile_of(p) is None, p                     # for admins only (owner, 22 Dec)
    found = [{"path": r"C:\Users\jsmith\Documents\logins.xlsx"}, {"path": r"C:\Users\jsmith\Desktop\vpn.txt"},
             {"path": r"C:\Users\akhan\notes.txt"}, {"path": r"D:\Shares\it\keys.txt"}]
    items = [i for i in S.issues({}, [], found, NOW) if i["id"].startswith("passwords:")]
    assert [(i["profile"], i["files"]) for i in items] == [("akhan", ["notes.txt"]), ("jsmith", [r"Desktop\vpn.txt", r"Documents\logins.xlsx"])]
    assert all("key" not in json.dumps(i) and "line" not in i for i in items)   # where they are, never what's in them


def test_the_list_in_plain_words():
    report = {"pending_reboot": True, "updates_pending": 3}
    checks = [{"key": "disk", "status": "warn", "info": {"volumes": [{"name": "C:", "level": "warn"}, {"name": "D:", "level": "ok"}]}},
              {"key": "defender", "status": "warn", "detail": "Definitions are 9 days old"}]
    items = {i["id"]: i for i in S.issues(report, checks, [], NOW, reboot_since=NOW - 8 * 86400, browsers=["Google Chrome"])}
    assert "restart" not in items                      # no restarts in Self Service (owner, 24 Dec)
    assert items["updates"]["title"] == "3 Windows updates are ready"
    assert items["chrome"]["title"] == "Google Chrome needs updating"
    assert items["defender"]["kind"] == "defender_update"
    assert items["disk:C:"]["it_told"] and items["disk:C:"]["kind"] == "" and "disk:D:" not in items
    assert S.issues({"pending_reboot": True}, [], [], NOW, reboot_since=NOW - 3600) == []
    # Chrome's own updates off by policy: IT delivers it through Software Center, so no button (owner, 24 Dec)
    c = S.issues({}, [], [], NOW, browsers=["Google Chrome"], sc_browsers={"Google Chrome"})[0]
    assert c["kind"] == "" and c["it_told"] and "Software Center" in c["text"]


def test_how_each_app_is_updated():
    apps = [{"name": "Adobe Acrobat Reader", "version": "25.1"}, {"name": "Notepad++", "version": "8.7"},
            {"name": "Google Chrome", "version": "157.0"}, {"name": "7-Zip", "version": "24.08"}, {"name": "Paint tool", "version": "1"}]
    newer = {0: {"version": "25.3"}, 1: {"version": "8.8", "id": "Notepad++.Notepad++"}, 2: {"version": "158.0", "id": "Google.Chrome"},
             3: {"version": "24.09", "id": "7zip.7zip"}, 4: {"version": "2", "id": "Paint.Tool"}}
    mecm = {"updates": [{"name": "Adobe Acrobat Reader 25.3 security update", "state": 0}]}
    cfg = {"apps": {"Google Chrome": "sc", "7-Zip": "never"}}
    got = {s["name"]: s for s in S.software(apps, newer, mecm, cfg, {"notepad++.notepad++", "google.chrome"})}
    assert got["Adobe Acrobat Reader"]["how"] == "sc" and "sc" not in got["Adobe Acrobat Reader"]   # no button for these
    assert got["Notepad++"]["how"] == "app" and got["Notepad++"]["pkg"] == "Notepad++.Notepad++"
    assert got["Google Chrome"]["how"] == "wait"              # Software Center only, not published yet
    assert "7-Zip" not in got                                  # never by users
    assert got["Paint tool"]["how"] == "told"


def test_presses_are_kept_once_each(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "SS_PATH", tmp_path / "ss.json")
    st = S.Store(tmp_path / "ss.json")
    p = S.clean_presses([{"id": "a" * 16, "kind": "restart", "at": NOW, "user": "jsmith", "state": "queued"},
                         {"id": "b" * 16, "kind": "rm -rf", "at": NOW}, "nonsense"])
    assert [x["kind"] for x in p] == ["restart"]
    assert len(st.record("pc01", p)) == 1 and st.record("pc01", [{**p[0], "state": "done", "detail": "Restarting at 10:00"}]) == []
    assert S.Store(tmp_path / "ss.json").presses["pc01"][0]["state"] == "done"
    assert S.press_words({"kind": "updates", "state": "done"}) == "installed Windows updates"


# -- what Rollcall sends with a report reply ---------------------------------------------------------------------------

def _setup(tmp_path, monkeypatch, report=None, version="2.1.0", group="", cfg=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    m, _ = monitor(tmp_path, monkeypatch, [])
    monkeypatch.setattr(main.SIGNER, "sign", lambda b: "sig:" + b.decode())
    m.ss = S.Store(tmp_path / "ss.json")
    m.ss.cfg = S.clean(cfg if cfg is not None else {"on": True, "hosts": ["PC01"]}, S.defaults())
    h = SimpleNamespace(key="pc01", name="PC01", group=group, agent_id="a1",
                        agent_report={**WIN, "pending_reboot": True, "updates_pending": 2, **(report or {})}, ss_checks=[])
    agent = {"id": "a1", "host_key": "pc01", "hostname": "PC01", "os_family": "windows", "agent_version": version, "token_hash": "0123456789abcdef" * 4}
    m.hosts = {"pc01": h}
    m.agents = SimpleNamespace(agents={"a1": agent}, pending={})
    monkeypatch.setattr(m, "browser_latest", lambda: {})
    monkeypatch.setattr(m, "secret_findings", lambda _id: {"findings": [{"path": r"C:\Users\jsmith\Documents\logins.xlsx"}]})
    monkeypatch.setattr(m, "software", lambda _id: {"apps": []})
    monkeypatch.setattr(m, "software_newer", lambda _id: {})
    return m, agent


def test_reply_on_signed_with_single_use_offers(tmp_path, monkeypatch):
    m, agent = _setup(tmp_path, monkeypatch)
    ss = m.self_service_for(agent)["self_service"]
    dev = "0123456789abcdef"
    assert ss["on"] and ss["sig"] == "sig:" + S.policy_text(dev, m.ss.cfg, ss["expires"]).decode()
    by = {o["kind"]: o for o in ss["offers"]}
    upd = next(i for i in ss["issues"] if i["id"] == "updates")
    assert next(o for o in ss["offers"] if o.get("issue") == "updates")["id"] == upd["offer"]
    assert not any(i["id"] == "restart" for i in ss["issues"]) and not any(t["kind"] == "restart" for t in ss["tools"])
    for o in ss["offers"]:   # each an ordinary action, signed for this device only
        assert o["sig"] == "sig:" + actlib.signed_text(o, dev).decode()
        assert re.fullmatch(r"[0-9a-f]{16}", o["id"]) and o["expires"] > main.time.time()
    assert len({o["id"] for o in ss["offers"]}) == len(ss["offers"])
    assert {"updates", "defender_scan", "gp_refresh", "net_fix", "sfc_scan"} <= set(by) and "restart" not in by
    pw = next(i for i in ss["issues"] if i["id"].startswith("passwords:"))
    assert pw["profile"] == "jsmith" and "offer" not in pw     # nothing to run: the tray program shows the folder
    again = m.self_service_for(agent)["self_service"]
    assert not {o["id"] for o in again["offers"]} & {o["id"] for o in ss["offers"]}   # fresh with every reply


def test_reply_off_when_not_chosen_or_a_server(tmp_path, monkeypatch):
    m, agent = _setup(tmp_path, monkeypatch, cfg={"on": True, "hosts": ["PC99"]})
    assert m.self_service_for(agent) == {"self_service": {"on": False}}
    m, agent = _setup(tmp_path / "b", monkeypatch, report={"os": "Microsoft Windows Server 2022 Standard"})
    assert m.self_service_for(agent) == {"self_service": {"on": False}}
    m, agent = _setup(tmp_path / "c", monkeypatch, version="2.0.0")
    assert m.self_service_for(agent) == {}                      # an older agent doesn't know it
    m, agent = _setup(tmp_path / "d", monkeypatch, group="Office 2", cfg={"on": True, "groups": ["office 2"]})
    assert m.self_service_for(agent)["self_service"]["on"]


def test_not_allowed_becomes_it_told(tmp_path, monkeypatch):
    m, agent = _setup(tmp_path, monkeypatch, cfg={"on": True, "hosts": ["PC01"], "allow": ["sfc_scan"]})
    ss = m.self_service_for(agent)["self_service"]
    r = next(i for i in ss["issues"] if i["id"] == "updates")
    assert r["it_told"] and "offer" not in r and [o["kind"] for o in ss["offers"]] == ["sfc_scan"] and [t["kind"] for t in ss["tools"]] == ["sfc_scan"]


def test_software_offers(tmp_path, monkeypatch):
    m, agent = _setup(tmp_path, monkeypatch, report={"checks": {"mecm": {"updates": [{"name": "Adobe Acrobat Reader 25.3", "state": 0}]}}})
    monkeypatch.setattr(m, "software", lambda _id: {"apps": [{"name": "Adobe Acrobat Reader", "version": "25.1"}, {"name": "Notepad++", "version": "8.7"}]})
    monkeypatch.setattr(m, "software_newer", lambda _id: {0: {"version": "25.3"}, 1: {"version": "8.8", "id": "Notepad++.Notepad++"}})
    m.opts["app_updates"] = True
    m.opts["app_update_allow"] = ["Notepad++.Notepad++"]
    m.ss_apps["Notepad++.Notepad++|8.8|x64|8.7"] = {"app": "Notepad++.Notepad++", "version": "8.8", "url": "https://example.com/npp.exe", "sha256": "a" * 64,
                                            "itype": "nullsoft", "args": "/S", "proc": "notepad++"}
    ss = m.self_service_for(agent)["self_service"]
    sw = {s["name"]: s for s in ss["software"]}
    by = {o["id"]: o for o in ss["offers"]}
    assert sw["Adobe Acrobat Reader"]["how"] == "sc" and "offer" not in sw["Adobe Acrobat Reader"]   # Software Center's: no button
    assert not any(o["action"] == "sc_install" for o in ss["offers"])
    app = by[sw["Notepad++"]["offer"]]
    assert app["action"] == "app_update" and "sha256=" + "a" * 64 in app["sig"]


def test_presses_come_in_with_the_report(tmp_path, monkeypatch):
    m, agent = _setup(tmp_path, monkeypatch)
    m.self_service_in(agent, {"tray": "1.0.0", "presses": [{"id": "c" * 16, "kind": "net_fix", "at": NOW, "user": "jsmith", "state": "done"}]}, NOW)
    assert agent["ss_tray"] == "1.0.0" and m.ss.presses["pc01"][0]["kind"] == "net_fix"
    v = m.self_service_view(m.hosts["pc01"])
    assert v["why"] == "" and v["presses"][0]["words"] == "fixed the network connection"
    page = m.self_service_page()
    assert page["on_count"] == 1 and page["presses"][0]["name"] == "PC01" and page["fixed_week"] == 1


def test_the_new_actions():
    for k in ("gp_refresh", "net_fix", "sfc_scan", "sc_install"):
        assert k in actlib.ACTIONS and k in actlib.OS_ACTIONS["windows"] and actlib.ACTION_MIN[k] == "2.1.0"
    assert "sc_install" in actlib.SELF_ONLY
    assert "sc=Adobe" in actlib.signed_text({"id": "1" * 16, "action": "sc_install", "mode": "now", "expires": 1, "sc": "Adobe"}, "d").decode()
    assert set(S.KINDS) <= set(re.search(r"\$SsKinds = @\{(.*?)\n\}", AGENT.read_text(), re.S).group(1).replace(";", "\n").split() and
                               [x.split("=")[0].strip() for x in re.search(r"\$SsKinds = @\{(.*?)\n\}", AGENT.read_text(), re.S).group(1).replace(";", "\n").splitlines() if "=" in x])


from test_logsearch import ui  # noqa: E402,F401  (a Monitor and its web app)


def test_the_api(ui, tmp_path, monkeypatch):
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui
    m.ss = S.Store(tmp_path / "ss.json")

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/selfservice", json={"allow": ["format_disk"]}, headers=AS["admin"])
            assert r.status == 400 and "unknown action" in (await r.json())["error"]
            r = await c.post("/api/selfservice", json={"on": True, "hosts": ["PC01"], "limit": 3}, headers=AS["admin"])
            assert r.status == 200 and (await r.json())["cfg"]["limit"] == 3
            assert (await c.get("/api/selfservice", headers=AS["editor"])).status == 403
            got = await (await c.get("/api/selfservice", headers=AS["admin"])).json()
            assert got["cfg"]["on"] and [a["key"] for a in got["allow"]][0] == "updates"
    asyncio.run(go())
    assert S.Store(tmp_path / "ss.json").cfg["hosts"] == ["PC01"]


def test_page_and_agent_wiring():
    assert 'id="ssBtn"' in PAGE and 'fetch("api/selfservice"' in PAGE and 'data-ssallow' in PAGE and 'data-ssapp' in PAGE
    assert 'html += sect("Self Service"' in PAGE
    a = AGENT.read_text()
    assert re.search(r"\$AgentVersion = '2\.1\.\d+'", a) and "'selfservice' { Invoke-SelfServiceRequests; return }" in a
    assert "Receive-SelfService $state $res.body.self_service" in a and "$report.self_service = $ssr" in a
    assert "if ($i.profile -and ([string]$i.profile) -ne $prof) { continue }" in a     # someone else's files: never shown
    assert "Where-Object { $_.source -ne 'self' }" in a                                # presses aren't Rollcall's actions
    assert all(ord(c) < 128 for c in a)


# -- the agent's side (PowerShell) -------------------------------------------------------------------------------------

REQ = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Invoke-SelfServiceRequests', 'Write-SelfServiceStatus', 'Use-SsPresses', 'Update-SsPressStates', 'Test-SsPolicy', 'Get-SsPolicyText', 'Limit-Text',
             'Initialize-SsUser', 'Get-SsRequestFiles', 'Use-SsHandled', 'Test-IsLink', 'Remove-TreeSafe') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$T = '__TMP__'
$DataPath = $T; $SsPolicyPath = Join-Path $T 'selfservice.json'; $SsPressPath = Join-Path $T 'presses.json'; $ActionsPath = Join-Path $T 'actions.json'
$SsHandledPath = Join-Path $T 'handled.json'; $SsRequestName = '^[0-9a-f]{32}\.json$'
$SsKinds = @{ restart = 'restart'; net_fix = 'net_fix'; sc_install = 'sc_install' }
$SsLocalKinds = @('show_files', 'open_sc', 'refresh')
$script:acts = New-Object Collections.ArrayList
function Get-SsRoot { Join-Path $T 'root' }
function Get-SsProfiles { @{ 'S-1-5-21-1-1001' = 'jsmith'; 'S-1-5-21-1-1002' = 'akhan' } }
function Set-SsAcl { }
function Read-State { @{ token = 'tok' } }
function Get-DeviceTag($t) { 'dev' }
function Test-RollcallSignature($d, $s) { $s -eq 'good' }
function Test-ActionGood($a, $t) { if ($a.sig -eq 'good') { '' } else { 'bad signature' } }
function Use-ActionsFile($c) { if ($c) { & $c $script:acts }; , $script:acts }
function Start-ActionTask { $script:started = $true }
function Request-Report { $script:reported = $true }
function Write-AgentLog($m) { }
$exp = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 3600
$policy = [ordered]@{ on = $true; limit = 2; expires = $exp; sig = 'good'
  issues = @([ordered]@{ id = 'restart'; kind = 'restart'; title = 'A restart is waiting'; text = 't'; level = 'amber'; offer = 'aaaaaaaaaaaaaaaa' },
             [ordered]@{ id = 'passwords:jsmith'; kind = ''; profile = 'jsmith'; files = @('Documents\logins.xlsx'); title = 'p'; text = 't'; level = 'amber' })
  tools = @([ordered]@{ kind = 'net_fix'; title = 'Fix'; text = 't'; offer = 'bbbbbbbbbbbbbbbb' })
  software = @()
  offers = @([ordered]@{ id = 'aaaaaaaaaaaaaaaa'; kind = 'restart'; action = 'restart'; mode = 'warn'; warn = 0; expires = $exp; sig = 'good' },
             [ordered]@{ id = 'bbbbbbbbbbbbbbbb'; kind = 'net_fix'; action = 'net_fix'; mode = 'now'; warn = 0; expires = $exp; sig = 'good' },
             [ordered]@{ id = 'cccccccccccccccc'; kind = 'net_fix'; action = 'net_fix'; mode = 'now'; warn = 0; expires = $exp; sig = 'forged' }) }
[IO.File]::WriteAllText($SsPolicyPath, (ConvertTo-Json $policy -Depth 6))
foreach ($s in 'S-1-5-21-1-1001', 'S-1-5-21-1-1002') { $null = New-Item -ItemType Directory -Force -Path (Join-Path (Get-SsRoot) "$s/requests") }
function Ask($sid, $offer, $kind) { [IO.File]::WriteAllText((Join-Path (Get-SsRoot) "$sid/requests/$([guid]::NewGuid().ToString('N')).json"), "{`"offer`":`"$offer`",`"kind`":`"$kind`"}"); Start-Sleep -Milliseconds 20 }
$out = [ordered]@{}
Ask 'S-1-5-21-1-1001' 'aaaaaaaaaaaaaaaa' 'restart'
Ask 'S-1-5-21-1-1001' 'dddddddddddddddd' 'restart'
Ask 'S-1-5-21-1-1002' 'cccccccccccccccc' 'net_fix'
Ask 'S-1-5-21-1-1002' '' 'show_files'
Invoke-SelfServiceRequests
$out.queued = @($script:acts | ForEach-Object { "$($_.action):$($_.by_user):$($_.source)" })
$out.presses = @((Use-SsPresses $null) | ForEach-Object { "$($_.kind):$($_.state):$($_.detail)" })
Ask 'S-1-5-21-1-1001' 'aaaaaaaaaaaaaaaa' 'restart'
Ask 'S-1-5-21-1-1001' 'bbbbbbbbbbbbbbbb' 'net_fix'
Invoke-SelfServiceRequests
$out.second = @((Use-SsPresses $null) | Select-Object -Last 2 | ForEach-Object { "$($_.kind):$($_.state):$($_.detail)" })
$out.left = @(Get-ChildItem -Recurse -File (Get-SsRoot) -Filter *.json | Where-Object { $_.Directory.Name -eq 'requests' }).Count
Invoke-SelfServiceRequests
$out.third = @((Use-SsPresses $null)).Count
$j = Get-Content -Raw (Join-Path (Get-SsRoot) 'S-1-5-21-1-1001/status.json') | ConvertFrom-Json
$k = Get-Content -Raw (Join-Path (Get-SsRoot) 'S-1-5-21-1-1002/status.json') | ConvertFrom-Json
$out.jsmith = @($j.issues | ForEach-Object { "$($_.id):$($_.offer)" }); $out.jlevel = $j.level
$out.jhandled = @($j.handled).Count; $out.khandled = @($k.handled).Count
$out.akhan = @($k.issues | ForEach-Object { $_.id })
$out.started = [bool]$script:started
$out | ConvertTo-Json -Depth 4 -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_agent_checks_each_request(tmp_path):
    f = tmp_path / "t.ps1"
    f.write_text(REQ.replace("__AGENT__", str(AGENT)).replace("__TMP__", str(tmp_path / "d")))
    (tmp_path / "d").mkdir()
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out["queued"] == ["restart:jsmith:self"]                                  # only the good one, as an action
    pr = out["presses"]
    assert "restart:queued:" in pr and any(x.startswith("restart:refused:That is no longer offered") for x in pr)
    assert any(x.startswith("net_fix:refused:bad signature") for x in pr) and "show_files:done:" in pr
    assert out["second"][0].startswith("restart:refused:Already asked for")          # single use
    assert out["second"][1].startswith("net_fix:refused:Asked too many times")       # the limit (2 an hour)
    # The agent only reads requests (never deletes in a folder users can change); each is read once, and listed as
    # handled in that user's status for the tray to delete (review S1)
    assert out["left"] == 6 and out["started"]
    assert out["third"] == len(pr) + 2                                              # nothing read twice
    assert out["jhandled"] == 4 and out["khandled"] == 2
    assert out["jsmith"] == ["restart:", "passwords:jsmith:"] and out["jlevel"] == "amber"   # used: no button now
    assert out["akhan"] == ["restart"]                                                # never someone else's files


# -- the tray program -------------------------------------------------------------------------------------------

TRAY = re.search(r"function Get-TraySource \{ return @'\n(.*?)\n'@ \}", AGENT.read_text(), re.S).group(1)


@pytest.mark.skipif(not shutil.which("mcs") or not shutil.which("mono"), reason="needs Mono's C# compiler (Windows builds it on CI)")
def test_tray_program_builds_as_csharp5_and_reads_a_status(tmp_path):
    (tmp_path / "t.cs").write_text(TRAY)
    p = subprocess.run(["mcs", "-langversion:5", "-target:exe", f"-out:{tmp_path / 't.exe'}", "-r:System.dll", "-r:System.Core.dll", "-r:System.Drawing.dll",
                        "-r:System.Windows.Forms.dll", "-r:System.Web.Extensions.dll", str(tmp_path / "t.cs")], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stdout + p.stderr
    st = {"v": 1, "computer": "PC01", "level": "amber", "checked": "2026-12-23T09:41:00Z",
          "issues": [{"id": "restart", "kind": "restart", "title": "A restart is waiting", "text": "t", "offer": "a" * 16},
                     {"id": "disk:C:", "kind": "", "title": "Drive C: is nearly full", "text": "t", "it_told": True},
                     {"id": "passwords:jsmith", "kind": "", "title": "p", "text": "t", "files": ["Documents\\logins.xlsx"], "first_file": "Documents\\logins.xlsx"}],
          "tools": [{"kind": "net_fix", "title": "Fix", "text": "t", "offer": "b" * 16}], "software": [], "presses": []}
    (tmp_path / "status.json").write_text(json.dumps(st))
    r = subprocess.run(["mono", str(tmp_path / "t.exe"), "--check", str(tmp_path / "status.json")], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout) == {"ok": True, "level": "amber", "fixable": 2, "issues": 3, "tools": 1, "software": 0}


BUILD = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Build-TrayExe', 'Get-TraySource', 'New-AgentTempDir', 'Remove-TreeSafe', 'Test-IsLink') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
function Write-AgentLog($m) { }
$DataPath = Join-Path (Split-Path '__EXE__' -Parent) 'data'
Build-TrayExe '__EXE__'
if (@(Get-ChildItem -LiteralPath (Join-Path $DataPath 'tmp') -Force -ErrorAction SilentlyContinue).Count) { throw 'the build folder was left behind' }
& '__EXE__' --check '__STATUS__' | Out-String
"""


@pytest.mark.skipif(sys.platform != "win32" or not shutil.which("powershell"), reason="Windows PowerShell 5.1 builds it, as the agent does")
def test_tray_program_builds_on_windows_as_the_agent_builds_it(tmp_path):
    (tmp_path / "status.json").write_text(json.dumps({"v": 1, "computer": "PC01", "level": "green", "checked": "2026-12-23T09:41:00Z",
                                                      "issues": [], "tools": [], "software": [], "presses": []}))
    f = tmp_path / "b.ps1"
    f.write_text(BUILD.replace("__AGENT__", str(AGENT)).replace("__EXE__", str(tmp_path / "RollcallTray.exe")).replace("__STATUS__", str(tmp_path / "status.json")))
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr[-3000:]
    assert json.loads(p.stdout.strip().splitlines()[-1]) == {"ok": True, "level": "green", "fixable": 0, "issues": 0, "tools": 0, "software": 0}


def test_icon_starts_for_people_already_signed_in():
    """The agent (SYSTEM) can't open the icon on a desktop itself: a task for the Users group, run when Self Service is
    turned on or the tray is updated, starts it in each signed-in user's session (one copy per session)."""
    a = AGENT.read_text()
    assert "<GroupId>S-1-5-32-545</GroupId>" in a and '$SsTrayTaskName = "$TaskName (self-service icon)"' in a
    assert "if (-not $State.ss_on -or $fresh) { Start-TrayForSignedIn }" in a
    assert "/Delete /TN $SsTrayTaskName" in a
    assert 'new Mutex(true, "Local\\\\RollcallTray", out fresh)' in a


TRAYTASK = r"""
$ErrorActionPreference = 'Stop'
$TaskName = 'Rollcall Test __N__'; $SsTrayTaskName = "$TaskName (self-service icon)"; $DataPath = '__DIR__'
function Write-AgentLog($m) { Write-Output "LOG: $m" }
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Register-TrayTask', 'Start-TrayForSignedIn') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
Register-TrayTask 'C:\Windows\System32\cmd.exe'
$x = [xml](& schtasks.exe /Query /TN $SsTrayTaskName /XML | Out-String)
Write-Output ("GROUP: " + $x.Task.Principals.Principal.GroupId)
Start-TrayForSignedIn
$null = & schtasks.exe /Delete /TN $SsTrayTaskName /F
"""


@pytest.mark.skipif(sys.platform != "win32" or not shutil.which("powershell"), reason="Windows Task Scheduler")
def test_icon_task_registers_on_windows(tmp_path):
    import uuid
    f = tmp_path / "t.ps1"
    f.write_text(TRAYTASK.replace("__AGENT__", str(AGENT)).replace("__DIR__", str(tmp_path)).replace("__N__", uuid.uuid4().hex[:8]))
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:] + p.stdout[-2000:]
    assert "GROUP: S-1-5-32-545" in p.stdout and "couldn't create" not in p.stdout


LINKS = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
foreach ($n in 'Initialize-SsUser', 'Get-SsRequestFiles', 'Test-IsLink', 'Remove-TreeSafe') {
  $f = $ast.Find({ param($x) $x -is [Management.Automation.Language.FunctionDefinitionAst] -and $x.Name -eq $n }, $true)
  . ([scriptblock]::Create($f.Extent.Text))
}
$T = '__TMP__'; $SsRequestName = '^[0-9a-f]{32}\.json$'
$script:log = New-Object Collections.ArrayList
function Write-AgentLog($m) { [void]$script:log.Add($m) }
function Set-SsAcl { }
$win = $env:OS -eq 'Windows_NT'
function New-Link($at, $to) { if ($win) { $null = New-Item -ItemType Junction -Path $at -Target $to } else { $null = New-Item -ItemType SymbolicLink -Path $at -Target $to } }
# Something a user must never be able to get deleted: a folder of SYSTEM's, with a file named like a request
$prize = Join-Path $T 'prize'; $null = New-Item -ItemType Directory -Path $prize
$victim = Join-Path $prize ('a' * 32 + '.json'); [IO.File]::WriteAllText($victim, '{"offer":"x","kind":"restart"}')
$root = Join-Path $T 'root'; $sid = 'S-1-5-21-1-1001'; $dir = Join-Path $root $sid
$null = New-Item -ItemType Directory -Path $dir -Force
New-Link (Join-Path $dir 'requests') $prize                      # the user turns requests into a link
$out = [ordered]@{}
$out.read = @(Get-SsRequestFiles (Join-Path $dir 'requests')).Count   # not read through it
Initialize-SsUser $root $sid                                     # removed (the link only) and made again
$ri = Get-Item -LiteralPath (Join-Path $dir 'requests') -Force
$out.remade = $ri.PSIsContainer -and -not (Test-IsLink $ri)
$out.kept1 = Test-Path -LiteralPath $victim
# A link inside the tree: removing the tree removes the link, not what it points at
New-Link (Join-Path $dir 'requests/inner') $prize
Remove-TreeSafe $root
$out.gone = -not (Test-Path -LiteralPath $root)
$out.kept2 = (Test-Path -LiteralPath $victim) -and (Test-Path -LiteralPath $prize)
$out.warned = @($script:log | Where-Object { $_ -like '*link*' }).Count
$out | ConvertTo-Json -Compress
"""


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_links_in_users_folders_are_never_followed(tmp_path):
    """Review S1 (23 Dec): a user could turn their requests folder into a link (a junction on Windows), and SYSTEM
    then read and deleted files wherever it pointed, or deleted a whole folder there when Self Service was turned off."""
    f = tmp_path / "t.ps1"
    (tmp_path / "d").mkdir()
    f.write_text(LINKS.replace("__AGENT__", str(AGENT)).replace("__TMP__", str(tmp_path / "d")))
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(f)], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-3000:] + p.stdout[-2000:]
    out = json.loads(p.stdout.strip().splitlines()[-1])
    assert out == {"read": 0, "remade": True, "kept1": True, "gone": True, "kept2": True, "warned": 2}, out


def test_users_folders_are_outside_the_agents_folder():
    """Review S3: the agent locks its own folder down after every run, which took the users' access away ("Self Service
    is getting ready" all day). Their folders have their own folder now, made and checked by the agent."""
    a = AGENT.read_text()
    assert "function Get-SsRoot { return (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Rollcall Self Service') }" in a
    assert 'Path.Combine(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Rollcall Self Service"), sid)' in a
    assert "Remove-Item -LiteralPath $root -Recurse" not in a and "Initialize-SsRoot" in a
    body = a[a.index("function Invoke-SelfServiceRequests"):a.index("function Invoke-ActGpRefresh")]
    assert "Remove-Item" not in body                                                 # never deletes there
    assert '"*$($Sid):(WD)" "*$($Sid):(OI)(IO)M"' in a                               # add files only
    assert "Requests.Tidy(sid, model.Handled)" in a


def test_an_old_setting_with_restart_still_loads(tmp_path):
    """A settings file from 1.141 allows restart: it loads (without it), keeping the presses."""
    import json
    (tmp_path / "ss.json").write_text(json.dumps({"cfg": {"on": True, "allow": ["restart", "updates"]}, "presses": {"pc01": [{"id": "a" * 16, "kind": "restart", "at": 1}]}}))
    st = S.Store(tmp_path / "ss.json")
    assert st.cfg["on"] and st.cfg["allow"] == ["updates"] and st.presses["pc01"][0]["kind"] == "restart"


def test_an_updated_app_has_no_button_until_a_software_check(tmp_path, monkeypatch):
    """Owner, 24 Dec: VLC updated, but its Update button came back after a refresh."""
    m, agent = _setup(tmp_path, monkeypatch)
    monkeypatch.setattr(m, "software", lambda _id: {"apps": [{"name": "VLC media player", "version": "3.0.23"}]})
    monkeypatch.setattr(m, "software_newer", lambda _id: {0: {"version": "3.0.24", "id": "VideoLAN.VLC"}})
    m.opts["app_updates"] = True
    m.opts["app_update_allow"] = ["VideoLAN.VLC"]
    m.ss_apps["VideoLAN.VLC|3.0.24|x64|3.0.23"] = {"app": "VideoLAN.VLC", "version": "3.0.24", "url": "https://example.com/vlc.exe", "sha256": "b" * 64,
                                        "itype": "nullsoft", "args": "/S", "proc": "vlc"}
    sw = lambda: m.self_service_for(agent)["self_service"]["software"][0]  # noqa: E731
    assert sw()["how"] == "app" and sw()["offer"]
    p = {"id": "d" * 16, "kind": "app_update", "at": main.time.time(), "user": "jsmith", "state": "running", "what": "VLC media player"}
    m.self_service_in(agent, {"presses": [p]}, main.time.time())
    assert sw()["how"] == "busy" and "offer" not in sw()
    m.self_service_in(agent, {"presses": [{**p, "state": "done"}]}, main.time.time())
    agent["apps_checked"] = m.ss.presses["pc01"][-1]["done_at"]   # the same report: not yet a check after it
    assert sw()["how"] == "checking" and "offer" not in sw()
    agent["apps_checked"] = m.ss.presses["pc01"][-1]["done_at"] + 300   # the next report, still on 3.0.23: offered again
    assert sw()["how"] == "app" and sw()["offer"]
    m.self_service_in(agent, {"presses": [{**p, "id": "e" * 16, "state": "refused", "detail": "Asked too many times"}]}, main.time.time())
    assert sw()["how"] == "app"   # refused: the button stays


def test_keeping_password_files_tells_it_until_the_files_change(tmp_path, monkeypatch):
    """Owner, 24 Dec: an Ignore for the files holding passwords, with IT told."""
    m, agent = _setup(tmp_path, monkeypatch)
    pw = lambda: next(i for i in m.self_service_for(agent)["self_service"]["issues"] if i["id"].startswith("passwords:"))  # noqa: E731
    assert not pw().get("kept")
    m.self_service_in(agent, {"presses": [{"kind": "keep_files", "at": NOW, "user": "jsmith", "state": "done", "what": "jsmith"}]}, NOW)
    got = pw()
    assert got["kept"] and got["it_told"] and "IT has been told" in got["text"] and got["files"] == [r"Documents\logins.xlsx"]
    assert S.press_words(m.ss.presses["pc01"][-1]) == "chose to keep files holding passwords"
    monkeypatch.setattr(m, "secret_findings", lambda _id: {"findings": [{"path": r"C:\Users\jsmith\Documents\logins.xlsx"},
                                                                         {"path": r"C:\Users\jsmith\Desktop\new.txt"}]})
    assert not pw().get("kept")   # a new file: asked again


def test_tray_says_when_the_hourly_limit_is_reached():
    """Owner, 24 Dec: "Asked too many times in the last hour" was never shown in the window."""
    a = AGENT.read_text()
    assert "limit = [int]$P.limit; used = $hour.Count" in a
    assert "the most IT allows. Try again after" in TRAY and '"Not done: "' in TRAY
    assert "class FilesWindow" in TRAY and "StartsWith(home" in TRAY and "keep_files" in TRAY
    assert "'keep_files'" in a and "[string]$profiles[$sid]" in a
    assert "restart" not in re.search(r"\$SsKinds = @\{(.*?)\n\}", a, re.S).group(1)


def test_check_again_button_and_icon_on_top():
    """Owner, 24 Dec: a Check again button instead of only F5, and the Rollcall icon at the top of the window."""
    assert 'Text = "Check again"' in TRAY and "again.Click += delegate { CheckAgain(); }" in TRAY
    assert "Image = Look.Logo(36)" in TRAY and "Press F5" not in TRAY


def test_an_older_copy_beside_a_newer_one_and_a_failed_fetch(tmp_path, monkeypatch):
    """Owner, 24 Dec: VLC 3.0.23 (32-bit) beside 3.0.24 (64-bit) said "Getting the update ready" for ever."""
    m, agent = _setup(tmp_path, monkeypatch)
    apps = [{"name": "VLC media player", "version": "3.0.23", "arch": "x86", "scope": "machine"},
            {"name": "VLC media player", "version": "3.0.24", "arch": "x64", "scope": "machine"},
            {"name": "Notepad++", "version": "8.7", "arch": "x86", "scope": "machine"}]
    monkeypatch.setattr(m, "software", lambda _id: {"apps": apps})
    monkeypatch.setattr(m, "software_newer", lambda _id: {0: {"version": "3.0.24", "id": "VideoLAN.VLC"}, 2: {"version": "8.8", "id": "Notepad++.Notepad++"}})
    m.opts["app_updates"] = True
    m.opts["app_update_allow"] = ["VideoLAN.VLC", "Notepad++.Notepad++"]
    m.ss_apps["Notepad++.Notepad++|8.8|x86|8.7"] = {"error": "No winget manifest", "at": main.time.time()}
    sw = {s["name"]: s for s in m.self_service_for(agent)["self_service"]["software"]}
    assert sw["VLC media player"]["how"] == "dup" and sw["VLC media player"]["other"] == "64-bit" and "offer" not in sw["VLC media player"]
    assert sw["Notepad++"]["how"] == "cant" and "offer" not in sw["Notepad++"]   # said, not "getting ready"
    assert 'how == "cant"' in TRAY and 'how == "dup"' in TRAY and "TextRenderer.MeasureText(f, Font)" in TRAY


def test_files_window_is_an_ordinary_window():
    """Owner, 24 Dec: the files window stayed on top of everything."""
    fw = TRAY[TRAY.index("class FilesWindow"):TRAY.index("class Window : Form")]
    assert "TopMost = false" in fw and "ShowInTaskbar = true" in fw and "TopMost = true" not in fw
