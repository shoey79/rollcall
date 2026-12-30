"""Feature updates (1.147, Windows agent 2.1.22, owner 28 Dec): a Pro PC on 24H2 stopped getting updates. Readiness,
what's holding it back, and Start the feature update. Names are made up.

Run from the repository root:  python3 -m pytest tests/test_feature_update.py
"""
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import actions as A  # noqa: E402
import agents as agentlib  # noqa: E402

AGENT = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
MAIN = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
DEC_2026 = time.mktime((2026, 12, 28, 12, 0, 0, 0, 0, 0))


class Ign:
    def __init__(self, *pairs):
        self.pairs = set(pairs)

    def has(self, kind, value):
        return (kind, value) in self.pairs


def _fu(**kw):
    raw = {"edition": "Professional", "version": "24H2", "build": 26100, "ubr": 6000, "free_gb": 80.5, "tpm": "2.0", "secure_boot": True, "mecm": False,
           "policy": {"target": "", "product": "", "defer_days": None, "disabled": False, "wsus": "", "no_auto": False, "paused_until": None},
           "targets": [{"name": "GE25H2", "verdict": "Green", "red": "None", "hold": "None", "hold_reason": "None", "dest": "26200", "full": False}]}
    raw.update(kw)
    return agentlib.clean_feature_update(raw)


PRO = {"os": "Microsoft Windows 11 Pro (10.0.26100.9711)", "os_build": "10.0.26100.9711"}
ENT = {"os": "Microsoft Windows 11 Enterprise (10.0.26100.9711)", "os_build": "10.0.26100.9711"}


def test_clean_keeps_only_what_it_should():
    c = agentlib.clean_feature_update({"edition": "x" * 99, "build": True, "free_gb": "lots", "targets": ["bad", {"name": "GE25H2", "full": 1}],
                                       "policy": {"defer_days": 99999, "disabled": "yes"}, "secure_boot": "on"})
    assert len(c["edition"]) == 40 and c["build"] is None and c["free_gb"] is None and c["secure_boot"] is None
    assert c["targets"] == [{"name": "GE25H2", "verdict": "", "red": "", "hold": "", "hold_reason": "", "dest": "", "full": False}]
    assert c["policy"]["defer_days"] is None and c["policy"]["disabled"] is False
    assert agentlib.clean_feature_update("nonsense")["targets"] == []


def test_pro_24h2_past_its_end_is_amber():
    c = agentlib.feature_update_check(_fu(), PRO, DEC_2026, Ign())
    assert c["level"] == "warn" and c["detail"].startswith("Windows 11 Pro 24H2 stopped getting security updates on 13 Oct 2026: it needs the feature update")
    assert agentlib.feature_update_check(_fu(), PRO, DEC_2026, Ign(("update", "Feature update")))["level"] == "ok"


def test_enterprise_24h2_still_supported():
    c = agentlib.feature_update_check(_fu(edition="Enterprise"), ENT, DEC_2026, Ign())
    assert c["level"] == "ok" and "getting updates until 12 Oct 2027" in c["detail"]
    soon = time.mktime((2027, 9, 1, 12, 0, 0, 0, 0, 0))
    assert agentlib.feature_update_check(_fu(edition="Enterprise"), ENT, soon, Ign())["level"] == "warn"


def test_what_holds_it_back():
    fu = _fu(policy={"target": "24H2", "product": "Windows 11", "disabled": True, "paused_until": "2027-01-05T00:00:00Z", "wsus": "http://wsus.example.local:8530"},
             targets=[{"name": "GE25H2", "verdict": "Red", "red": "TPM UEFISecureBoot", "hold": "56318982", "hold_reason": "Display", "full": True}],
             free_gb=12.0, tpm="1.2", secure_boot=False)
    b = agentlib.feature_update_blockers(fu)
    assert "Group Policy turns feature updates off (DisableOSUpgrade)" in b
    assert "Group Policy keeps it on 24H2 (Select the target Feature Update version)" in b
    assert "updates are paused until 2027-01-05" in b
    assert "Microsoft safeguard hold 56318982 (Display) for GE25H2" in b
    assert any(x.startswith("GE25H2: this computer doesn't meet its requirements (TPM UEFISecureBoot), so Windows Update won't offer it") for x in b)
    assert "only 12 GB free (about 20 GB needed)" in b and "TPM 1.2 (Windows 11 needs 2.0)" in b and "Secure Boot is off" in b
    c = agentlib.feature_update_check(fu, PRO, DEC_2026, Ign())
    assert "(from WSUS)" in c["detail"] and "Holding it back:" in c["detail"]
    assert agentlib.feature_update_blockers(_fu()) == []


def test_edition_names():
    assert agentlib.fu_edition("Professional") == "Pro" and agentlib.fu_edition("Core") == "Home" and agentlib.fu_edition("Odd") == "Odd"


def test_no_version_no_check():
    assert agentlib.feature_update_check({"version": ""}, PRO, DEC_2026, Ign()) is None
    assert agentlib.feature_update_check(None, PRO, DEC_2026, Ign()) is None


def test_action():
    assert A.ACTIONS["fu_install"] == ("Start the feature update", ("idle", "now")) and A.ACTION_MIN["fu_install"] == "2.1.22"
    assert "fu_install" in A.OS_ACTIONS["windows"] and "fu_install" not in A.OS_ACTIONS["linux"] and "fu_install" in A.ONE_AT_A_TIME


def test_agent():
    assert "$AgentVersion = '2.1.40'" in AGENT and AGENT.isascii()
    assert "fu_install      = @('idle', 'now')" in AGENT and "'fu_install' { Invoke-ActFeatureUpdate $next }" in AGENT
    assert "Measure-Step 'featureupd'" in AGENT and "TargetVersionUpgradeExperienceIndicators" in AGENT
    act = re.search(r"^function Invoke-ActFeatureUpdate\b.*?^\}", AGENT, re.M | re.S).group(0)
    # blockers before anything runs; WSUS and Configuration Manager left to themselves
    assert act.index("Get-FuBlockers") < act.index("Microsoft.Update.Session") < act.index("Invoke-WebRequest")
    assert act.index("$R.policy.wsus") < act.index("Invoke-WebRequest") and act.index("$R.mecm") < act.index("Invoke-WebRequest")
    # the Installation Assistant only from Microsoft's fixed address, and only run when signed by Microsoft
    assert "$FuAssistantUrl = 'https://go.microsoft.com/fwlink/?linkid=2171764'" in AGENT
    assert act.index("Get-AuthenticodeSignature") < act.index("Start-Process")
    assert "$sig.Status -ne 'Valid'" in act and "O=Microsoft Corporation" in act
    assert "[int]$os.ProductType -ne 1" in AGENT   # PCs only


def test_page_and_vulns():
    assert 'html += sect("Feature update"' in PAGE and 'actBtn(null, "fu_install", "Start the feature update…")' in PAGE
    assert '"updates_security", "fu_install", "fu_iso", "fu_disc", "restart"' in PAGE
    assert "these fixes only come with the feature update" in MAIN
    assert '"featureupd", "agentupd")' in MAIN


def test_dialog_wording_is_its_own():
    """Owner, 28 Dec: the feature update's "when nobody's using it" said "Only when Edge isn't open"."""
    m = re.search(r"function actModes\(action\) \{.*?\n\}", PAGE, re.S).group(0)
    assert 'action === "fu_install" || action === "fu_iso" || action === "fu_disc" ? ["When nobody\'s using it", "Waits until nobody is signed in' in m
    assert 'action === "fu_install" || action === "fu_iso" || action === "fu_disc" ? ["Straight away", "Starts now. When it\'s ready, Windows restarts the computer by itself' in m


def test_unsupported_hardware_uses_the_enablement_package():
    """Owner, 28 Dec: Pro 24H2 on an E5-2690 v2 (CpuFms). Windows Update won't offer it; KB5054156 has no hardware check."""
    fu = _fu(targets=[{"name": n, "verdict": "Red", "red": "CpuFms", "hold": "None"} for n in ("GE24H2", "GE25H2", "GE26H2")])
    b = agentlib.feature_update_blockers(fu)
    assert not any("GE24H2" in x for x in b)                     # its own version isn't in the way
    assert len(b) == 1 and b[0].endswith("Start the feature update installs KB5054156 (the 25H2 enablement package), which doesn't check")
    assert "@{ kb = 'KB5121794'; to = '26H2'; ubr = 9546 }, @{ kb = 'KB5054156'; to = '25H2'; ubr = 5074 }" in AGENT
    # on 25H2, no package: the hardware still blocks
    b2 = agentlib.feature_update_blockers(_fu(version="25H2", targets=[{"name": "GE26H2", "red": "CpuFms"}]))
    assert b2 == ["GE26H2: this computer doesn't meet its requirements (CpuFms)"]


def test_enablement_install_is_checked():
    """Owner, 28 Dec: "KB5121794 (x64) wasn't found in the Microsoft Update Catalog". Microsoft doesn't list enablement
    packages there; they're on its delivery CDN at fixed addresses, whose names carry the file's SHA-1."""
    fn = re.search(r"^function Install-FuEnablement\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "catalog.update.microsoft.com" not in fn and "DownloadDialog" not in fn
    files = dict(re.findall(r"'(KB\d+-(?:x64|arm64))'\s*=\s*'([^']+)'", AGENT))
    assert set(files) == {"KB5121794-x64", "KB5121794-arm64", "KB5054156-x64", "KB5054156-arm64"}
    for k, url in files.items():
        assert url.startswith("https://catalog.sf.dl.delivery.mp.microsoft.com/filestreamingservice/files/")
        assert re.search(r"_[0-9a-f]{40}\.msu$", url) and k.split("-")[0].lower() in url.lower() and k.split("-")[1] in url
    assert fn.index("Get-FileHash -LiteralPath $msu -Algorithm SHA1") < fn.index("Get-AuthenticodeSignature") < fn.index("wusa.exe")
    assert "O=Microsoft Corporation" in fn and "'/quiet', '/norestart'" in fn and "3010 {" in fn
    act = re.search(r"^function Invoke-ActFeatureUpdate\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "Get-FuBlockers $R -HardwareOk:([bool]$ekb)" in act
    assert act.index("if ($unsupported -and $ekb)") < act.index("Microsoft.Update.Session")
    assert "MoSetup" not in act


def test_windows_10_and_repeated_reasons():
    """Owner, 28 Dec: Windows 10 Pro 22H2 listed six versions, each "(CpuFms Tpm)", then "no TPM" again."""
    fu = _fu(edition="Professional", version="22H2", build=19045, tpm="none",
             targets=[{"name": n, "red": "CpuFms Tpm", "hold": "None"} for n in ("CO21H2", "GE24H2", "NI22H2", "NI23H2")])
    c = agentlib.feature_update_check(fu, {"os": "Microsoft Windows 10 Pro (10.0.19045.6456)"}, DEC_2026, Ign())
    assert c["detail"] == ("Windows 10 Pro 22H2 stopped getting security updates on 14 Oct 2025: it needs the feature update to a newer "
                           "version. Holding it back: CO21H2, GE24H2, NI22H2, NI23H2: this computer doesn't meet their requirements (CpuFms Tpm).")
    assert "$R.build -ge 22000 -and -not (Test-FuNewer" in AGENT    # Windows 10 22H2 isn't Windows 11 22H2


def test_end_of_life_on_purpose_doesnt_alert():
    """Owner, 28 Dec: a Windows 10 PC excluded from vulnerability alerts as end of life still alerted here."""
    i = MAIN.index('        skip = self.vuln_skipped(h)\n')
    block = MAIN[i:i + 400]
    assert 'c.get("key") == "featureupd"' in block and "level=agentlib.OK" in block and "Not alerted: {skip}." in block


def test_26h2_package_when_the_prerequisite_is_in():
    """KB5121794 (26H2) from 24H2 or 25H2 needs the September 22, 2026 update (.9546) or later; else 24H2 gets KB5054156."""
    assert agentlib.FU_EKB == {"24H2": [("KB5121794", "26H2", 9546), ("KB5054156", "25H2", 5074)], "25H2": [("KB5121794", "26H2", 9546)]}
    assert agentlib.fu_ekb(_fu(version="24H2", ubr=9711)) == ("KB5121794", "26H2")
    assert agentlib.fu_ekb(_fu(version="24H2", ubr=6000)) == ("KB5054156", "25H2") and agentlib.fu_ekb(_fu(version="24H2", ubr=4000)) is None
    assert agentlib.fu_ekb(_fu(version="25H2", ubr=9974)) == ("KB5121794", "26H2") and agentlib.fu_ekb(_fu(version="25H2", ubr=9000)) is None
    assert agentlib.fu_ekb(_fu(version="22H2", ubr=9999)) is None
    fu = _fu(ubr=9711, targets=[{"name": "GE26H2", "red": "CpuFms"}])
    assert agentlib.feature_update_blockers(fu)[0].endswith("installs KB5121794 (the 26H2 enablement package), which doesn't check")
    assert "ubr = [int]$cv.UBR" in AGENT and "$ekb = Get-FuEkb $R" in AGENT


def test_agent_groups_reasons_too():
    """Owner, 28 Dec: on 21H2 the action's "Not started: ..." listed each version and was cut off."""
    fn = re.search(r"^function Get-FuBlockers\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "$hw[[string]$t.red]" in fn and "requirements ($k)" in fn


def test_upgrade_from_your_iso():
    """Owner, 28 Dec: a 21H2 PC on an unsupported CPU has no enablement package; "Opt 1 is good" (an ISO uploaded to
    Rollcall, MoSetup's AllowUpgradesWithUnsupportedTPMOrCPU, setup as an upgrade)."""
    assert A.ACTIONS["fu_iso"] == ("Upgrade Windows from your ISO", ("idle", "now")) and A.ACTION_MIN["fu_iso"] == "2.1.26"
    assert "fu_iso" in A.OS_ACTIONS["windows"] and "fu_iso" in A.ONE_AT_A_TIME
    sig = A.signed_text({"id": "0123456789abcdef", "action": "fu_iso", "mode": "now", "warn": 0, "expires": 1, "sha256": "A" * 64, "size": 5}, "dev").decode()
    assert sig.endswith("sha256=" + "A" * 64 + "\nsize=5\n")
    assert "if ([string]$A.action -eq 'fu_iso') { $t += \"sha256=$([string]$A.sha256)`nsize=$([long]$A.size)`n\" }" in AGENT
    fn = re.search(r"^function Invoke-ActFeatureIso\b.*?^\}", AGENT, re.M | re.S).group(0) + re.search(r"^function Invoke-FuSetup\b.*?^\}", AGENT, re.M | re.S).group(0)
    # the ISO checked before anything is changed; setup checked before it runs
    assert fn.index("Get-FileHash -LiteralPath $iso -Algorithm SHA256") < fn.index("AllowUpgradesWithUnsupportedTPMOrCPU") < fn.index("Start-Process")
    assert fn.index("Get-AuthenticodeSignature -LiteralPath $setup") < fn.index("Start-Process") and "O=Microsoft Corporation" in fn
    assert "'/auto', 'upgrade', '/quiet', '/eula', 'accept'" in fn and "HKLM:\\SYSTEM\\Setup\\MoSetup" in fn
    assert "fu_iso          = @('idle', 'now')" in AGENT and "'fu_iso' { Invoke-ActFeatureIso $next }" in AGENT
    # a large file: streamed, and carried on with Range
    pf = re.search(r"^function Save-PinnedFile\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "AddRange" in pf and "CopyTo($out" in pf and "MemoryStream" not in pf
    # Rollcall sends it only to an approved agent, over HTTPS, while that device has the upgrade on its way
    i = MAIN.index("    async def fu_iso_file(req):")
    route = MAIN[i:MAIN.index("    async def router_update(req):", i)]
    assert 'state != "approved"' in route and '_arrived_via(req) not in ("https", "own_cert")' in route and 'if a["action"] == "fu_iso"]' in route
    assert 'app.router.add_get("/agent/fu-iso", fu_iso_file)' in MAIN
    for r in ('add_get("/api/media", admin_only(media_list))', 'add_post("/api/media", admin_only(media_finish))',
              'add_delete("/api/media/{id}", admin_only(media_delete))', 'add_post("/api/media/uploads", admin_only(media_upload_start))',
              'add_delete("/api/media/uploads/{token}", admin_only(media_upload_discard))'):
        assert r in MAIN
    assert 'data[0x8001:0x8006] not in (b"CD001", b"BEA01")' in MAIN and "ISO_MAX = 12 * 1024 ** 3" in MAIN
    assert 'actBtn(null, "fu_iso", "Upgrade from the ISO…")' in PAGE and '"fu_install", "fu_iso", "fu_disc", "restart"' in PAGE


def test_fu_iso_needs_an_iso(tmp_path):
    import pytest
    acts = A.Actions(tmp_path / "actions.json")
    with pytest.raises(ValueError, match="Upload a Windows ISO first"):
        acts.add("pc01", "fu_iso", "now", 0, 24, "admin", app={"sha256": "nope", "size": 1}, save=False)
    a = acts.add("pc01", "fu_iso", "now", 0, 24, "admin", app={"app": "Win11_26H2.iso", "sha256": "B" * 64, "size": 7}, save=False)
    assert a["sha256"] == "B" * 64 and a["size"] == 7 and a["app"] == "Win11_26H2.iso"


def test_iso_must_keep_apps_and_files():
    """Owner, 28 Dec: "if the wrong language ISO is uploaded... ensure that the inplace upgrade does not remove any apps or
    files". /auto upgrade never falls back to a clean install; the ISO is checked first and setup's scan waited for."""
    fn = re.search(r"^function Invoke-ActFeatureIso\b.*?^\}", AGENT, re.M | re.S).group(0) + re.search(r"^function Invoke-FuSetup\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "'/auto', 'dataonly'" not in AGENT and "'/auto', 'clean'" not in AGENT
    i_fit, i_scan = fn.index("Test-FuIsoFits"), fn.index("'/compat', 'scanonly'")
    i_run = fn.index("'/compat', 'ignorewarning'")
    assert i_fit < i_scan < i_run and "-Wait -PassThru" in fn[i_scan - 200:i_scan + 60]
    assert "if ($code -ne 'C1900210')" in fn and "'C1900204' { \"setup can't keep apps and files with this ISO" in fn
    fits = re.search(r"^function Test-FuIsoFits\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "Nls\\Language' -ErrorAction Stop).InstallLanguage" in fits and "Available UI Languages" in fits
    assert "if (-not $read) { return '' }" in fits and "but not this PC's edition" in fits


def test_older_versions_arent_in_the_way():
    """Owner, 28 Dec: after KB5121794 took a PC to 26H2, Start the feature update said "GE24H2, GE25H2: this computer
    doesn't meet their requirements": Windows' old verdicts on versions now older than the one running."""
    fu = _fu(version="26H2", build=26300, ubr=9974, targets=[{"name": n, "red": "CpuFms"} for n in ("GE24H2", "GE25H2")])
    assert agentlib.feature_update_blockers(fu) == []
    assert agentlib.fu_newer("GE26H2", "25H2") and not agentlib.fu_newer("NI22H2", "24H2") and agentlib.fu_newer("odd", "24H2")
    act = re.search(r"^function Invoke-ActFeatureUpdate\b.*?^\}", AGENT, re.M | re.S).group(0)
    assert "is the newest version Windows knows of for this PC" in act and "Test-FuNewer $t.name $R.version" in AGENT


def test_upgrade_from_its_dvd_drive(tmp_path):
    """Owner, 28 Dec: "the ability to mount the ISO via the Virtual Optical drive and then have Rollcall look for that
    mounted ISO and run from there": the same checks and setup as the media library's ISO, from the disc."""
    import shutil
    import subprocess
    import actions as A
    import agents as G
    assert A.ACTIONS["fu_disc"] == ("Upgrade Windows from its DVD drive", ("idle", "now")) and "fu_disc" in A.ONE_AT_A_TIME
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.27"}, "fu_disc") == "its agent needs 2.1.28 or later for this"
    rep = G.clean_feature_update({"edition": "Professional", "version": "21H2", "disc": {"drive": "D:", "version": "10.0.26100.1"}})
    assert rep["disc"] == {"drive": "D:", "version": "10.0.26100.1"}
    assert G.clean_feature_update({"edition": "Professional", "disc": {"drive": "\\\\srv\\share", "version": "x"}})["disc"] is None
    ps_path = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"
    src = ps_path.read_text(encoding="utf-8")
    assert "    fu_disc         = @('idle', 'now')" in src and "'fu_disc' { Invoke-ActFeatureDisc $next }" in src
    assert "return Invoke-FuSetup $A $R \"$($letter):\" $release 'the ISO'" in src and "return Invoke-FuSetup $A $R $root {} \"the disc in $root\"" in src
    pw = shutil.which("pwsh")
    if not pw:
        return
    script = r"""
$ErrorActionPreference = 'Stop'
$ast = [Management.Automation.Language.Parser]::ParseFile('__AGENT__', [ref]$null, [ref]$null)
$f = $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Invoke-ActFeatureDisc' }, $true) | Select-Object -First 1
. ([scriptblock]::Create($f.Extent.Text))
function Get-FeatureUpdateReport { @{ free_gb = 80 } }
function Get-InUseSessions { 0 }
$script:disc = $null
function Find-FuDisc { $script:disc }
function Invoke-FuSetup($A, $R, $Root, $Release, $From) { @{ state = 'done'; detail = "setup from $From ($Root)" } }
$a = (Invoke-ActFeatureDisc @{ mode = 'now' }).detail
$script:disc = 'E:'
$b = (Invoke-ActFeatureDisc @{ mode = 'now' }).detail
@($a, $b) | ConvertTo-Json -Compress
""".replace("__AGENT__", str(ps_path))
    p = subprocess.run([pw, "-NoLogo", "-NoProfile", "-Command", script], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr[-1500:]
    a, b = json.loads(p.stdout.strip().splitlines()[-1])
    assert a.startswith("Not started: there's no Windows installation disc or ISO in its DVD drive") and b == "setup from the disc in E: (E:)"
