"""Updating an out-of-date app from Rollcall (1.135, owner 15 Dec: e.g. VLC)."""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import actions as A  # noqa: E402
import appupdate as U  # noqa: E402

VLC = """PackageIdentifier: VideoLAN.VLC
PackageVersion: 3.0.21
Scope: machine
InstallerSwitches:
  Silent: /S
Commands:
- vlc
Installers:
- Architecture: x64
  InstallerType: nullsoft
  InstallerUrl: https://download.example.org/vlc-3.0.21-win64.exe
  InstallerSha256: 9742689A50E96DDC04D80CEFF046B28DA2BEEFD617BE18166F8C5E715EC60C59
- Architecture: x86
  InstallerType: nullsoft
  InstallerUrl: https://download.example.org/vlc-3.0.21-win32.exe
  InstallerSha256: 4BD03202B6633F9611B3FC8757880A9B2B38C7C0C40ED6BCBEFEC71C0099D493
"""


def test_choose_the_installer():
    pytest.importorskip("yaml")
    got = U.choose(VLC)
    assert got == {"url": "https://download.example.org/vlc-3.0.21-win64.exe", "sha256": "9742689A50E96DDC04D80CEFF046B28DA2BEEFD617BE18166F8C5E715EC60C59",
                   "itype": "nullsoft", "args": "/S", "proc": "vlc"}
    assert U.manifest_url("VideoLAN.VLC", "3.0.21").endswith("/manifests/v/VideoLAN/VLC/3.0.21/VideoLAN.VLC.installer.yaml")
    with pytest.raises(ValueError):
        U.manifest_url("../etc", "1")
    with pytest.raises(ValueError, match="per user"):
        U.choose(VLC.replace("Scope: machine", "Scope: user"))
    with pytest.raises(ValueError):
        U.choose(VLC.replace("https://download", "http://download"))
    with pytest.raises(ValueError, match="silent"):
        U.choose(VLC.replace("nullsoft", "exe").replace("  Silent: /S\n", "  Custom: x\n"))
    with pytest.raises(ValueError, match="characters"):
        U.choose(VLC.replace("Silent: /S", "Silent: /S & calc"))


def test_signed_text_names_the_file(tmp_path):
    acts = A.Actions(tmp_path / "a.json")
    with pytest.raises(ValueError):
        acts.add("pc01", "app_update", "now", 0, 24, "admin")                                 # no app
    app = {"app": "VideoLAN.VLC", "version": "3.0.21", "url": "https://x.example/v.exe", "sha256": "A" * 64, "itype": "nullsoft",
           "args": "/S", "proc": "vlc"}
    a = acts.add("pc01", "app_update", "idle", 0, 24, "admin", app=app)
    t = A.signed_text(a, "0123456789abcdef").decode()
    assert "url=https://x.example/v.exe\nsha256=" + "A" * 64 in t and t.endswith("proc=vlc\n")
    b = acts.add("pc01", "app_update", "idle", 0, 24, "admin", app={**app, "app": "7zip.7zip"})   # another app: fine
    assert b["app"] == "7zip.7zip"
    with pytest.raises(ValueError, match="already"):
        acts.add("pc01", "app_update", "idle", 0, 24, "admin", app=app)
    assert "2.0.0" in A.why_not({"os_family": "windows", "agent_version": "1.0.98"}, "app_update")
    assert A.why_not({"os_family": "windows", "agent_version": "2.0.0"}, "app_update") == ""


def test_agent_side():
    ps = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    assert "app_update      = @('idle', 'warn', 'now')" in ps and "function Invoke-ActAppUpdate" in ps
    assert '"app=$([string]$A.app)`nversion=$([string]$A.version)`nurl=$([string]$A.url)`nsha256=$([string]$A.sha256)`nitype=$([string]$A.itype)`nargs=$([string]$A.args)`nproc=$([string]$A.proc)`n"' in ps
    assert "Get-FileHash -LiteralPath $file -Algorithm SHA256" in ps


def test_agent_signs_the_same_text_as_rollcall():
    """Field for field, what the agent checks is what Rollcall signed."""
    ps = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    line = ps[ps.index("$t += \"app="):].split("\n", 1)[0]
    import re
    assert re.findall(r"`n([a-z0-9]+)=|\"([a-z0-9]+)=", line) and [a or b for a, b in re.findall(r"`n([a-z0-9]+)=|\"([a-z0-9]+)=", line)] == list(A.APP_FIELDS)


def test_downloads_go_into_the_agents_own_folder():
    """Review S2 (23 Dec): the download went to the shared Windows Temp folder under a predictable name, was checked,
    then run as SYSTEM: any user could swap it in between, or put a DLL beside it. Now a new folder of its own inside
    the agent's folder (SYSTEM and Administrators only), removed afterwards; likewise diskpart, omreport and the tray
    build (S5)."""
    ps = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    body = ps[ps.index("function Invoke-ActAppUpdate"):ps.index("# Turning on a fix that needs a setting")]
    assert "$tmpDir = New-AgentTempDir" in body and "$file = Join-Path $tmpDir" in body and "finally { Remove-TreeSafe $tmpDir }" in body
    assert "env:TEMP" not in ps and "GetTempFileName" not in ps
    assert "$cp.TempFiles = New-Object System.CodeDom.Compiler.TempFileCollection($buildDir, $false)" in ps
    nt = ps[ps.index("function New-AgentTempDir"):ps.index("function Invoke-ActAppUpdate")]
    assert "Join-Path $DataPath 'tmp'" in nt


def test_the_installed_copys_own_architecture():
    """Owner, 24 Dec: updating 32-bit VLC put the 64-bit one in beside it, leaving two copies."""
    pytest.importorskip("yaml")
    assert U.choose(VLC, "x86")["url"].endswith("win32.exe")
    assert U.choose(VLC, "x64")["url"].endswith("win64.exe")
    only64 = VLC[:VLC.index("- Architecture: x86")]
    with pytest.raises(ValueError, match="no 32-bit installer"):
        U.choose(only64, "x86")
    neutral = only64.replace("Architecture: x64", "Architecture: neutral")
    assert U.choose(neutral, "x86")["url"].endswith("win64.exe")   # neutral fits either


def test_a_newer_copy_in_the_other_architecture():
    apps = [{"name": "VLC media player", "version": "3.0.23", "arch": "x86", "scope": "machine"},
            {"name": "VLC media player", "version": "3.0.24", "arch": "x64", "scope": "machine"},
            {"name": "7-Zip", "version": "24.08", "arch": "x64", "scope": "machine"}]
    assert U.newer_copy(apps, 0, "3.0.24") == "64-bit"
    assert U.newer_copy(apps, 0, "3.0.25") == ""      # both behind: an ordinary update
    assert U.newer_copy(apps, 2, "24.09") == ""


def test_the_device_page_sends_the_copys_architecture():
    page = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    main = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'data-apparch="${a.arch === "x86" ? "x86" : "x64"}"' in page and 'arch: b.dataset.apparch || "x64"' in page
    assert "copy of ${esc(a.newer)} is also installed: remove this one" in page
    assert "app = await appupdate.resolve_usable(session, pkg, latest, arch, str(body.get(\"have\") or \"\")[:60])" in main


def test_mecm_cycles_on_check_and_install():
    """Owner, 24 Dec: Check for updates / Install also run the Configuration Manager client's cycles."""
    ps = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    for sid in ("021", "022", "121", "113", "108", "001", "002"):
        assert "{00000000-0000-0000-0000-000000000%s}" % sid in ps
    scan = ps[ps.index("function Invoke-ActUpdatesScan"):ps.index("function Invoke-ActUpdatesInstall")]
    inst = ps[ps.index("function Invoke-ActUpdatesInstall"):ps.index("function Invoke-ActRestart")]
    assert "Invoke-MecmCycles @('policy', 'evaluate') $A" in scan and "Invoke-MecmCycles @('inventory')" in scan
    assert inst.index("Invoke-MecmCycles @('policy', 'evaluate') $A") < inst.index("InstallUpdates")
    assert "Invoke-MecmCycles @('evaluate', 'inventory')" in inst


def test_a_newer_patch_of_the_same_thing_beside_it():
    """.NET Runtime 8.0.21 beside 8.0.34 (owner, 1 Jan): the older patch can go; other major/minor versions are their own."""
    pub = "Microsoft Corporation"
    net = lambda v, arch="x86": {"name": f"Microsoft .NET Runtime - {v} (x64)", "version": v + ".35325", "arch": arch, "publisher": pub}
    apps = [net("8.0.21"), net("8.0.34")]
    assert U.newer_copy(apps, 0, "8.0.34") == "8.0.34.35325"
    assert U.newer_copy(apps, 1, "8.0.35") == ""                          # the newest one updates as usual
    assert U.newer_copy([net("6.0.36"), net("8.0.34")], 0, "6.0.36") == ""  # .NET 6 and 8 are separate
    assert U.newer_copy([net("8.0.21"), net("8.0.30")], 0, "8.0.34") == ""  # both behind: an ordinary update
    assert U.newer_copy([net("8.0.21"), {**net("8.0.34"), "publisher": "Someone else"}], 0, "8.0.34") == ""
