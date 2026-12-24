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
