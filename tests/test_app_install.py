"""Installing an app from Rollcall's own list (owner, 25 Dec: "safe applications... browsers, players (VLC etc),
compression tools, password management tools and anything else useful"). Names and versions are made up.

Run from the repository root:  python3 -m pytest tests/test_app_install.py
"""
import asyncio
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import appupdate as U  # noqa: E402

AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def test_the_list():
    ids = [c[0] for c in U.CATALOG]
    assert len(ids) == len(set(i.casefold() for i in ids))
    groups = {c[2] for c in U.CATALOG}
    assert {"Browsers", "Media", "Compression", "Passwords"} <= groups
    for want in ("Google.Chrome", "Mozilla.Firefox", "VideoLAN.VLC", "7zip.7zip", "KeePassXCTeam.KeePassXC", "Bitwarden.Bitwarden"):
        assert U.catalog_entry(want.lower())
    assert U.catalog_entry("Spotify.Spotify") is None   # per-user only: the agent would install it for SYSTEM
    for c in U.CATALOG:
        U.manifest_url(c[0], "1.0")   # every id is one Rollcall can look up


def test_installed_and_32_bit_fallback(monkeypatch):
    apps = [{"name": "VLC media player", "version": "3.0.21", "scope": "machine"}, {"name": "KeePassXC", "version": "2.7.9", "scope": "user"}]
    assert U.installed_as(apps, U.catalog_entry("VideoLAN.VLC")) == "3.0.21"
    assert U.installed_as(apps, U.catalog_entry("KeePassXCTeam.KeePassXC")) == ""   # one user's copy isn't everyone's

    async def fake(session, pid, version, arch="x64"):
        if arch == "x64":
            raise ValueError("It has no 64-bit installer, the kind installed here, so updating would add a second copy")
        return {"app": pid, "version": version, "arch": arch}
    monkeypatch.setattr(U, "resolve", fake)
    assert asyncio.run(U.resolve_install(None, "WinSCP.WinSCP", "6.3.6"))["arch"] == "x86"   # nothing there to clash with

    async def bad(session, pid, version, arch="x64"):
        raise ValueError("It only installs per user, so it can't be updated for everyone")
    monkeypatch.setattr(U, "resolve", bad)
    with pytest.raises(ValueError, match="per user"):
        asyncio.run(U.resolve_install(None, "X.Y", "1"))


def test_signed_like_an_update_and_run_by_the_same_code(tmp_path):
    assert A.ACTIONS["app_install"] == ("Install an app", ("now",)) and A.ACTION_MIN["app_install"] == "2.1.12"
    assert "app_install" in A.SOFTWARE_ONLY and "app_install" in A.ONE_AT_A_TIME and "app_install" in A.OS_ACTIONS["windows"]
    acts = A.Actions(tmp_path / "a.json")
    spec = {"app": "VideoLAN.VLC", "version": "3.0.21", "url": "https://get.videolan.org/vlc/3.0.21/win64/vlc-3.0.21-win64.exe",
            "sha256": "A" * 64, "itype": "nullsoft", "args": "/S", "proc": "vlc"}
    a = acts.add("pc01", "app_install", "now", 0, 24, "admin", app=spec)
    t = A.signed_text(a, "0123456789abcdef").decode()
    assert "action=app_install\n" in t and "url=https://get.videolan.org/vlc/3.0.21/win64/vlc-3.0.21-win64.exe\n" in t and "sha256=" + "A" * 64 in t
    with pytest.raises(ValueError, match="already on its way"):
        acts.add("pc01", "app_install", "now", 0, 24, "admin", app=spec)
    assert "if ([string]$A.action -eq 'app_update' -or [string]$A.action -eq 'app_install' -or [string]$A.action -eq 'pkg_install') {" in AGENT
    assert "'app_install' { Invoke-ActAppUpdate $next }" in AGENT and "app_install     = @('now')" in AGENT


def test_server_and_page():
    src = (APP / "main.py").read_text(encoding="utf-8")
    assert 'entry = appupdate.catalog_entry(str(body.get("app") or ""))' in src and "appupdate.resolve_usable(session, entry[0], latest, install=True)" in src
    assert 'app.router.add_get("/api/hosts/{key}/app-catalog", admin_only(host_app_catalog))' in src
    assert 'if a["action"] in actlib.INSTALLS else {}' in src and 'INSTALLS = ("app_update", "app_install", "pkg_install")' in (APP / "actions.py").read_text()
    assert "data-appinstopen" in PAGE and 'action: "app_install", app: b.dataset.appinst' in PAGE


def test_vc_runtimes_both_names_and_on_the_list():
    """Owner, 26 Dec: the VC++ runtimes, under Microsoft's new "v14" names, can be updated."""
    import appupdate as A
    apps = [{"name": "Microsoft Visual C++ v14 Redistributable (x64) - 14.50.35719", "version": "14.50.35719.0"},
            {"name": "Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.38.33135", "version": "14.38.33135.0"}]
    assert A.installed_as(apps, A.CATALOG_IDS["microsoft.vcredist.2015+.x64"]) == "14.50.35719.0"
    assert A.installed_as(apps, A.CATALOG_IDS["microsoft.vcredist.2015+.x86"]) == "14.38.33135.0"
    assert A.installed_as(apps[:1], A.CATALOG_IDS["microsoft.vcredist.2015+.x86"]) == ""   # each kind only its own
    assert {"Microsoft.VCRedist.2015+.x64", "Microsoft.VCRedist.2015+.x86"} <= set(A.DEFAULT_ALLOW)


def test_apps_found_on_devices_to_tick(tmp_path, monkeypatch):
    """Owner, 26 Dec: "enable updates for software found on devices if they exist in Winget, maybe tick box options"."""
    import types
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [])
    pk = {"vlc": ("VideoLAN.VLC", "VLC media player", "3.0.21", "", ""), "7z": ("7zip.7zip", "7-Zip", "24.08", "", "24.08")}
    m.winget = types.SimpleNamespace(match=lambda a: pk.get(a.get("k")))
    m.agents = types.SimpleNamespace(agents={"a1": {"os_family": "windows"}, "a2": {"os_family": "windows"}, "l1": {"os_family": "linux"}})
    sw = {"a1": [{"k": "vlc", "version": "3.0.20"}, {"k": "7z", "version": "24.08"}, {"k": "vlc", "version": "3.0.20", "scope": "user"}],
          "a2": [{"k": "vlc", "version": "3.0.21"}, {"k": "none"}], "l1": [{"k": "vlc", "version": "1"}]}
    m.software = lambda aid: {"apps": sw.get(aid, []), "hash": aid}
    got = m.winget_found()
    assert got == [{"id": "VideoLAN.VLC", "name": "VLC media player", "devices": 2, "behind": 1, "latest": "3.0.21"},
                   {"id": "7zip.7zip", "name": "7-Zip", "devices": 1, "behind": 0, "latest": "24.08"}]
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert "function appPickField(v, id, dis)" in page and 'f.key === "app_update_allow" && wrap.querySelector(".st-apppick") ? appPickValue(wrap)' in page
    assert '"winget_found": await asyncio.to_thread(monitor.winget_found)' in (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")


def test_one_kind_packages_and_split_packages():
    """Owner, 26 Dec: "Can't update Microsoft.VSTOR: It has no 64-bit installer" and "Can't update
    Microsoft.VCRedist.2013.x64: It has no 32-bit installer": Microsoft lists its own x64 runtimes among the 32-bit
    programs, and VSTOR's one installer (marked 32-bit) installs the 64-bit runtime."""
    import appupdate as A
    sha = "A" * 64

    def man(pid, *archs):
        return f"PackageIdentifier: {pid}\nInstallerType: exe\nScope: machine\nInstallerSwitches:\n  Silent: /q /norestart\nInstallers:\n" + "".join(
            f"- Architecture: {a}\n  InstallerUrl: https://dl.example/{a}.exe\n  InstallerSha256: {sha}\n" for a in archs)
    assert A.choose(man("Microsoft.VSTOR", "x86"), "x64")["url"].endswith("/x86.exe")                 # the only one there is
    assert A.choose(man("Microsoft.VCRedist.2013.x64", "x64"), "x86")["url"].endswith("/x64.exe")     # the package's kind
    assert A.choose(man("VideoLAN.VLC", "x64", "x86"), "x86")["url"].endswith("/x86.exe")             # both: the copy's own
    with pytest.raises(ValueError, match="second copy"):
        A.choose(man("VideoLAN.VLC", "x64", "arm64"), "x86")                                         # never the other kind
