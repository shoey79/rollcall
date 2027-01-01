"""Updating an out-of-date app from Rollcall (1.135, owner 15 Dec: e.g. VLC).

Rollcall already knows each app's winget package and its newest version (wingetidx). For an update it reads that
version's installer manifest from Microsoft's winget-pkgs repository and gives the agent exactly one installer: its
https address, SHA-256, type and silent options, all inside the signed action, so the agent runs only that file.
winget itself isn't used: it isn't on Server 2019 and is awkward to run as SYSTEM.
"""
from __future__ import annotations

import re

try:
    import yaml
except ImportError:  # pragma: no cover - the add-on image installs py3-yaml
    yaml = None

RAW = "https://raw.githubusercontent.com/microsoft/winget-pkgs/master/manifests"
# Silent options for each installer type when the manifest doesn't give its own
SILENT = {"nullsoft": "/S", "inno": "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-", "burn": "/quiet /norestart",
          "msi": "", "wix": ""}
TYPES = ("msi", "wix", "nullsoft", "inno", "exe", "burn")
# Apps that may be updated this way unless Settings says otherwise: common ones without their own updater turned on
DEFAULT_ALLOW = ["VideoLAN.VLC", "7zip.7zip", "Notepad++.Notepad++", "Mozilla.Firefox", "Zoom.Zoom",
                 "Adobe.Acrobat.Reader.64-bit", "Oracle.JavaRuntimeEnvironment", "WinSCP.WinSCP", "PuTTY.PuTTY", "RARLab.WinRAR",
                 "Microsoft.VCRedist.2015+.x64", "Microsoft.VCRedist.2015+.x86"]
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{1,120}$")
_VER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,60}$")


KIND_NAMES = {"msix": "an MSIX package (installed per user)", "appx": "an MSIX package (installed per user)",
              "zip": "a zip file", "portable": "a portable program", "pwa": "a web app"}
LIST = "https://api.github.com/repos/microsoft/winget-pkgs/contents/manifests"
FALLBACK_TRIES = 5          # older versions tried when the newest has nothing the agent can run
_versions_cache: dict = {}  # package id -> (time, [versions]): GitHub allows 60 unsigned lookups an hour


class NoInstaller(ValueError):
    """A version whose installers are all of kinds the agent doesn't run (PowerShell 7.7 is MSIX only)."""


def _folder(package_id: str) -> str:
    if not _ID.match(package_id or ""):
        raise ValueError("Not a package Rollcall can look up")
    return f"{package_id[0].lower()}/{'/'.join(package_id.split('.'))}"


def manifest_url(package_id: str, version: str) -> str:
    if not _ID.match(package_id or "") or not _VER.match(version or ""):
        raise ValueError("Not a package Rollcall can look up")
    return f"{RAW}/{_folder(package_id)}/{version}/{package_id}.installer.yaml"


def choose(text: str, arch: str = "x64", package_id: str = "") -> dict:
    """The installer to run, from the manifest's text: {url, sha256, itype, args, proc}, or ValueError why not."""
    if yaml is None:
        raise ValueError("Rollcall can't read winget manifests here")
    m = yaml.safe_load(text)
    if not isinstance(m, dict) or not isinstance(m.get("Installers"), list):
        raise ValueError("Its manifest lists no installers")
    top_type = str(m.get("InstallerType") or "").lower()
    top_sw = m.get("InstallerSwitches") or {}
    top_scope = str(m.get("Scope") or "").lower()

    arch = arch if arch in ("x64", "x86") else "x64"
    # A package made for one kind (Microsoft.VCRedist.2013.x64) is that kind, wherever its copy is listed in Windows
    # (owner, 26 Dec: Microsoft's own x64 runtimes list themselves among the 32-bit programs)
    pid = str(package_id or m.get("PackageIdentifier") or "").lower()
    if pid.endswith((".x64", "-x64", ".amd64")):
        arch = "x64"
    elif pid.endswith((".x86", "-x86")):
        arch = "x86"
    # The installed copy's own architecture, or neutral (1.142, owner 24 Dec: VLC's 64-bit installer went in beside the
    # 32-bit copy it was meant to update, leaving two). Never the other one: that adds a second copy. One exception
    # (owner, 26 Dec: VSTOR): a 64-bit copy, and the maker's only installer is 32-bit. A 32-bit installer can't make a
    # 64-bit program unless it's a bootstrapper that installs both (as VSTOR's is), so it's the one that put it there.
    # A lone 64-bit installer is never run for a 32-bit copy: that's the VLC case.
    kinds = {str(i.get("Architecture") or "").lower() for i in m["Installers"] if isinstance(i, dict)} - {"neutral", ""}
    fits = (arch, "neutral") + (("x86",) if arch == "x64" and kinds == {"x86"} else ())

    def into_x86(i):
        # Another exception (owner, 1 Jan: Epic Games Launcher): a 32-bit copy, and the maker's only installer is
        # labelled 64-bit but is an MSI that says it installs into Program Files (x86). That's where the 32-bit copy
        # is, and an MSI upgrades its own product in place, so it's the one that put it there, not a second copy.
        t = str(i.get("InstallerType") or top_type).lower()
        loc = " ".join(str(((x.get("InstallationMetadata") or {}) if isinstance(x, dict) else {}).get("DefaultInstallLocation") or "")
                       for x in (m, i)).lower().replace(" ", "")
        return arch == "x86" and t in ("msi", "wix") and ("programfiles(x86)" in loc)

    def score(i):
        a = str(i.get("Architecture") or "").lower()
        scope = str(i.get("Scope") or top_scope).lower()
        return (scope == "user", {arch: 0, "neutral": 1}.get(a, 9))
    usable, other = [], False
    for i in m["Installers"]:
        if not isinstance(i, dict):
            continue
        t = str(i.get("InstallerType") or top_type).lower()
        url = str(i.get("InstallerUrl") or "")
        if t not in TYPES or not url.startswith("https://") or not re.fullmatch(r"[0-9A-Fa-f]{64}", str(i.get("InstallerSha256") or "")):
            continue
        if str(i.get("Architecture") or "").lower() not in fits and not into_x86(i):
            other = True
            continue
        usable.append(i)
    if not usable and other:
        raise ValueError(f"It has no {'32-bit' if arch == 'x86' else '64-bit'} installer, the kind installed here, so updating would add a second copy")
    if not usable:
        kinds = sorted({str(i.get("InstallerType") or top_type).lower() for i in m["Installers"] if isinstance(i, dict)} - set(TYPES) - {""})
        raise NoInstaller(f"It only comes as {' or '.join(KIND_NAMES.get(k, k) for k in kinds) or 'an installer'}, which the agent "
                          "doesn't run (only msi, exe, Inno, NSIS and WiX installers)")
    i = sorted(usable, key=score)[0]
    if str(i.get("Scope") or top_scope).lower() == "user":
        raise ValueError("It only installs per user, so it can't be updated for everyone")
    t = str(i.get("InstallerType") or top_type).lower()
    sw = i.get("InstallerSwitches") or top_sw or {}
    args = str(sw.get("Silent") or SILENT.get(t, "")).strip()
    if t == "exe" and not args:
        raise ValueError("Its installer has no silent option listed")
    if not re.fullmatch(r"[A-Za-z0-9 /\-_=:.]*", args):
        raise ValueError("Its silent options have characters the agent won't run")
    cmds = m.get("Commands") or []
    proc = str(cmds[0]) if cmds and re.fullmatch(r"[A-Za-z0-9._-]{1,60}", str(cmds[0])) else ""
    return {"url": str(i["InstallerUrl"]), "sha256": str(i["InstallerSha256"]).upper(), "itype": t, "args": args, "proc": proc}


def newer_copy(apps: list, i: int, to: str) -> str:
    """Another copy of apps[i] already on version `to` or later in the other architecture: "64-bit" or "32-bit", else
    "" (owner, 24 Dec: VLC 3.0.24 64-bit beside 3.0.23 32-bit). Updating the old copy would leave two; removing it is
    the fix."""
    from actions import _ver
    me = apps[i] if 0 <= i < len(apps) else {}
    name, arch = str(me.get("name") or "").casefold(), str(me.get("arch") or "")
    for j, a in enumerate(apps):
        if j != i and str(a.get("name") or "").casefold() == name and str(a.get("arch") or "") not in ("", arch) \
                and a.get("scope") != "user" and _ver(a.get("version")) >= _ver(to):
            return "32-bit" if a.get("arch") == "x86" else "64-bit"
    # A newer patch of the same thing beside it, same architecture (owner, 1 Jan: .NET Runtime 8.0.21 beside 8.0.34,
    # each named with its version). Programs use the newest patch of that major.minor, so this copy can go: its
    # version, e.g. "8.0.34". A different major or minor (.NET 6 and 8, Python 3.11 and 3.12) is a copy of its own.
    fam, mm = _family(me.get("name")), _minor(me.get("version"))
    if not fam or not mm:
        return ""
    for j, a in enumerate(apps):
        if j != i and _family(a.get("name")) == fam and str(a.get("arch") or "") == arch and a.get("scope") != "user" \
                and _minor(a.get("version")) == mm and _ver(a.get("version")) > _ver(me.get("version")) \
                and _ver(a.get("version")) >= _ver(to) and str(a.get("publisher") or "").casefold() == str(me.get("publisher") or "").casefold():
            return str(a.get("version"))[:30]
    return ""


def _family(name) -> str:
    """A program's name without its version numbers: 'Microsoft .NET Runtime - 8.0.21 (x64)' -> 'microsoft .net runtime - # (x64)'."""
    return re.sub(r"\d+(?:\.\d+)+", "#", str(name or "")).casefold().strip()


def _minor(v) -> str:
    m = re.match(r"\s*(\d+)\.(\d+)", str(v or ""))
    return f"{m.group(1)}.{m.group(2)}" if m else ""


async def resolve(session, package_id: str, version: str, arch: str = "x64") -> dict:
    """Fetches the manifest and chooses its installer (session: an aiohttp ClientSession)."""
    url = manifest_url(package_id, version)
    async with session.get(url, timeout=20) as r:
        if r.status != 200:
            raise ValueError(f"No winget manifest for {package_id} {version} ({r.status})")
        text = await r.text()
    return {"app": package_id, "version": version, "arch": arch if arch in ("x64", "x86") else "x64", **choose(text, arch, package_id)}


# Installing an app from Rollcall (1.143, owner 25 Dec: "safe applications... browsers, players (VLC etc), compression
# tools, password management tools and anything else useful"). Only these, by their winget package: each checked to
# have a silent installer for the whole computer (a per-user installer run by the agent would install for SYSTEM).
# (package id, name shown, group, the start of its name in Apps & features, to show it's installed)
CATALOG = [
    ("Google.Chrome", "Google Chrome", "Browsers", "Google Chrome"),
    ("Mozilla.Firefox", "Mozilla Firefox", "Browsers", "Mozilla Firefox"),
    ("VideoLAN.VLC", "VLC media player", "Media", "VLC media player"),
    ("Audacity.Audacity", "Audacity", "Media", "Audacity"),
    ("HandBrake.HandBrake", "HandBrake", "Media", "HandBrake"),
    ("OBSProject.OBSStudio", "OBS Studio", "Media", "OBS Studio"),
    ("7zip.7zip", "7-Zip", "Compression", "7-Zip"),
    ("Giorgiotani.Peazip", "PeaZip", "Compression", "PeaZip"),
    ("KeePassXCTeam.KeePassXC", "KeePassXC", "Passwords", "KeePassXC"),
    ("DominikReichl.KeePass", "KeePass", "Passwords", "KeePass Password Safe"),
    ("Bitwarden.Bitwarden", "Bitwarden", "Passwords", "Bitwarden"),
    ("Adobe.Acrobat.Reader.64-bit", "Adobe Acrobat Reader", "Documents and PDF", "Adobe Acrobat"),
    ("SumatraPDF.SumatraPDF", "SumatraPDF", "Documents and PDF", "SumatraPDF"),
    ("TheDocumentFoundation.LibreOffice", "LibreOffice", "Documents and PDF", "LibreOffice"),
    ("Notepad++.Notepad++", "Notepad++", "Documents and PDF", "Notepad++"),
    ("Mozilla.Thunderbird", "Mozilla Thunderbird", "Email and meetings", "Mozilla Thunderbird"),
    ("Zoom.Zoom", "Zoom Workplace", "Email and meetings", "Zoom"),
    ("GIMP.GIMP", "GIMP", "Graphics", "GIMP"),
    ("Inkscape.Inkscape", "Inkscape", "Graphics", "Inkscape"),
    ("Greenshot.Greenshot", "Greenshot", "Graphics", "Greenshot"),
    ("TeamViewer.TeamViewer", "TeamViewer", "Remote support", "TeamViewer"),
    ("PuTTY.PuTTY", "PuTTY", "Remote support", "PuTTY"),
    ("WinSCP.WinSCP", "WinSCP", "Remote support", "WinSCP"),
    ("voidtools.Everything", "Everything (file search)", "Utilities", "Everything"),
    ("AntibodySoftware.WizTree", "WizTree (disk space)", "Utilities", "WizTree"),
    ("CPUID.CPU-Z", "CPU-Z", "Utilities", "CPUID CPU-Z"),
    ("Microsoft.PowerToys", "Microsoft PowerToys", "Utilities", "PowerToys"),
    ("WinMerge.WinMerge", "WinMerge", "Utilities", "WinMerge"),
    ("Microsoft.VisualStudioCode", "Visual Studio Code", "Development", "Microsoft Visual Studio Code"),
    ("Git.Git", "Git", "Development", "Git"),
    ("Python.Python.3.12", "Python 3.12", "Development", "Python 3.12"),
    ("Microsoft.DotNet.DesktopRuntime.8", ".NET 8 Desktop Runtime", "Runtimes", "Microsoft Windows Desktop Runtime - 8"),
    # (owner, 26 Dec) Microsoft renamed them "v14" in 2025: either name, and each kind only its own
    ("Microsoft.VCRedist.2015+.x64", "Visual C++ Redistributable (x64)", "Runtimes", "Microsoft Visual C++ 2015-*(x64)*|Microsoft Visual C++ v14 Redistributable (x64)"),
    ("Microsoft.VCRedist.2015+.x86", "Visual C++ Redistributable (x86)", "Runtimes", "Microsoft Visual C++ 2015-*(x86)*|Microsoft Visual C++ v14 Redistributable (x86)"),
    ("Oracle.JavaRuntimeEnvironment", "Java 8 Runtime", "Runtimes", "Java 8"),
]
CATALOG_IDS = {c[0].casefold(): c for c in CATALOG}


def catalog_entry(package_id: str):
    return CATALOG_IDS.get(str(package_id or "").casefold())


def installed_as(apps: list, entry) -> str:
    """The version installed of a catalogue app ("" if it isn't), from the device's software list."""
    pats = [re.compile(re.escape(p.strip()).replace(r"\*", ".*"), re.I) for p in entry[3].split("|") if p.strip()]   # name starts so; * is anything
    for a in apps or []:
        if any(rx.match(str(a.get("name") or "")) for rx in pats) and a.get("scope") != "user":
            return str(a.get("version") or "?")
    return ""


async def versions(session, package_id: str) -> list[str]:
    """The versions winget-pkgs has for a package (its folder's names), newest first; kept 6 hours."""
    import time
    from wingetidx import version_lt
    k = package_id.casefold()
    hit = _versions_cache.get(k)
    if hit and time.time() - hit[0] < 6 * 3600:
        return hit[1]
    async with session.get(f"{LIST}/{_folder(package_id)}", timeout=20, headers={"Accept": "application/vnd.github+json"}) as r:
        if r.status != 200:
            raise ValueError(f"Couldn't list its other versions ({r.status})")
        items = await r.json(content_type=None)
    names = [str(i.get("name") or "") for i in items if isinstance(i, dict) and i.get("type") == "dir"] if isinstance(items, list) else []
    names = [n for n in names if _VER.match(n) and re.match(r"\d", n)][:500]
    from functools import cmp_to_key
    names.sort(key=cmp_to_key(lambda a, b: -1 if version_lt(b, a) else 1 if version_lt(a, b) else 0))
    _versions_cache[k] = (time.time(), names)
    return names


def _major(v: str) -> str:
    return re.split(r"[.\-+_]", v, maxsplit=1)[0]


async def resolve_usable(session, package_id: str, version: str, arch: str = "x64", have: str = "", install: bool = False) -> dict:
    """resolve() (resolve_install() for a new install), or, when that version only comes in a form the agent doesn't
    run (owner, 28 Dec: PowerShell 7.7 is MSIX only; 7.6, its LTS, still has an MSI), the newest older version with the
    same major number that has one. have: the version installed; it must be older than the one chosen."""
    from wingetidx import version_lt
    go = (lambda v: resolve_install(session, package_id, v)) if install else (lambda v: resolve(session, package_id, v, arch))
    try:
        return await go(version)
    except NoInstaller as err:
        why = str(err)
    tried = 0
    for v in await versions(session, package_id):
        if not version_lt(v, version) or _major(v) != _major(version):
            continue
        if have and not version_lt(have, v):
            break   # nothing newer than what's there has an installer it can run
        tried += 1
        try:
            got = await go(v)
        except NoInstaller:
            if tried >= FALLBACK_TRIES:
                break
            continue
        return {**got, "newest": version}
    why = f"{version}{why[2:]}" if why.startswith("It ") else why   # "7.7.1 only comes as an MSIX package ..."
    if have:
        raise NoInstaller(f"{why}. {have}, already installed, is the newest it can install")
    raise NoInstaller(f"{why}. No earlier {_major(version)}.x version has one it can run either")


async def resolve_install(session, package_id: str, version: str) -> dict:
    """The installer for a new install: 64-bit where there is one, else 32-bit (nothing's there to clash with)."""
    try:
        return await resolve(session, package_id, version, "x64")
    except NoInstaller:
        raise
    except ValueError as err:
        if "64-bit" not in str(err):
            raise
        return await resolve(session, package_id, version, "x86")
