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
                 "Adobe.Acrobat.Reader.64-bit", "Oracle.JavaRuntimeEnvironment", "WinSCP.WinSCP", "PuTTY.PuTTY"]
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{1,120}$")
_VER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,60}$")


def manifest_url(package_id: str, version: str) -> str:
    if not _ID.match(package_id or "") or not _VER.match(version or ""):
        raise ValueError("Not a package Rollcall can look up")
    parts = package_id.split(".")
    return f"{RAW}/{package_id[0].lower()}/{'/'.join(parts)}/{version}/{package_id}.installer.yaml"


def choose(text: str, arch: str = "x64") -> dict:
    """The installer to run, from the manifest's text: {url, sha256, itype, args, proc}, or ValueError why not."""
    if yaml is None:
        raise ValueError("Rollcall can't read winget manifests here")
    m = yaml.safe_load(text)
    if not isinstance(m, dict) or not isinstance(m.get("Installers"), list):
        raise ValueError("Its manifest lists no installers")
    top_type = str(m.get("InstallerType") or "").lower()
    top_sw = m.get("InstallerSwitches") or {}
    top_scope = str(m.get("Scope") or "").lower()

    def score(i):
        a = str(i.get("Architecture") or "").lower()
        scope = str(i.get("Scope") or top_scope).lower()
        return (scope == "user", {arch: 0, "x86": 1, "neutral": 2}.get(a, 9))
    usable = []
    for i in m["Installers"]:
        if not isinstance(i, dict):
            continue
        t = str(i.get("InstallerType") or top_type).lower()
        url = str(i.get("InstallerUrl") or "")
        if t not in TYPES or not url.startswith("https://") or not re.fullmatch(r"[0-9A-Fa-f]{64}", str(i.get("InstallerSha256") or "")):
            continue
        if str(i.get("Architecture") or "").lower() not in (arch, "x86", "neutral"):
            continue
        usable.append(i)
    if not usable:
        raise ValueError("None of its installers can be run silently by the agent (only msi, exe, Inno, NSIS and WiX are)")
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


async def resolve(session, package_id: str, version: str, arch: str = "x64") -> dict:
    """Fetches the manifest and chooses its installer (session: an aiohttp ClientSession)."""
    url = manifest_url(package_id, version)
    async with session.get(url, timeout=20) as r:
        if r.status != 200:
            raise ValueError(f"No winget manifest for {package_id} {version} ({r.status})")
        text = await r.text()
    return {"app": package_id, "version": version, **choose(text, arch)}
