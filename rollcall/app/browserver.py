"""The newest Chrome and Edge for Windows, for the Browser updates box (owner, 11 Dec: the winget catalogue's
Microsoft.Edge was three versions behind what was installed, so "Latest" can't come from there alone).

From Google's and Microsoft's own release feeds when Rollcall is online; otherwise from the winget catalogue. Either
way never older than the newest one installed on any of your devices, since that one exists.
"""
from __future__ import annotations

import re

CHROME_URL = "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions"
EDGE_URL = "https://edgeupdates.microsoft.com/api/products"
_VER = re.compile(r"^\d+(\.\d+){1,3}$")


def vkey(v) -> tuple:
    return tuple(int(p) for p in str(v).split(".")) if _VER.match(str(v or "")) else ()


def newest(*versions) -> str | None:
    good = [str(v) for v in versions if vkey(v)]
    return max(good, key=vkey) if good else None


def chrome_from(doc) -> str | None:
    """Google's version history: {"versions": [{"version": "159.0.8140.0", ...}, ...]}."""
    rows = (doc or {}).get("versions") if isinstance(doc, dict) else None
    return newest(*[r.get("version") for r in rows or [] if isinstance(r, dict)])


def edge_from(doc) -> str | None:
    """Microsoft's Edge feed: [{"Product": "Stable", "Releases": [{"Platform": "Windows", "Architecture": "x64",
    "ProductVersion": "..."}]}]."""
    out = []
    for p in doc if isinstance(doc, list) else []:
        if not isinstance(p, dict) or str(p.get("Product")).lower() != "stable":
            continue
        for r in p.get("Releases") or []:
            if isinstance(r, dict) and str(r.get("Platform")).lower() == "windows" and str(r.get("Architecture")).lower() == "x64":
                out.append(r.get("ProductVersion"))
    return newest(*out)


def latest(feed: dict, winget: dict, seen: dict) -> dict:
    """{name: {"version", "from"}}: the release feed if there is one, else the winget catalogue; raised to the newest
    installed on any device when that's newer still."""
    out = {}
    for name in set(feed) | set(winget) | set(seen):
        base, src = (feed.get(name), "feed") if feed.get(name) else (winget.get(name), "winget")
        top = newest(base, seen.get(name))
        if not top:
            continue
        out[name] = {"version": top, "from": src if top == base else "devices"}
    return out
