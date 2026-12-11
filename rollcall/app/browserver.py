"""The newest Chrome and Edge for Windows, for the Browser updates box (owner, 11 Dec: the winget catalogue's
Microsoft.Edge was three versions behind what was installed, so "Latest" can't come from there alone).

From Google's and Microsoft's own release feeds when Rollcall is online; otherwise from the winget catalogue. Either
way never older than the newest one installed on any of your devices, since that one exists.
"""
from __future__ import annotations

import re

# Releases being served now, each with the share of stable users it's offered to (owner, 11 Dec: the newest stable
# version listed was an early release still going out to a few percent, which looked like beta)
CHROME_URL = "https://versionhistory.googleapis.com/v1/chrome/platforms/win64/channels/stable/versions/all/releases?filter=endtime=none"
EDGE_URL = "https://edgeupdates.microsoft.com/api/products"
_VER = re.compile(r"^\d+(\.\d+){1,3}$")


def vkey(v) -> tuple:
    return tuple(int(p) for p in str(v).split(".")) if _VER.match(str(v or "")) else ()


def newest(*versions) -> str | None:
    good = [str(v) for v in versions if vkey(v)]
    return max(good, key=vkey) if good else None


MAINSTREAM = 0.2   # offered to at least this share of stable users


def _chrome_shares(doc) -> dict:
    """version -> the largest share of stable users it's being offered to (Google splits users into groups, so one
    version can show up more than once)."""
    out: dict = {}
    for r in (doc or {}).get("releases") or [] if isinstance(doc, dict) else []:
        if not isinstance(r, dict) or not vkey(r.get("version")):
            continue
        try:
            f = float(r.get("fraction"))
        except (TypeError, ValueError):
            f = 0.0
        out[str(r["version"])] = max(f, out.get(str(r["version"]), 0.0))
    return out


def chrome_from(doc) -> str | None:
    """Google's version history, stable releases served now: {"releases": [{"version", "fraction"}, ...]}. The
    mainstream version is the newest offered to at least a fifth of users: a new one starts at half a percent or
    so and rises over a week or two (owner, 11 Dec: that early one looked like beta). An older reply with
    "versions" only: the newest."""
    shares = _chrome_shares(doc)
    if shares:
        wide = [v for v, f in shares.items() if f >= MAINSTREAM]
        return newest(*wide) if wide else max(shares, key=lambda v: (shares[v], vkey(v)))
    rows = (doc or {}).get("versions") if isinstance(doc, dict) else None
    return newest(*[r.get("version") for r in rows or [] if isinstance(r, dict)])


def chrome_rolling(doc) -> str | None:
    """A newer stable release going out to only a few users so far, if there is one."""
    main, shares = chrome_from(doc), _chrome_shares(doc)
    return newest(*[v for v in shares if main and vkey(v) > vkey(main)])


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
        # The newest on a device only counts without a release feed: with one, a device that got an early release
        # first shouldn't make every other device look behind
        top = base if src == "feed" else newest(base, seen.get(name))
        if not top:
            continue
        out[name] = {"version": top, "from": src if top == base else "devices"}
    return out
