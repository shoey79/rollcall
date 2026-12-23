"""CyberPanel (1.141; GitHub issue #28): the hosting panel on OpenLiteSpeed, found by the Linux agent (2.0.1), and
whether a newer CyberPanel is out.

The agent reads CyberPanel's version.txt ({"version": "2.3", "build": 9} is CyberPanel 2.3.9) and OpenLiteSpeed's
VERSION file. The newest CyberPanel is the one CyberPanel's own upgrade installs, named at LATEST_URL in the same
form; it's never taken as older than the newest installed on any server here.
"""
from __future__ import annotations

import json
import re

LATEST_URL = "https://cyberpanel.net/version.txt"
_NUM = re.compile(r"^\d+(\.\d+){0,3}$")


def vkey(v) -> tuple:
    """2.3.9 -> (2, 3, 9, 0)."""
    v = str(v or "").strip()
    if not _NUM.match(v):
        return ()
    p = [int(x) for x in v.split(".")]
    return tuple(p + [0] * (4 - len(p)))


def newest(*versions) -> str | None:
    good = [str(v) for v in versions if vkey(v)]
    return max(good, key=vkey) if good else None


def from_feed(doc) -> str | None:
    """{"version": "3.0", "build": 21} (JSON, or text holding it) -> "3.0.21"."""
    if isinstance(doc, (bytes, str)):
        try:
            doc = json.loads(doc)
        except ValueError:
            return None
    if not isinstance(doc, dict):
        return None
    v, b = str(doc.get("version") or "").strip(), doc.get("build")
    if not vkey(v):
        return None
    full = f"{v}.{int(b)}" if isinstance(b, int) or (isinstance(b, str) and b.strip().isdigit()) else v
    return full if vkey(full) else None


def clean(cp) -> dict | None:
    """What the agent sent, checked: versions and a site count only."""
    if not isinstance(cp, dict) or not vkey(cp.get("version")):
        return None
    out = {"version": str(cp["version"])[:20]}
    if vkey(cp.get("ols")):
        out["ols"] = str(cp["ols"])[:20]
    if isinstance(cp.get("sites"), int) and 0 <= cp["sites"] < 100000:
        out["sites"] = cp["sites"]
    return out


def state(cp: dict, latest: dict | None) -> tuple[bool, str]:
    """(update available, one line in plain words)."""
    have = cp["version"]
    sites = cp.get("sites")
    tail = (f"; {sites} site(s)" if isinstance(sites, int) else "") + (f"; OpenLiteSpeed {cp['ols']}" if cp.get("ols") else "")
    new = (latest or {}).get("version")
    if new and vkey(new) > vkey(have):
        return True, f"CyberPanel {new} is out (this server has {have}){tail}"
    if new:
        return False, f"CyberPanel {have}, the newest{tail}"
    return False, f"CyberPanel {have}{tail}"
