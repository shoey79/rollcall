"""The Remote Desktop web client (1.139, owner 21 Dec): which version each RD Web Access server publishes to its users,
and whether Microsoft has a newer one.

The agent reads the packages the RDWebClientManagement module installed and which of them IIS publishes as Production
(RDWeb/webclient) and Test (RDWeb/webclient-test). The newest version comes from the catalogue the module itself
downloads from (Install-RDWebClientPackage), and is never older than the newest installed on any server here.
"""
from __future__ import annotations

import re

CATALOG_URL = "https://go.microsoft.com/fwlink/?linkid=2005418"
_NUM = re.compile(r"^\d+(\.\d+){0,3}")


def vkey(v) -> tuple:
    """1.0.24.0 -> (1, 0, 24, 0); a suffix such as -preview is left off, as the module does."""
    m = _NUM.match(str(v or "").strip())
    return tuple(int(p) for p in m.group(0).split(".")) + (0,) * (4 - m.group(0).count(".") - 1) if m else ()


def newest(*versions) -> str | None:
    good = [str(v) for v in versions if vkey(v)]
    return max(good, key=vkey) if good else None


def from_catalog(doc) -> dict | None:
    """The catalogue: {"packages": [{"packageId", "version", "url", "minRDWebClientManagementVersion"}, ...]}.
    The newest package, and the module version it needs."""
    pk = [p for p in ((doc or {}).get("packages") or [] if isinstance(doc, dict) else []) if isinstance(p, dict) and vkey(p.get("version"))]
    if not pk:
        return None
    top = max(pk, key=lambda p: vkey(p["version"]))
    out = {"version": str(top["version"])[:40]}
    if vkey(top.get("minRDWebClientManagementVersion")):
        out["min_module"] = str(top["minRDWebClientManagementVersion"])[:40]
    return out


def clean(rw) -> dict | None:
    """What the agent sent, checked: versions and where each is published."""
    if not isinstance(rw, dict):
        return None
    packages = []
    for p in rw.get("packages") or [] if isinstance(rw.get("packages"), list) else []:
        if isinstance(p, dict) and vkey(p.get("version")):
            pub = p.get("published") if isinstance(p.get("published"), list) else [p.get("published")]
            packages.append({"version": str(p["version"])[:40],
                             "published": [k for k in ("Production", "Test") if k in pub]})
    packages.sort(key=lambda p: vkey(p["version"]), reverse=True)
    return {"packages": packages[:20], "module": str(rw["module"])[:40] if vkey(rw.get("module")) else None,
            "production_set": rw.get("production_set") is True, "test_set": rw.get("test_set") is True}


def published(rw: dict, kind: str = "Production") -> str | None:
    return next((p["version"] for p in rw.get("packages") or [] if kind in p.get("published") or []), None)


def state(rw: dict, latest: dict | None) -> tuple[bool, str]:
    """(update available, one line in plain words)."""
    prod, test = published(rw), published(rw, "Test")
    new = (latest or {}).get("version")
    if not rw.get("packages"):
        return False, "Web client management is installed, but no web client package is"
    if not prod:
        return False, f"Web client {rw['packages'][0]['version']} is installed but not published to users"
    if new and vkey(new) > vkey(prod):
        bits = [f"update available: {new} (users get {prod})"]
        if test and vkey(test) >= vkey(new):
            bits.append(f"{test} is on the test page, ready to publish")
        need = (latest or {}).get("min_module")
        if need and rw.get("module") and vkey(need) > vkey(rw["module"]):
            bits.append(f"it needs RDWebClientManagement {need} or later (this server has {rw['module']})")
        return True, "; ".join(bits)
    return False, f"Users get {prod}, the newest" if new else f"Users get {prod}"
