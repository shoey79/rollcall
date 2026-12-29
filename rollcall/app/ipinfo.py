"""What's known about an address a device talked to (1.148, owner 29 Dec: "Can the compromise check perform lookups
on the IP to give more of an idea of what it's connecting to? (where data exists)"). Looked up by Rollcall, never by
the device: its reverse DNS name, and from RDAP (the regional internet registries' own service, free, no key) the
network it's in, who it's registered to, the country and where to report abuse. The known-bad list's own page for it
(ThreatFox or Feodo Tracker) is linked too.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import time

RDAP_URL = "https://rdap.org/ip/{ip}"   # redirects to the registry that holds the address (ARIN, RIPE, APNIC, ...)
KEEP = 7 * 86400                        # a lookup is kept this long, then done again when it's next shown


def _vcard(ent: dict) -> dict:
    out = {}
    for item in ((ent.get("vcardArray") or [None, []])[1] or []):
        if isinstance(item, list) and len(item) >= 4 and item[0] in ("fn", "email", "org") and isinstance(item[3], str):
            out.setdefault(item[0], item[3])
    return out


def _entities(doc: dict):
    """Every entity, nested ones too, with its roles."""
    todo = list(doc.get("entities") or [])
    while todo:
        e = todo.pop(0)
        if isinstance(e, dict):
            yield e
            todo += list(e.get("entities") or [])


def from_rdap(doc) -> dict:
    """The parts of an RDAP IP network answer worth showing."""
    if not isinstance(doc, dict):
        return {}
    out = {}
    if doc.get("name"):
        out["net"] = str(doc["name"])[:80]
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in doc.get("cidr0_cidrs") or []
             if isinstance(c, dict) and (c.get("v4prefix") or c.get("v6prefix")) and c.get("length") is not None]
    if cidrs:
        out["range"] = ", ".join(cidrs[:3])
    elif doc.get("startAddress") and doc.get("endAddress"):
        out["range"] = f"{doc['startAddress']} – {doc['endAddress']}"
    if doc.get("country"):
        out["country"] = str(doc["country"])[:2].upper()
    for e in _entities(doc):
        roles = [str(r).lower() for r in e.get("roles") or []]
        v = _vcard(e)
        if "abuse" in roles and v.get("email") and "abuse" not in out:
            out["abuse"] = v["email"][:120]
        if ("registrant" in roles or "administrative" in roles) and (v.get("fn") or v.get("org")) and "org" not in out:
            out["org"] = (v.get("org") or v.get("fn"))[:120]
    return out


def ref_link(ip: str, src: str, info: dict | None = None) -> str:
    """The known-bad list's own page for this address."""
    info = info or {}
    if info.get("ref"):
        return str(info["ref"])
    if (src or "").lower().startswith("feodo"):
        return f"https://feodotracker.abuse.ch/browse/host/{ip}/"
    if (src or "").lower().startswith("threatfox"):
        return f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{ip}"
    return ""


async def lookup(session, ip: str) -> dict:
    """Reverse DNS and RDAP for one public address; whatever could be found, with when ("at")."""
    out: dict = {"at": int(time.time())}
    try:
        if not ipaddress.ip_address(ip).is_global:
            return out
    except ValueError:
        return out
    try:
        name = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip), 5)
        if name and name[0] and name[0] != ip:
            out["ptr"] = name[0][:200]
    except (OSError, asyncio.TimeoutError):
        pass
    try:
        async with session.get(RDAP_URL.format(ip=ip), headers={"Accept": "application/rdap+json"}) as r:
            if r.status == 200:
                out.update(from_rdap(await r.json(content_type=None)))
    except Exception:  # noqa: BLE001 - offline, slow or odd answers: what was found is shown
        pass
    return out


def words(info: dict) -> list[str]:
    """Lines for the page."""
    out = []
    if info.get("ptr"):
        out.append(f"Name: {info['ptr']}")
    who = " · ".join(x for x in (info.get("org"), info.get("net")) if x)
    if who or info.get("country"):
        out.append("Registered to: " + (who or "?") + (f" ({info['country']})" if info.get("country") else "") + (f", {info['range']}" if info.get("range") else ""))
    if info.get("abuse"):
        out.append(f"Report abuse to: {info['abuse']}")
    return out
