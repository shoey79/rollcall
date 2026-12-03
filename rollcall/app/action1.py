"""Action1 (cloud patch management) as an update source (owner's request, 30 Nov): its endpoints, read from its API with
an API key, matched to Rollcall's devices by name or address. Each matched device gets an "Updates (Action1)" check:
amber for critical updates waiting, or an endpoint Action1 hasn't heard from for a fortnight; and Rollcall lists the
devices Action1 doesn't know, and the other way round.

API (https://www.action1.com/api-documentation/): POST {base}/oauth2/token with client_id and client_secret (form
fields) for a bearer token good for an hour; GET {base}/organizations; GET {base}/endpoints/managed/{org}. Each region
has its own base address. Read only: nothing is ever changed in Action1."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

REGIONS = {
    "na": "https://app.action1.com/api/3.0",
    "na2": "https://app.na-2.action1.com/api/3.0",
    "eu": "https://app.eu.action1.com/api/3.0",
    "uk": "https://app.uk.action1.com/api/3.0",
    "au": "https://app.au.action1.com/api/3.0",
}
EVERY = 1800              # read every half hour
STALE_DAYS = 14           # Action1 hasn't heard from an endpoint for this long: it isn't being patched
MAX_PAGES = 50


class Action1Error(Exception):
    pass


def when(v) -> float | None:
    """Action1's times: ISO 8601, "YYYY-MM-DD HH:MM:SS" (UTC), or seconds since 1970."""
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        return float(v) / (1000 if v > 1e12 else 1)
    s = str(v).strip()
    if s.isdigit():
        return when(int(s))
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T", 1))
        return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
    except ValueError:
        return None


def _int(v) -> int:
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def clean_endpoint(e: dict, org: str = "") -> dict | None:
    """What Rollcall keeps of an Action1 endpoint."""
    if not isinstance(e, dict):
        return None
    name = str(e.get("device_name") or e.get("name") or "").strip()
    if not name:
        return None
    reboot = e.get("reboot_required", e.get("reboot_pending"))
    return {"id": str(e.get("id") or "")[:80], "org": str(org)[:80], "name": name[:120], "os": str(e.get("OS") or e.get("os") or "")[:120],
            "status": str(e.get("status") or "")[:30], "seen": when(e.get("last_seen")), "address": str(e.get("address") or "")[:60],
            "critical": _int(e.get("missing_critical_updates")), "other": _int(e.get("missing_other_updates")),
            "reboot": bool(reboot) and str(reboot).lower() not in ("no", "false", "0")}


async def read(session, region: str, client_id: str, secret: str, org: str = "") -> dict:
    """Every managed endpoint in the organisation (or all of them): {read, endpoints: [...], orgs}."""
    base = REGIONS.get(region) or REGIONS["na"]
    async with session.post(f"{base}/oauth2/token", data={"client_id": client_id, "client_secret": secret}) as r:
        if r.status in (400, 401, 403):
            raise Action1Error("Action1 didn't accept the API key (client ID and secret); check them, and the region")
        if r.status != 200:
            raise Action1Error(f"Action1 answered {r.status} when asked for a token")
        tok = (await r.json(content_type=None)).get("access_token")
    if not tok:
        raise Action1Error("Action1 gave no token")
    hdr = {"Authorization": f"Bearer {tok}", "Accept": "application/json"}

    async def get(url, params=None):
        async with session.get(url, headers=hdr, params=params) as r:
            if r.status != 200:
                raise Action1Error(f"Action1 answered {r.status} for {url.replace(base, '')}")
            return await r.json(content_type=None)
    orgs = [org] if org else [str(o.get("id")) for o in ((await get(f"{base}/organizations")) or {}).get("items") or [] if o.get("id")]
    eps: list[dict] = []
    for o in orgs:
        url, params = f"{base}/endpoints/managed/{o}", {"limit": 100}
        for _ in range(MAX_PAGES):
            page = await get(url, params) or {}
            for e in page.get("items") or []:
                c = clean_endpoint(e, o)
                if c:
                    eps.append(c)
            nxt = page.get("next_page")
            if not nxt:
                break
            url, params = (nxt if str(nxt).startswith("http") else base + "/" + str(nxt).lstrip("/")), None
    return {"read": time.time(), "endpoints": eps, "orgs": len(orgs)}


def _short(name: str) -> str:
    return re.split(r"[.\s]", str(name or "").strip().lower(), 1)[0]


def match(endpoints: list[dict], hosts) -> dict[str, dict]:
    """Rollcall's devices and their Action1 endpoints: {host key: endpoint}, by name (short names, ignoring case),
    then by address. hosts: [(key, name, address, agent hostname)]."""
    by_name: dict[str, dict] = {}
    by_addr: dict[str, dict] = {}
    for e in endpoints:
        by_name.setdefault(_short(e["name"]), e)
        if e.get("address"):
            by_addr.setdefault(e["address"], e)
    out: dict[str, dict] = {}
    used: set[int] = set()
    for key, name, addr, agent_name in hosts:
        e = next((by_name[n] for n in (_short(agent_name), _short(name)) if n and n in by_name), None) or by_addr.get(addr or "")
        if e and id(e) not in used:
            out[key] = e
            used.add(id(e))
    return out


def check(e: dict, now: float) -> dict:
    """The "Updates (Action1)" check for one device."""
    bad = []
    if e["critical"]:
        bad.append(f"{e['critical']} critical update(s) waiting")
    seen = e.get("seen")
    stale = seen is not None and now - seen > STALE_DAYS * 86400
    if stale:
        bad.append(f"Action1 hasn't heard from it for {int((now - seen) // 86400)} days")
    rest = [f"{e['other']} other update(s)" if e["other"] else "", "restart needed" if e.get("reboot") else ""]
    detail = "; ".join(bad + [x for x in rest if x]) or "up to date"
    # What it's amber about, so acknowledging it only covers that many: one more critical update alerts again
    ids = [f"critical|{i}" for i in range(1, e["critical"] + 1)] + (["stale"] if stale else [])
    return {"key": "action1", "label": "Updates (Action1)", "level": "warn" if bad else "ok", "detail": detail, "confirm": False,
            "info": {}, "ids": ids}
