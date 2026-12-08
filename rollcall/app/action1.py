"""Action1 (cloud patch management) as an update source (owner's request, 30 Nov): its endpoints, read from its API with
an API key, matched to Rollcall's devices by name or address. Each matched device gets an "Updates (Action1)" check:
amber for critical updates waiting, or an endpoint Action1 hasn't heard from for a fortnight; and Rollcall lists the
devices Action1 doesn't know, and the other way round.

API (https://www.action1.com/api-documentation/): POST {base}/oauth2/token with client_id and client_secret (form
fields) for a bearer token good for an hour; GET {base}/organizations; GET {base}/endpoints/managed/{org}. Each region
has its own base address. Read only: nothing is ever changed in Action1.

Automations (owner's request, 7 Dec; built 8 Dec from a real, redacted sample): GET {base}/automations/schedules/{org}
(each scheduled automation: settings like "ENABLED EVERY:360 AT:06-24-00 DATE:2026-05-18" or "ENABLED WEEKLY:Mon,Tue
AT:20-00-00", in settings_timezone; endpoints [{id, type: Endpoint|EndpointGroup}], "ALL" for every endpoint; actions
[{template_id, params}], reboot_options.auto_reboot "yes"/"no"; last_run, next_run as "YYYY-MM-DD_HH-MM-SS") and GET
{base}/automations/instances/{org} (each run, newest first: start_time, end_time, status "Success"..., percent_completed,
schedule as a link). Each device shows the automations that cover it and their last runs, and Rollcall holds a device
that stops answering during an automation that may restart it, as it does for a backup."""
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
    """Action1's times: "YYYY-MM-DD_HH-MM-SS" (UTC, as its API gives them), ISO 8601, "YYYY-MM-DD HH:MM:SS" (UTC), or
    seconds since 1970."""
    if v in (None, "", 0):
        return None
    if isinstance(v, (int, float)):
        return float(v) / (1000 if v > 1e12 else 1)
    s = str(v).strip()
    if s.isdigit():
        return when(int(s))
    m = re.match(r"^(\d{4}-\d{2}-\d{2})_(\d{2})-(\d{2})-(\d{2})$", s)
    if m:
        s = f"{m.group(1)}T{m.group(2)}:{m.group(3)}:{m.group(4)}"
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
            "reboot": bool(reboot) and str(reboot).lower() not in ("no", "false", "0"),
            "groups": [str(g.get("id"))[:120] for g in e.get("group_membership") or [] if isinstance(g, dict) and g.get("id")][:40],
            "booted": when(e.get("last_boot_time"))}


DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]


def describe(settings: str) -> tuple[bool, str]:
    """An automation's schedule in words: (enabled, "every 6 hours" / "daily at 20:00" / "Mon, Thu at 22:00")."""
    s = str(settings or "")
    on = not s.upper().startswith("DISABLED")
    at = re.search(r"\bAT:(\d{2})-(\d{2})", s)
    hhmm = f"{at.group(1)}:{at.group(2)}" if at else ""
    m = re.search(r"\bEVERY:(\d+)", s)
    if m:
        mins = int(m.group(1))
        txt = (f"every {mins // 60} hours" if mins % 60 == 0 and mins >= 120 else "every hour" if mins == 60 else
               f"every {mins} minutes")
        return on, txt
    m = re.search(r"\bWEEKLY:([A-Za-z,]+)", s)
    if m:
        days = [d.strip()[:3].title() for d in m.group(1).split(",") if d.strip()]
        days = sorted(set(days), key=lambda d: DAYS.index(d) if d in DAYS else 9)
        lead = "daily" if len(days) == 7 else "weekdays" if days == DAYS[:5] else ", ".join(days)
        return on, f"{lead} at {hhmm}" if hhmm else lead
    m = re.search(r"\bMONTHLY:(\S+)", s)
    if m:
        return on, f"monthly ({m.group(1).replace(',', ', ')})" + (f" at {hhmm}" if hhmm else "")
    if re.search(r"\bONCE\b|\bDATE:", s) and hhmm:
        d = re.search(r"\bDATE:(\d{4}-\d{2}-\d{2})", s)
        return on, f"once, {d.group(1) if d else ''} at {hhmm}".replace(",  at", " at")
    return on, s.split(" ", 1)[1] if " " in s else (s or "manual")


def restarts(actions: list) -> bool:
    """Whether an automation may restart the computers it runs on."""
    for a in actions or []:
        if not isinstance(a, dict):
            continue
        tid = str(a.get("template_id") or "").lower()
        ro = ((a.get("params") or {}).get("reboot_options") or {}) if isinstance(a.get("params"), dict) else {}
        if "reboot" in tid or "restart" in tid or str(ro.get("auto_reboot") or "").lower() in ("yes", "true", "1", "force"):
            return True
    return False


def _action(a: dict) -> str:
    p = a.get("params") if isinstance(a.get("params"), dict) else {}
    tid = str(a.get("template_id") or "")
    kind = {"deploy_update": "Deploy updates", "run_script": "Run a script", "reboot": "Restart",
            "deploy_package": "Deploy software", "uninstall_app": "Uninstall software"}.get(tid, tid.replace("_", " ").capitalize())
    summ = str(p.get("display_summary") or "")
    return (f"{kind}: {summ}" if summ and summ.lower() not in kind.lower() else kind)[:120]


def clean_schedule(s: dict, org: str = "") -> dict | None:
    if not isinstance(s, dict) or not s.get("id"):
        return None
    on, txt = describe(s.get("settings") or "")
    acts = [a for a in s.get("actions") or [] if isinstance(a, dict)]
    eps = [{"id": str(e.get("id"))[:120], "type": str(e.get("type") or "")[:20]} for e in s.get("endpoints") or []
           if isinstance(e, dict) and e.get("id")][:500]
    return {"id": str(s["id"])[:160], "org": str(org)[:80], "name": str(s.get("name") or s["id"])[:120], "on": on, "when": txt,
            "tz": str(s.get("settings_timezone") or "UTC")[:40], "next": when(s.get("next_run")), "last": when(s.get("last_run")),
            "endpoints": eps, "restarts": restarts(acts), "actions": [_action(a) for a in acts][:10]}


def clean_run(i: dict, org: str = "") -> dict | None:
    if not isinstance(i, dict) or not i.get("id"):
        return None
    sched = str(i.get("schedule") or "").rstrip("/").rsplit("/", 1)[-1]
    if not sched:
        sched = re.sub(r"_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$", "", str(i["id"]))
    try:
        pct = max(0, min(100, int(float(i.get("percent_completed") or 0))))
    except (TypeError, ValueError):
        pct = 0
    return {"id": str(i["id"])[:200], "org": str(org)[:80], "schedule": sched[:160], "name": str(i.get("name") or "")[:120],
            "start": when(i.get("start_time")), "end": when(i.get("end_time")), "status": str(i.get("status") or "")[:40],
            "percent": pct, "endpoints": [{"id": str(e.get("id"))[:120], "type": str(e.get("type") or "")[:20]}
                                          for e in i.get("endpoints") or [] if isinstance(e, dict) and e.get("id")][:500]}


def covers(item: dict, e: dict) -> bool:
    """Whether an automation (or one of its runs) is for this endpoint: all of them, it, or a group it's in."""
    if item.get("org") and e.get("org") and item["org"] != e["org"]:
        return False
    for t in item.get("endpoints") or []:
        if t["id"] == "ALL" or (t["type"] == "Endpoint" and t["id"] == e.get("id")) or \
                (t["type"] == "EndpointGroup" and t["id"] in (e.get("groups") or [])):
            return True
    return False


OK_RUN = ("success", "succeeded", "completed", "finished", "done")
RUNNING = ("running", "in progress", "in_progress", "pending", "scheduled", "started")


def run_state(r: dict) -> str:
    """"ok", "running" or "bad", for a run."""
    st = (r.get("status") or "").lower()
    if st in RUNNING or (not r.get("end") and r.get("percent", 0) < 100 and st not in OK_RUN):
        return "running"
    return "ok" if st in OK_RUN else "bad"


def for_endpoint(e: dict, schedules: list[dict], runs: list[dict], now: float) -> list[dict]:
    """The automations that cover a device, each with its last few runs (newest first)."""
    out = []
    for s in schedules:
        if not covers(s, e):
            continue
        rs = sorted((r for r in runs if r["schedule"] == s["id"] and r.get("org", "") == s.get("org", "")),
                    key=lambda r: r.get("start") or 0, reverse=True)[:5]
        out.append({**{k: s[k] for k in ("id", "name", "on", "when", "tz", "next", "last", "restarts", "actions")},
                    "runs": [{**{k: r[k] for k in ("start", "end", "status", "percent")}, "state": run_state(r)} for r in rs]})
    return sorted(out, key=lambda s: (not s["on"], s["name"].lower()))


HOLD_AFTER = 2 * 3600   # an automation that may restart: how long after it starts a device not answering is expected


def restart_label(e: dict, schedules: list[dict], runs: list[dict], t: float) -> str | None:
    """If a device that stopped answering at time t did so while an automation that may restart it was running (or
    due), that automation's name; else None."""
    for s in schedules:
        if not (s["on"] and s["restarts"] and covers(s, e)):
            continue
        starts = [r.get("start") for r in runs if r["schedule"] == s["id"] and r.get("start")] + [s.get("next"), s.get("last")]
        for st in starts:
            if st and st - 300 <= t <= st + HOLD_AFTER:
                return s["name"]
    return None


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
    # Automations: their schedules and recent runs. Kept apart, so an API key that can't read them still gives endpoints.
    scheds: list[dict] = []
    runs: list[dict] = []
    auto_err = ""
    for o in orgs:
        try:
            url, params = f"{base}/automations/schedules/{o}", {"limit": 100}
            for _ in range(5):
                page = await get(url, params) or {}
                scheds += [c for c in (clean_schedule(x, o) for x in page.get("items") or []) if c]
                nxt = page.get("next_page")
                if not nxt:
                    break
                url, params = (nxt if str(nxt).startswith("http") else base + "/" + str(nxt).lstrip("/")), None
            page = await get(f"{base}/automations/instances/{o}", {"limit": 100}) or {}
            runs += [c for c in (clean_run(x, o) for x in page.get("items") or []) if c]
        except Action1Error as err:
            auto_err = str(err)
    return {"read": time.time(), "endpoints": eps, "orgs": len(orgs), "schedules": scheds[:500], "runs": runs[:1000],
            "auto_error": auto_err}


def _short(name: str) -> str:
    return re.split(r"[.\s]", str(name or "").strip().lower(), maxsplit=1)[0]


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
