"""The new Overview's extra cards (1.138): disks filling up, backups, certificates coming up, failed sign-ins.

Each is worked out from what Rollcall already has: the disk history (metrics.py), the Veeam jobs and backup windows
its agents report, the certificates its agents and HTTPS checks see, and the failed sign-ins and lockouts in the
agents' security history. Plain functions, so the tests can call them with made-up data.
"""
from __future__ import annotations

import math
import re

DAY = 86400
DISK_DAYS = 90          # the growth rate is from the last 90 days
DISK_MIN_DAYS = 7       # and needs at least a week of it
DISK_SHOW_DAYS = 730    # drives that won't fill within two years aren't shown
DISK_MIN_GB = 2         # nor small partitions (recovery, EFI)
DISK_HALF_LIFE = 10     # days: in the growth rate, a day this long ago counts half as much as today
CERT_DAYS = 90
RUN_GAP = 2 * 3600      # backup windows more than 2 hours apart are separate runs of a job


def _fit(points: list) -> float | None:
    """GB a day: the least-squares slope through [(day, GB), ...]."""
    n = len(points)
    if n < 2:
        return None
    mx = sum(p[0] for p in points) / n
    my = sum(p[1] for p in points) / n
    sxx = sum((p[0] - mx) ** 2 for p in points)
    if not sxx:
        return None
    return sum((p[0] - mx) * (p[1] - my) for p in points) / sxx


def _rate(points: list, today: float) -> float | None:
    """GB a day, steady against one-off jumps and with recent days counting more (owner, 24 Dec: the card said full in
    12 days and the graph 155 for the same drive). The weighted median of the slopes between every two days (a
    Theil-Sen line), each pair weighted by how recent both days are: a single spike or dip barely moves it, growth in
    batches still counts, and a drive that has stopped growing drops back within a few weeks."""
    pairs = []
    for i in range(len(points)):
        xi, yi = points[i]
        wi = 0.5 ** (max(0.0, today - xi) / DISK_HALF_LIFE)
        for j in range(i + 1, len(points)):
            xj, yj = points[j]
            if xj - xi >= 0.5:
                pairs.append(((yj - yi) / (xj - xi), wi * 0.5 ** (max(0.0, today - xj) / DISK_HALF_LIFE)))
    if not pairs:
        return None
    pairs.sort()
    half, acc = sum(w for _, w in pairs) / 2, 0.0
    for slope, w in pairs:
        acc += w
        if acc >= half:
            return slope
    return pairs[-1][0]


def disk_forecast(daily_used: list, size: float, now: float) -> dict | None:
    """How soon one drive fills, from its daily used figures [[ts, avg, lo, hi], ...] (metrics.query with a day's step).

    Only the time since the last big clean-up counts (a day-on-day drop of over 5% of the drive), so freeing space
    doesn't make a drive look as if it's shrinking for months; the rate is _rate's. The card and the graph both use
    this, so they always agree. state: soon (full within 30 days), watch (90), later
    (two years), steady (not growing, or not within two years), new (under a week of history). None for small partitions.
    """
    if not size or size < DISK_MIN_GB:
        return None
    pts = [(p[0] / DAY, p[1]) for p in daily_used or [] if p[1] is not None]
    start = 0
    for i in range(1, len(pts)):
        if pts[i - 1][1] - pts[i][1] > size * 0.05:
            start = i
    cleanup = start > 0
    pts = pts[start:]
    used = pts[-1][1] if pts else None
    base = {"used": round(used, 1) if used is not None else None, "size": round(size, 1),
            "pct": round(used / size * 100, 1) if used is not None else None, "rate": None, "days": None,
            # What the rate is from, for the graph to say: since a clean-up (its day), or the days of history there are
            "since": round(pts[0][0] * DAY) if pts else None, "cleanup": cleanup,
            "based_on_days": int(round(pts[-1][0] - pts[0][0])) + 1 if pts else 0}
    if len(pts) < DISK_MIN_DAYS or pts[-1][0] - pts[0][0] < DISK_MIN_DAYS - 1:
        return {**base, "state": "new"}
    rate = _rate(pts, now / DAY)
    free = max(0.0, size - used)
    if rate is None or rate <= 0.001:   # under about 1 MB a day: not filling
        return {**base, "rate": round(rate or 0, 2), "state": "steady"}
    days = free / rate
    if days > DISK_SHOW_DAYS:
        return {**base, "rate": round(rate, 2), "state": "steady"}
    return {**base, "rate": round(rate, 2), "days": int(days),
            "state": "soon" if days <= 30 else "watch" if days <= 90 else "later"}


def disks(rows: list) -> list:
    """Every drive, those filling soonest first. rows: [{key, name, vol, forecast}] (forecast from disk_forecast)."""
    out = [{"key": r["key"], "name": r["name"], "vol": r["vol"], **r["forecast"]} for r in rows if r.get("forecast")]
    order = {"soon": 0, "watch": 1, "later": 2, "new": 3, "steady": 4}
    out.sort(key=lambda r: (order[r["state"]], r["days"] if r["days"] is not None else 1e9, -(r["pct"] or 0),
                            r["name"].lower(), r["vol"].lower()))
    return out


def counts(items: list, field: str) -> dict:
    """How many of each state, for a card's ring: {state: n}."""
    out: dict = {}
    for i in items:
        out[i[field]] = out.get(i[field], 0) + 1
    return out


def _runs(rows: list) -> list:
    """A job's backup windows [start, end, job, state, ...] grouped into runs, oldest first."""
    out = []
    for w in sorted(rows, key=lambda w: w[0]):
        if out and w[0] <= out[-1]["end"] + RUN_GAP:
            r = out[-1]
            r["end"] = max(r["end"], w[1])
            r["w"].append(w)
        else:
            out.append({"start": w[0], "end": w[1], "w": [w]})
    return out


def _run_state(run: dict) -> str:
    st = {str(w[3]).lower() for w in run["w"]}
    return "bad" if "failed" in st else "warn" if st & {"warning", "stopped"} else "ok"


def backups(jobs: list, bw_vms: dict, now: float) -> list:
    """Every job's last run, as the device's Backups tab lists them, problems first (the card shows 8 and a Show all).

    jobs: [{key, name (the device), job: the job as backup_jobs_view gives it, level, why}]; bw_vms: the backup
    windows store's "vms" ({vm key: {name, w: [[start, end, job, state, source], ...]}}), for how many VMs each run
    backed up and the last 7 runs' results. Weekly and monthly jobs, and jobs with no finish time yet, are listed too
    (owner's report, 19 Dec: some of his jobs were missing)."""
    by_job: dict = {}
    for vk, v in (bw_vms or {}).items():
        for w in v.get("w") or []:
            by_job.setdefault(w[2], []).append(list(w[:4]) + [v.get("name") or vk])
    out = []
    for j in jobs:
        jb, lvl = j["job"], j["level"]
        fin = jb.get("_finished")
        row = {"key": j["key"], "device": j["name"], "job": str(jb.get("name") or ""), "level": lvl, "why": j.get("why") or "",
               "result": jb.get("result") or "", "finished": fin}
        runs = _runs(by_job.get(row["job"]) or [])
        if runs:
            last = runs[-1]
            vms = {w[4] for w in last["w"] if str(w[3]).lower() != "failed"}   # backed up, if with a warning
            seen = {w[4] for r in runs for w in r["w"]}
            row.update({"vms": len(vms), "of": len(seen), "start": last["start"], "end": last["end"],
                        "failed": [{"vm": w[4], "at": w[1]} for w in last["w"] if str(w[3]).lower() == "failed"][:5],
                        "runs": [_run_state(r) for r in runs[-7:]]})
        out.append(row)
    rank = {"crit": 0, "warn": 1}
    out.sort(key=lambda r: (rank.get(r["level"], 2), r["device"].lower(), r["job"].lower()))
    return out


def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,]+)", subject or "")
    return (m.group(1) if m else subject or "").strip()


def certs(items: list, now: float) -> list:
    """Every certificate and licence, soonest first, with a state: expired, soon (30 days), watch (90 days) or ok.

    items: [{key, device, name, expires, source ("agent", "https" or "licence"), used_by}]. A certificate seen both in a
    device's own store and by an HTTPS check (same name, same expiry day) shows once."""
    seen, out = set(), []
    for c in sorted(items, key=lambda c: (c["expires"], c["source"] != "agent")):
        k = (c["name"].lower(), int(c["expires"] // DAY)) if c["source"] != "licence" else ("licence", c["key"], c["name"].lower())
        if k in seen:
            continue
        seen.add(k)
        days = math.floor((c["expires"] - now) / DAY)
        out.append({**c, "days": days, "state": "expired" if days < 0 else "soon" if days <= 30 else "watch" if days <= CERT_DAYS else "ok"})
    return out


def agent_certs(key: str, device: str, certs_list: list, states: dict) -> list:
    """A device's own certificates as certs() takes them: those its check counts (not replaced, old or ignored)."""
    from agents import _ts   # noqa: PLC0415  (agents imports a lot; only needed here)
    out = []
    for c in certs_list or []:
        st = (states.get(c.get("thumbprint")) or ("",))[0]
        exp = _ts(c.get("not_after"))
        if st in ("ok", "warn", "crit") and exp:
            out.append({"key": key, "device": device, "name": _cn(c.get("subject") or "") or (c.get("names") or [""])[0] or c.get("thumbprint", "")[:8],
                        "expires": exp, "source": "agent", "used_by": list(c.get("used_by") or [])[:2]})
    return out


def signins(hosts: list, now: float, detail: bool = True) -> dict:
    """Failed sign-ins and lockouts in the last 24 hours, from the agents' security history.

    hosts: [{key, name, failed_logons: [{count, filtered, top, _rx}], security: [{id, account, time, source, _rx}]}].
    hours: 24 counts, oldest first, the last being the hour up to now. detail=False leaves out account names and
    addresses (people who can't see security detail get the numbers only)."""
    hours = [0] * 24
    total, top, locks, devices, unlocks = 0, {}, {}, 0, {}
    for h in hosts:
        n_dev = 0
        for f in h.get("failed_logons") or []:
            rx = f.get("_rx") or 0
            if now - rx >= DAY or rx > now + 60:
                continue
            n = max(0, int(f.get("count") or 0) - int(f.get("filtered") or 0))
            if not n:
                continue
            n_dev += n
            hours[min(23, max(0, 23 - int((now - rx) // 3600)))] += n
            for t in f.get("top") or []:
                if t.get("filtered"):
                    continue
                k = (str(t.get("account") or ""), str(t.get("source") or ""))   # "": Windows didn't record the name (1.139)
                x = top.setdefault(k, {"account": k[0], "source": k[1], "count": 0, "device": h["name"], "key": h["key"],
                                       "reason": str(t.get("reason") or ""), "via": str(t.get("via") or ""), "asked_by": str(t.get("asked_by") or "")})
                x["count"] += int(t.get("count") or 0)
        for s in h.get("security") or []:
            if s.get("id") == 4740 and now - (s.get("_rx") or 0) < DAY:
                locks.setdefault((str(s.get("account") or "").lower(), str(s.get("time") or "")),
                                 {"account": str(s.get("account") or ""), "source": str(s.get("source") or ""), "key": h["key"],
                                  "time": str(s.get("time") or "")})
            elif s.get("id") == 4767 and now - (s.get("_rx") or 0) < DAY:   # unlocked (1.149): set against the lockout
                who = str(s.get("account") or "").split("\\")[-1].lower()
                if str(s.get("time") or "") > (unlocks.get(who) or {}).get("time", ""):
                    unlocks[who] = {"time": str(s.get("time") or ""), "by": str(s.get("by") or "")}
        total += n_dev
        devices += 1 if n_dev else 0
    def freed(l):   # unlocked after this lockout
        u = unlocks.get(l["account"].split("\\")[-1].lower())
        return u if u and u["time"] >= l["time"] else None
    still = [l for l in locks.values() if not freed(l)]
    out = {"total": total, "hours": hours, "lockouts": len(still), "unlocked": len(locks) - len(still), "devices": devices}
    if detail:
        last = {}
        for l in locks.values():   # each account's latest lockout, and whether it was unlocked after it
            k = l["account"].lower()
            if k not in last or l["time"] > last[k]["time"]:
                last[k] = l
        def state(t):
            l = last.get(t["account"].lower()) if t["account"] else None
            if not l:
                return {}
            u = freed(l)
            return {"locked": not u, **({"unlocked_by": u["by"] or "someone", "unlocked_at": u["time"]} if u else {})}
        out["top"] = [{**t, "locked": False, **state(t)} for t in sorted(top.values(), key=lambda t: -t["count"])[:3]]
        out["locked"] = sorted({l["account"] for l in still})[:5]
    return out


# -- More cards (1.139, owner 21 Dec): chosen in Settings, Dashboard and access, for everyone ----------------------------
#
# Each is sent to the page in one of three shapes, so one renderer draws them all:
#   ring:  {"kind": "ring", "states": [[state, label, tone]], "good": [state...], "counts", "total", "sub", "what", "rows"}
#   stats: {"kind": "stats", "big": [[number, label, tone]], "bars": {"vals", "start", "step"}, "rows"}
#   rows:  {"kind": "rows", "rows"}
# rows: [{"key": device key, "name", "small", "right", "tag", "tone", "meter", "state", "pane", "sect"}], the card showing
# the first few and its window all of them. tone: red, amber, blue, green or grey.

# key: (group, title, what it shows (Settings and the card's note), what it needs when there's nothing to show)
CARDS = {
    "disks": ("Health", "Disks", "Drives by how soon they fill", "agents reporting their disks for a week"),
    "backups": ("Health", "Backups", "Each backup job's last run", "an agent on a Veeam server"),
    "outages": ("Health", "Outages", "What went down in the last 7 days, and for how long", ""),
    "restarts": ("Health", "Restarts waiting", "Devices waiting to restart after updates or installs", "Windows agents"),
    "replication": ("Health", "Replication", "Active Directory, SYSVOL and DFS replication", "agents on domain controllers or DFS servers"),
    "agents": ("Health", "Agents", "Agents' versions, and any that have stopped reporting", "agents"),
    "signins": ("Security", "Failed sign-ins", "Failed sign-ins and lockouts in the last 24 hours", "Windows agents"),
    "vulns": ("Security", "Known vulnerabilities", "Devices by their worst known vulnerability", "agents, with vulnerability checks on"),
    "email": ("Security", "Spam and email threats", "Spam and viruses the firewall's email protection caught in the last 24 hours",
              "a Sophos firewall sending its Anti-Spam and Anti-Virus logs by syslog"),
    "firewall": ("Security", "Attacks the firewall blocked", "Intrusion prevention and web server protection in the last 24 hours",
                 "a Sophos firewall sending its IPS and WAF logs by syslog"),
    "defender": ("Security", "Defender", "Detections, old definitions and protection turned off", "Windows agents"),
    "certs": ("Security", "Certificates and licences", "When certificates and firewall licences expire", "agents or HTTPS checks"),
    "software": ("Updates", "Software versions", "Installed programs with a newer version out", "agents, with Other programs' newer versions on"),
    "patches": ("Updates", "Windows updates", "How long since each device last installed updates", "Windows agents"),
    "support": ("Updates", "Windows and Linux versions", "Versions out of support, or ending within 6 months", "agents"),
    "power": ("Network and hardware", "Hardware and power", "Hardware faults, temperatures, and UPSs on battery or low",
              "SNMP on a UPS or server, an iLO, or agents on servers"),
    "printers": ("Network and hardware", "Printer supplies", "Toner, ink and drums, lowest first", "printers read over SNMP"),
    "dhcp": ("Network and hardware", "DHCP scopes", "The fullest DHCP scopes", "an agent on a DHCP server"),
    "vpn": ("Network and hardware", "VPN tunnels", "Tunnels up and down on the firewalls", "a Sophos firewall read over SNMP"),
}
GROUPS = ["Health", "Security", "Updates", "Network and hardware"]
DEFAULT = ["disks", "backups", "certs", "signins"]   # what the Overview showed before the setting (1.138)
SHOW_ROWS = 4
# SNMP and iLO findings that are about the hardware itself, for the Hardware and power card
HARDWARE = re.compile(r"\b(ups|battery|batteries|power|psu|mains|fan|fans|temperature|temp|inlet|cpu|memory|dimm|disk|drive|drives|"
                      r"raid|array|controller|voltage|hardware|chassis|server|ilo|idrac|nas|volume|storage|smart)\b", re.I)
SUPPORT_SOON = 183 * DAY


def chosen(opt) -> list:
    """The cards ticked in Settings, in the order the Settings list has them. Not set yet: the four from 1.138."""
    want = DEFAULT if opt is None else [str(x).strip().lower() for x in opt]
    return [k for k in CARDS if k in want]


def ring(states: list, good: list, items: list, sub: str, what: str, rows: list | None = None) -> dict | None:
    """A ring card from items that each have a "state"; None when there are none."""
    if not items:
        return None
    return {"kind": "ring", "states": states, "good": good, "counts": counts(items, "state"), "total": len(items),
            "sub": sub, "what": what, "rows": rows if rows is not None else []}


def outages(rows: list, now: float, since: float, min_s: int = 120) -> list:
    """A device's outages from its history rows [(ts, ok)] (ok 0: no answer; 1 up; 2 paused or not checked):
    [(start, end or None while still down)], those under min_s seconds left out (one missed ping)."""
    out, start = [], None
    for ts, ok in rows:
        if ok == 0:
            if start is None:
                start = ts
        elif start is not None:
            if ts - start >= min_s:
                out.append((start, ts))
            start = None
    if start is not None and now - start >= min_s:
        out.append((start, None))
    return [o for o in out if (o[1] or now) > since]


def patch_state(days: float | None, pending: bool) -> str:
    if pending:
        return "restart"
    if days is None:
        return "unknown"
    return "old" if days > 60 else "late" if days > 30 else "ok"


def support_state(end: str | None, now: float) -> str:
    """By the date a release's standard security updates end (YYYY-MM-DD): out, soon (within 6 months), ok, unknown."""
    if not end:
        return "unknown"
    try:
        from datetime import datetime, timezone
        t = datetime.strptime(end[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp()
    except ValueError:
        return "unknown"
    return "out" if t <= now else "soon" if t - now <= SUPPORT_SOON else "ok"


def hours(events: list, now: float, n: int = 24, step: int = 3600) -> dict:
    """Counts per hour (or step) for a card's bars, oldest first, the last ending now. events: [timestamp]."""
    vals = [0] * n
    for t in events:
        i = n - 1 - int((now - t) // step)
        if 0 <= i < n:
            vals[i] += 1
    return {"vals": vals, "start": now - n * step, "step": step}


def worst_first(rows: list) -> list:
    order = {"red": 0, "amber": 1, "blue": 2, "grey": 3, "green": 4}
    return sorted(rows, key=lambda r: (order.get(r.get("tone") or "grey", 3), str(r.get("name") or "").lower()))


def vkey(v) -> list:
    """For comparing version strings: 10.2 after 9.8, and numbers before letters."""
    return [(0, int(t), "") if t.isdigit() else (1, 0, t.lower()) for t in re.split(r"(\d+)", str(v or "")) if t]
