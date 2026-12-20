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


def disk_forecast(daily_used: list, size: float, now: float) -> dict | None:
    """How soon one drive fills, from its daily used figures [[ts, avg, lo, hi], ...] (metrics.query with a day's step).

    Only the time since the last big clean-up counts (a day-on-day drop of over 5% of the drive), so freeing space
    doesn't make a drive look as if it's shrinking for months. state: soon (full within 30 days), watch (90), later
    (two years), steady (not growing, or not within two years), new (under a week of history). None for small partitions.
    """
    if not size or size < DISK_MIN_GB:
        return None
    pts = [(p[0] / DAY, p[1]) for p in daily_used or [] if p[1] is not None]
    start = 0
    for i in range(1, len(pts)):
        if pts[i - 1][1] - pts[i][1] > size * 0.05:
            start = i
    pts = pts[start:]
    used = pts[-1][1] if pts else None
    base = {"used": round(used, 1) if used is not None else None, "size": round(size, 1),
            "pct": round(used / size * 100, 1) if used is not None else None, "rate": None, "days": None}
    if len(pts) < DISK_MIN_DAYS or pts[-1][0] - pts[0][0] < DISK_MIN_DAYS - 1:
        return {**base, "state": "new"}
    rate = _fit(pts)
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
    total, top, locks, devices = 0, {}, {}, 0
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
                k = (str(t.get("account") or "?"), str(t.get("source") or ""))
                x = top.setdefault(k, {"account": k[0], "source": k[1], "count": 0, "device": h["name"], "key": h["key"]})
                x["count"] += int(t.get("count") or 0)
        for s in h.get("security") or []:
            if s.get("id") == 4740 and now - (s.get("_rx") or 0) < DAY:
                locks.setdefault((str(s.get("account") or "").lower(), str(s.get("time") or "")),
                                 {"account": str(s.get("account") or ""), "source": str(s.get("source") or ""), "key": h["key"]})
        total += n_dev
        devices += 1 if n_dev else 0
    out = {"total": total, "hours": hours, "lockouts": len(locks), "devices": devices}
    if detail:
        locked = {l["account"].lower() for l in locks.values()}
        out["top"] = [{**t, "locked": t["account"].lower() in locked} for t in sorted(top.values(), key=lambda t: -t["count"])[:3]]
        out["locked"] = sorted({l["account"] for l in locks.values()})[:5]
    return out
