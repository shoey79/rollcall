"""Backup windows: when each server was being backed up (owner's request, 4 Dec).

The Windows agent on a Veeam Backup & Replication server reports when each job started (event 110) and when each
VM's task in it finished (event 150): that VM's snapshot is taken and removed in between, and the brief freeze
shows up on the VM as a missed ping, DFS-R "connection interrupted" with its partners, disk resets and so on.
Rollcall keeps eight days of them, matches the VMs to its devices by name, and treats what happens to a device in its
window (plus a few minutes) as expected: labelled and muted, not alerted, as long as it recovers.

Before the Veeam server's next report says a job has started, the window it usually runs in counts too: a VM
backed up at about the same time on at least 3 of the last 7 days."""
import calendar
import re
import statistics
import time

KEEP = 8 * 86400       # history kept
GRACE = 15 * 60        # after a VM's task finished (its snapshot removed): still counts
LEAD = 2 * 60          # before the job's start (clocks differ a little)
USUAL_DAYS = 3         # backed up on this many of the last 7 days at about the same time: its usual window
USUAL_SLACK = 10 * 60  # either side of the usual window
RUNNING_MAX = 24 * 3600


def _utc(v) -> float | None:
    """An agent's UTC time ("2026-12-04T00:03:00Z") as a timestamp."""
    try:
        return float(calendar.timegm(time.strptime(str(v)[:19].replace("T", " "), "%Y-%m-%d %H:%M:%S")))
    except (ValueError, TypeError):
        return None


def vm_key(name: str) -> str:
    return str(name or "").strip().lower()


def short(name: str) -> str:
    """A device or VM name to match on: lower case, without its domain (unless it's an address)."""
    n = str(name or "").strip().lower()
    if re.fullmatch(r"[\d.]+|[0-9a-f:]+", n):
        return n
    return n.split(".")[0] if "." in n and " " not in n else n


def names_of(vm: str) -> set:
    """The names a VM can match a device by: the VM's own name, without its domain, and its first word
    ("FS01 - File server" is FS01)."""
    n = short(vm)
    out = {n}
    first = re.split(r"[\s(]", n, 1)[0]
    if first:
        out.add(short(first))
    return {x for x in out if x}


def new_store() -> dict:
    return {"vms": {}, "running": {}}


def merge(store: dict, src: str, data: dict, now: float) -> bool:
    """A Veeam server's report: its windows (last 36 hours) and the jobs running now. True when anything changed."""
    changed = False
    for w in data.get("windows") or []:
        s, e = _utc(w.get("start")), _utc(w.get("end"))
        if not s or not e or e < s or now - e > KEEP:
            continue
        k = vm_key(w.get("vm"))
        v = store["vms"].setdefault(k, {"name": str(w.get("vm"))[:100], "w": []})
        row = [s, e, str(w.get("job") or "")[:100], str(w.get("state") or "")[:20], src]
        if not any(abs(x[0] - s) < 1 and abs(x[1] - e) < 1 for x in v["w"]):
            v["w"].append(row)
            v["w"].sort(key=lambda x: x[1])
            changed = True
    run = sorted([[str(r.get("job") or "")[:100], _utc(r.get("start"))] for r in data.get("running") or [] if _utc(r.get("start"))],
                 key=lambda r: r[1])
    if store["running"].get(src, {}).get("jobs") != run:
        store["running"][src] = {"jobs": run, "at": now}
        changed = True
    else:
        store["running"][src]["at"] = now
    for k in list(store["vms"]):
        v = store["vms"][k]
        keep = [x for x in v["w"] if now - x[1] <= KEEP]
        if len(keep) != len(v["w"]):
            v["w"], changed = keep, True
        if not keep:
            del store["vms"][k]
    return changed


def index(store: dict) -> dict:
    """{a name a device can match: VM key}."""
    out = {}
    for k, v in store["vms"].items():
        for n in names_of(v.get("name") or k):
            out.setdefault(n, k)
    return out


def windows(store: dict, vk: str, now: float) -> list:
    """A VM's windows, oldest first: [start, end or None while its job is still running, job, state]. A job running
    now that backed this VM up before (and hasn't finished it yet in this run) counts as an open window."""
    v = store["vms"].get(vk)
    if not v:
        return []
    out = [list(x[:4]) for x in v["w"]]
    jobs = {x[2] for x in v["w"] if x[2]}
    for src, r in store["running"].items():
        for job, start in r.get("jobs") or []:
            if job in jobs and now - start < RUNNING_MAX and not any(x[2] == job and x[0] >= start - 60 for x in v["w"]):
                out.append([start, None, job, "Running"])
    return sorted(out, key=lambda x: x[0])


def usual(wins: list, now: float) -> dict | None:
    """The window a VM is usually backed up in (local time of day): started at about the same time on at least
    USUAL_DAYS of the last 7 days. {"start": minutes after midnight, "len": seconds, "job": ...}."""
    recent = [x for x in wins if x[1] and now - x[0] <= 7 * 86400]
    if not recent:
        return None
    mins = [(time.localtime(x[0]).tm_hour * 60 + time.localtime(x[0]).tm_min, x) for x in recent]
    best = None
    for m, _ in mins:   # the time most runs started within 30 minutes of
        near = [(mm, x) for mm, x in mins if min(abs(mm - m), 1440 - abs(mm - m)) <= 30]
        days = {time.strftime("%Y-%m-%d", time.localtime(x[0])) for _, x in near}
        if len(days) >= USUAL_DAYS and (not best or len(days) > best[0]):
            best = (len(days), near)
    if not best:
        return None
    near = best[1]
    start = int(statistics.median(m for m, _ in near))
    length = max(x[1] - x[0] for _, x in near)
    jobs = [x[2] for _, x in near if x[2]]
    return {"start": start, "len": int(length), "job": max(set(jobs), key=jobs.count) if jobs else "", "days": best[0]}


def _usual_spans(u: dict, t: float) -> list:
    """The usual window's occurrences around a time: today's and yesterday's (one can run past midnight)."""
    lt = time.localtime(t)
    midnight = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    out = []
    for d in (-1, 0):
        s = midnight + d * 86400 + u["start"] * 60
        out.append((s - USUAL_SLACK, s + u["len"] + USUAL_SLACK))
    return out


def label_at(wins: list, u: dict | None, t: float, now: float, grace: int = GRACE) -> str | None:
    """Why the device was being backed up at time t, or None: "<job> backup" for a window Veeam reported (or a job
    running now), "usual backup time (<job>)" for its usual window."""
    for s, e, job, _st in reversed(wins):
        end = (e if e else now) + grace
        if s - LEAD <= t <= end:
            return f"{job} backup" if job else "backup"
    if u:
        for s, e in _usual_spans(u, t):
            if s <= t <= e + grace:
                return f"usual backup time ({u['job']})" if u.get("job") else "usual backup time"
    return None


def describe(wins: list, u: dict | None, now: float) -> dict:
    """For the device's details: the window now (if any), the last one, the usual time, and the last 8 days'."""
    last = next((x for x in reversed(wins) if x[1]), None)
    running = next((x for x in wins if not x[1]), None)
    fmt = lambda m: f"{m // 60:02d}:{m % 60:02d}"  # noqa: E731
    return {"running": {"job": running[2], "start": running[0]} if running else None,
            "last": {"start": last[0], "end": last[1], "job": last[2], "state": last[3]} if last else None,
            "usual": {"from": fmt(u["start"]), "to": fmt((u["start"] + u["len"] // 60) % 1440), "job": u["job"], "days": u["days"]} if u else None,
            "windows": [[x[0], x[1] or now, x[2]] for x in wins if (x[1] or now) >= now - KEEP]}
