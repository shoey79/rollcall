"""Rollcall's own security (1.149, owner 29 Dec, from security-check-ha: "Go for 1-6"):

- Home Assistant itself as a device: its updates, Supervisor's health, its backups and its add-ons' protection mode
  (ha_* below), read from Home Assistant and Supervisor and never changed;
- repeated bad logins to Rollcall's agent port (BadLogins): 10 or more from one address in 10 minutes is an alert, and
  that address is refused for a while (a setting, 1 hour by default; never an approved agent's own address);
- lockdown (lockdown_*): remote control, actions and the API off for 1, 6 or 24 hours, then back as they were;
- API keys nobody has used for 90 days (stale_keys);
- acknowledging with a reason (ACK_REASONS);
- a security score per area and overall (score), counting only the checks a device can do.

Pure: no network, no clock of its own (now is passed in), so it can be tested on its own.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone

DAY = 86400

# -- API keys nobody uses ------------------------------------------------------------------------------------------
STALE_DAYS = 90


def stale_keys(keys: list, now: float) -> list:
    """The keys not used for STALE_DAYS (or never used, and made that long ago), oldest first."""
    out = []
    for k in keys or []:
        last = float(k.get("last_used") or 0) or float(k.get("made") or 0)
        if last and now - last > STALE_DAYS * DAY:
            out.append({**k, "unused_days": int((now - last) // DAY), "never": not k.get("last_used")})
    return sorted(out, key=lambda k: -k["unused_days"])


def keys_check(keys: list, now: float) -> tuple:
    """For the Home Assistant device's "API keys" check: (level, detail)."""
    st = stale_keys(keys, now)
    if not st:
        return "ok", (f"{len(keys)} key{'s' if len(keys) != 1 else ''}, all used in the last {STALE_DAYS} days" if keys else "No API keys")
    names = ", ".join(f"{k.get('name') or 'a key'} ({'never used' if k['never'] else str(k['unused_days']) + ' days'})" for k in st[:4])
    return "warn", (f"{len(st)} API key{'s' if len(st) != 1 else ''} not used for over {STALE_DAYS} days: {names}. "
                    "Remove them in Settings, API, unless something needs them")


# -- repeated bad logins -------------------------------------------------------------------------------------------
BAD_WINDOW = 600          # 10 minutes
BAD_LIMIT = 10            # this many from one address in BAD_WINDOW is an alert
BAD_KEEP = 24 * 3600      # an alert stays on the check this long after its last attempt
MAX_ADDRESSES = 5000     # at most this many addresses tracked at once (review R149-03): the oldest quiet ones go first
MAX_ALERTS = 1000
MANY = "(many addresses)"   # wrong logins spread over many addresses (review R149-03): alerted, nothing to refuse
MANY_LIMIT = 300         # this many from all addresses together in BAD_WINDOW
BLOCK_CHOICES = (0, 15, 60, 1440)   # minutes an address is refused for: off, 15 min, 1 hour (default), 24 hours
KIND_WORDS = {"agent": ("wrong agent token", "wrong agent tokens"), "enrol": ("wrong enrolment key", "wrong enrolment keys"),
              "api": ("wrong API key", "wrong API keys")}


class BadLogins:
    """Wrong agent tokens, enrolment keys and API keys, by address. Kept in memory: a restart starts afresh."""

    def __init__(self):
        self.hits: dict[str, list] = {}       # address -> [(time, kind)], the last BAD_WINDOW
        self.alerts: dict[str, dict] = {}     # address -> {"first", "last", "n", "kinds": {kind: n}, "until"}
        self.all: list = []                   # every attempt's (time, kind), the last BAD_WINDOW: for MANY

    def record(self, ip: str, kind: str, now: float, block_min: int, trusted: bool = False) -> dict | None:
        """One bad attempt. Returns the alert when this one takes the address over BAD_LIMIT (once per alert), or when
        attempts from every address together go over MANY_LIMIT. `trusted` is kept for callers but no longer exempts an
        address (review R149-02): an approved agent is let in by its token instead (see token_ok in the guard)."""
        if not ip or kind not in KIND_WORDS:
            return None
        self.all = [x for x in self.all if now - x[0] < BAD_WINDOW][-(MANY_LIMIT * 4):] + [(now, kind)]
        if ip not in self.hits and len(self.hits) >= MAX_ADDRESSES:
            self._evict(now)
        h = [x for x in self.hits.get(ip, []) if now - x[0] < BAD_WINDOW] + [(now, kind)]
        self.hits[ip] = h[-200:]
        many = self._many(now)
        a = self.alerts.get(ip)
        if a and now - a["last"] < BAD_WINDOW:   # the same burst: counted on
            a["last"], a["n"] = now, a["n"] + 1
            a["kinds"][kind] = a["kinds"].get(kind, 0) + 1
            if block_min:
                a["until"] = max(a.get("until") or 0, now + block_min * 60)
            return many
        if len(h) < BAD_LIMIT:
            return many
        kinds: dict[str, int] = {}
        for _, k in h:
            kinds[k] = kinds.get(k, 0) + 1
        a = {"ip": ip, "first": h[0][0], "last": now, "n": len(h), "kinds": kinds,
             "until": (now + block_min * 60) if block_min else 0}
        self._keep(ip, a, now)
        return a

    def _many(self, now: float) -> dict | None:
        """Wrong logins from every address together over MANY_LIMIT: a spread-out attempt. One alert per burst."""
        if len(self.all) < MANY_LIMIT:
            return None
        a = self.alerts.get(MANY)
        kinds: dict[str, int] = {}
        for _, k in self.all:
            kinds[k] = kinds.get(k, 0) + 1
        if a and now - a["last"] < BAD_WINDOW:
            a.update(last=now, n=len(self.all), kinds=kinds)
            return None
        a = {"ip": MANY, "first": self.all[0][0], "last": now, "n": len(self.all), "kinds": kinds, "until": 0}
        self._keep(MANY, a, now)
        return a

    def _keep(self, ip: str, a: dict, now: float) -> None:
        if ip not in self.alerts and len(self.alerts) >= MAX_ALERTS:
            # the oldest that isn't refusing anyone goes; refused addresses stay refused
            quiet = [k for k, v in self.alerts.items() if not self.refused(k, now)]
            if quiet:
                self.alerts.pop(min(quiet, key=lambda k: self.alerts[k]["last"]), None)
        self.alerts[ip] = a

    def _evict(self, now: float) -> None:
        """Make room: expired addresses first, then the oldest quiet tenth (never one being refused)."""
        for k in [k for k, v in self.hits.items() if not v or now - v[-1][0] >= BAD_WINDOW]:
            self.hits.pop(k, None)
        if len(self.hits) >= MAX_ADDRESSES:
            old = sorted((k for k in self.hits if not self.refused(k, now)), key=lambda k: self.hits[k][-1][0])
            for k in old[:max(1, MAX_ADDRESSES // 10)]:
                self.hits.pop(k, None)

    def refused(self, ip: str, now: float) -> bool:
        a = self.alerts.get(ip)
        return bool(a and a.get("until") and now < a["until"])

    def let_in(self, ip: str) -> bool:
        a = self.alerts.get(ip)
        if not a:
            return False
        a["until"] = 0
        return True

    def tidy(self, now: float) -> None:
        for ip in [k for k, v in self.hits.items() if not v or now - v[-1][0] > BAD_WINDOW]:
            self.hits.pop(ip, None)
        for ip in [k for k, a in self.alerts.items() if now - a["last"] > BAD_KEEP and not self.refused(k, now)]:
            self.alerts.pop(ip, None)

    def current(self, now: float) -> list:
        self.tidy(now)
        return sorted(self.alerts.values(), key=lambda a: -a["last"])


def bad_words(a: dict) -> str:
    """'14 wrong agent tokens and 2 wrong API keys'"""
    parts = [f"{n} {KIND_WORDS[k][0] if n == 1 else KIND_WORDS[k][1]}" for k, n in sorted(a["kinds"].items(), key=lambda kv: -kv[1])]
    return " and ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def logins_check(alerts: list, now: float, tz=None) -> tuple:
    """For the Home Assistant device's "Logins to Rollcall" check: (level, detail). Red for agent tokens or enrolment
    keys (someone probing the agent port), amber for API keys alone (often an old key left in a script)."""
    if not alerts:
        return "ok", f"No address has had {BAD_LIMIT} or more wrong logins in {BAD_WINDOW // 60} minutes in the last day"
    hm = (lambda t: datetime.fromtimestamp(t, tz or timezone.utc).strftime("%H:%M"))
    bits = []
    for a in alerts[:3]:
        s = f"{bad_words(a)} from {a['ip']} ({hm(a['first'])} to {hm(a['last'])})"
        if a.get("until") and now < a["until"]:
            s += f", refused until {hm(a['until'])} (Settings, API, lets it in again)"
        if a["ip"] == MANY:
            s = f"{bad_words(a)} from many addresses ({hm(a['first'])} to {hm(a['last'])})"
        bits.append(s)
    level = "crit" if any(set(a["kinds"]) - {"api"} for a in alerts) else "warn"
    return level, "; ".join(bits)


# -- lockdown ------------------------------------------------------------------------------------------------------
LOCK_HOURS = (1, 6, 24)


def lockdown_on(lock: dict | None, now: float) -> bool:
    return bool(lock and float(lock.get("until") or 0) > now)


def lockdown_left(lock: dict | None, now: float) -> str:
    s = max(0, int(float((lock or {}).get("until") or 0) - now))
    h, m = s // 3600, (s % 3600) // 60
    return f"{h} h {m} min" if h else f"{max(m, 1)} min"


# -- acknowledging with a reason -----------------------------------------------------------------------------------
# na: doesn't apply here (grey, counts as passed); held: held back on purpose (no alerts, no score hit); risk: accepted
# risk or fixing it later (no alerts, still counts against the score). An acknowledgement without one (made before
# 1.149) counts as passed, as it always has.
ACK_REASONS = {"na": "Doesn't apply here", "held": "Held back on purpose", "risk": "Accepted risk or fixing it later"}
ACK_PASSES = ("na", "held", "")


# -- security score ------------------------------------------------------------------------------------------------
# Which checks count, by area. Only checks a device actually has count: one it can't do (BitLocker on a Mac, Defender
# on Linux) isn't in its report, so it's never held against it. Grey (unknown, not checked yet) doesn't count either.
AREAS = (
    ("updates", "Updates", ("updates", "mecm", "browsers", "featureupd", "vulns", "wordpress", "action1", "ha_updates")),
    ("antivirus", "Antivirus", ("defender",)),
    ("encryption", "Disk encryption", ("bitlocker",)),
    ("accounts", "Accounts and passwords", ("secrets", "laps", "privileged", "domain", "ha_apikeys", "ha_logins")),
    ("network", "Network and TLS", ("tls", "certs", "machinekeys", "fixes")),
    ("backups", "Backups", ("backups", "pbs", "ha_backups")),
    ("compromise", "Compromise check", ("compromise", "integrity", "sfc", "macsec", "ha_addons", "ha_health")),
)
AREA_OF = {k: a for a, _, ks in AREAS for k in ks}


def device_score(checks: list) -> dict:
    """checks: [{"key" (without agent_), "status": green|amber|red|..., "acked": bool, "reason": ""|na|held|risk,
    "label", "detail"}]. Returns {"score": 0-100 or None, "areas": {area: [passed, counted]}, "gaps": [label...]}."""
    areas: dict[str, list] = {}
    gaps = []
    for c in checks:
        area = AREA_OF.get(c.get("key"))
        st = c.get("status")
        if not area or st not in ("green", "amber", "red"):
            continue
        ok = st == "green" and (not c.get("acked") or c.get("reason", "") in ACK_PASSES)
        a = areas.setdefault(area, [0, 0])
        a[0] += ok
        a[1] += 1
        if not ok:
            gaps.append((0 if st == "red" else 1, c.get("label") or c["key"], c.get("detail") or "", area))
    passed, counted = sum(a[0] for a in areas.values()), sum(a[1] for a in areas.values())
    return {"score": round(100 * passed / counted) if counted else None, "areas": areas,
            "gaps": [{"area": g[3], "text": f"{g[1]}: {g[2]}" if g[2] else g[1]} for g in sorted(gaps)][:12]}


def overall(devices: list) -> dict:
    """devices: device_score() results. Each area and the whole, as passed / counted over every device."""
    areas = {}
    for d in devices:
        for k, (p, n) in d["areas"].items():
            a = areas.setdefault(k, [0, 0])
            a[0] += p
            a[1] += n
    passed, counted = sum(a[0] for a in areas.values()), sum(a[1] for a in areas.values())
    return {"score": round(100 * passed / counted) if counted else None, "devices": sum(1 for d in devices if d["score"] is not None),
            "areas": [{"key": k, "label": lbl, "score": round(100 * areas[k][0] / areas[k][1]), "passed": areas[k][0], "counted": areas[k][1]}
                      for k, lbl, _ in AREAS if areas.get(k) and areas[k][1]]}


# -- Home Assistant itself -----------------------------------------------------------------------------------------
HA_PARTS = {"updates": "Updates", "health": "Supervisor", "backups": "Backups", "addons": "Add-on protection",
            "logins": "Logins to Rollcall", "apikeys": "API keys"}
LOCAL_AGENTS = ("backup.local", "hassio.local")
BACKUP_AMBER_DAYS, BACKUP_RED_DAYS = 2, 7


def ha_updates(states: dict) -> tuple:
    """update.* entities that are on: Core, OS, Supervisor, add-ons, HACS, devices. Skipped versions are off."""
    on = []
    for eid, st in (states or {}).items():
        if not str(eid).startswith("update.") or (st or {}).get("state") != "on":
            continue
        at = st.get("attributes") or {}
        name = at.get("title") or at.get("friendly_name") or eid.split(".", 1)[1].replace("_", " ")
        on.append(f"{name} {at.get('latest_version') or ''}".strip())
    if not on:
        return "ok", "Everything up to date (Core, OS, Supervisor, add-ons and integrations)"
    on.sort()
    return "warn", f"{len(on)} waiting: {', '.join(on[:6])}{'…' if len(on) > 6 else ''}"


def ha_health(info: dict | None, resolution: dict | None) -> tuple:
    if info is None:
        return "warn", "Couldn't read Supervisor (only Home Assistant OS and Supervised installs have it)"
    bad = []
    if info.get("healthy") is False:
        why = ", ".join(str(x).replace("_", " ") for x in (resolution or {}).get("unhealthy") or [])
        bad.append("unhealthy" + (f" ({why})" if why else ""))
    if info.get("supported") is False:
        why = ", ".join(str(x).replace("_", " ") for x in (resolution or {}).get("unsupported") or [])
        bad.append("unsupported" + (f" ({why})" if why else ""))
    if bad:
        return "crit" if info.get("healthy") is False else "warn", "Supervisor reports this system " + " and ".join(bad)
    return "ok", "Healthy and supported"


def _when(v) -> float | None:
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


def _where(agent: str) -> str:
    """A backup location in words: this machine, Home Assistant Cloud, or the location's own name."""
    if agent in LOCAL_AGENTS:
        return "this machine"
    if agent.startswith("cloud."):
        return "Home Assistant Cloud"
    return agent.split(".", 1)[-1].replace("_", " ")


def ha_backups(info: dict | None, config: dict | None, now: float) -> tuple:
    """Home Assistant's backup integration (backup/info, backup/config/info): automatic, recent, encrypted in every
    location, and kept somewhere other than this machine."""
    if info is None:
        return "warn", "Couldn't read Home Assistant's backups"
    bk = [b for b in info.get("backups") or [] if _when(b.get("date"))]
    cfg = (config or {}).get("config") or {}
    auto = bool(cfg.get("automatic_backups_configured")) and ((cfg.get("schedule") or {}).get("recurrence") or "never") != "never"
    if not bk:
        return "crit", "No backups" + ("" if auto else ", and automatic backups aren't set up")
    newest = max(bk, key=lambda b: _when(b["date"]))
    age = (now - _when(newest["date"])) / DAY
    agents = newest.get("agents") or {}
    off = [a for a in agents if a not in LOCAL_AGENTS]
    plain = [a for a, v in agents.items() if isinstance(v, dict) and v.get("protected") is False]
    days = "today" if age < 1 else f"{int(age)} day{'s' if int(age) != 1 else ''} ago"
    bad, level = [], "ok"
    if age > BACKUP_AMBER_DAYS:
        bad.append(f"the newest backup is from {days}")
        level = "crit" if age > BACKUP_RED_DAYS else "warn"
    if not auto:
        bad.append("automatic backups aren't set up")
    if not off:
        bad.append("backups are kept only on this machine (add a location elsewhere: a NAS, cloud storage or Home Assistant Cloud)")
    if plain:
        bad.append("not encrypted on " + ", ".join(_where(a) for a in plain))
    if bad:
        level = level if level == "crit" else "warn"
        text = "; ".join(bad)
        return level, text[0].upper() + text[1:]
    return "ok", f"Newest {days}, on {', '.join(_where(a) for a in agents)}; automatic and encrypted"


def ha_addons(addons: list | None, self_slug: str = "") -> tuple:
    """Add-ons with Protection mode off (they can reach the whole machine)."""
    if addons is None or (addons and all(a.get("protected") is None for a in addons)):
        # Supervisor only lets an add-on with more access than Rollcall asks for read other add-ons' settings: greyed,
        # never counted against Home Assistant (owner, 30 Dec: "it seems RC cannot read HA fully")
        return "unread", ("Supervisor doesn't let Rollcall read other add-ons' Protection mode (it would need more access "
                          "to Home Assistant than Rollcall asks for). Check it under Settings, Add-ons, each add-on's Info tab")
    off = sorted(a.get("name") or a.get("slug") for a in addons if a.get("protected") is False and a.get("slug") != self_slug)
    if not off:
        return "ok", f"Protection mode on for all {len(addons)} add-on{'s' if len(addons) != 1 else ''}"
    return "warn", (f"Protection mode off for {', '.join(off[:5])}{'…' if len(off) > 5 else ''}: "
                    "that lets an add-on reach the whole machine. Turn it back on unless it needs that")


def now() -> float:
    return time.time()
