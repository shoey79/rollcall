"""One search over every log Rollcall keeps: what agents report (Windows events, security events, failed logons,
Defender detections), other event logs brought in (AppLocker and the like), syslog, and Sophos mail and attacks.

Agents' events were only kept in memory for 24 hours, for each device's own page; they're also written here
(table agent_log) for history_days, so they can be searched across devices and further back.

The search box takes plain words (all must match), "quoted phrases", -words to leave out, and:
  id:4625  id:8003,8004   device:PC01   user:jbloggs   level:error   log:applocker   source:syslog
Admins see everything; editors everything but security events and failed logons (as on each device's page).
"""
from __future__ import annotations

import csv
import io
import json
import re
import sqlite3
import time
from collections import Counter, deque

import eventlogs
import sophoslog
import dbprune

DAY = 86400
SCAN = 20000  # most rows read from each source per search, newest first

# source key: (label, admins only)
SOURCES = {
    "events": ("Windows events", False),
    "eventlogs": ("Other event logs", False),
    "security": ("Security", True),
    "defender": ("Defender", False),
    "syslog": ("Syslog", False),
    "firewall": ("Firewall", False),
}
LEVELS = ("critical", "error", "warning", "information", "verbose")
_LEVEL_WORD = {"crit": "critical", "critical": "critical", "fatal": "critical", "err": "error", "error": "error",
               "errors": "error", "warn": "warning", "warning": "warning", "warnings": "warning", "info": "information",
               "information": "information", "informational": "information", "verbose": "verbose", "debug": "verbose",
               "audit": "information"}
_SYSLOG_LEVEL = {0: "critical", 1: "critical", 2: "critical", 3: "error", 4: "warning", 5: "information", 6: "information", 7: "verbose"}
_KEYS = {"id": "ids", "ids": "ids", "event": "ids", "eventid": "ids", "device": "devices", "host": "devices",
         "computer": "devices", "user": "users", "account": "users", "level": "levels", "log": "logs",
         "source": "sources", "src": "sources", "from": "sources"}
_SOURCE_WORD = {"events": "events", "event": "events", "windows": "events", "system": "events", "application": "events",
                "eventlogs": "eventlogs", "eventlog": "eventlogs", "other": "eventlogs", "applocker": "eventlogs",
                "security": "security", "logons": "security", "logon": "security", "defender": "defender",
                "av": "defender", "syslog": "syslog", "firewall": "firewall", "sophos": "firewall", "mail": "firewall",
                "attacks": "firewall"}


class AgentLog:
    """What agents report about their events, security events, failed logons and Defender, kept for history_days."""

    KINDS = {"events": "events", "security": "security", "failed_logons": "security", "detections": "defender"}

    def __init__(self, db: sqlite3.Connection, per_host: int = 50000):
        self.db, self.per_host = db, per_host
        db.execute("CREATE TABLE IF NOT EXISTS agent_log (id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL,"
                   " kind TEXT NOT NULL, eid INTEGER NOT NULL DEFAULT 0, data TEXT NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_log ON agent_log(ts)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_agent_log_host ON agent_log(host, ts)")
        db.commit()
        self.pending: deque = deque()
        self.added = 0

    def add(self, host: str, kind: str, items: list, received: float) -> None:
        """kind as in an agent's history: events, security, failed_logons or detections."""
        for i in items or []:
            if not isinstance(i, dict) or i.get("elog"):
                continue  # an alert from another event log: kept there already
            d = {k: v for k, v in i.items() if not k.startswith("_") and k not in ("alert", "filter_id")}
            if kind == "failed_logons":
                d = {"count": i.get("count"), "top": i.get("top") or []}
            ts = _ts(str(i.get("time") or "")) or received
            try:
                eid = int(i.get("id") or 0)
            except (TypeError, ValueError):
                eid = 0
            self.pending.append((host, ts, kind, eid, json.dumps(d, separators=(",", ":"), default=str)[:6000]))
        while len(self.pending) > 50000:
            self.pending.popleft()

    def flush(self) -> None:
        if not self.pending:
            return
        rows = list(self.pending)
        self.pending.clear()
        self.db.executemany("INSERT INTO agent_log (host, ts, kind, eid, data) VALUES (?, ?, ?, ?, ?)", rows)
        self.db.commit()
        self.added += len(rows)
        if self.added > 5000:
            self.added = 0
            for (h,) in self.db.execute("SELECT host FROM agent_log GROUP BY host HAVING COUNT(*) > ?", (self.per_host,)).fetchall():
                self.db.execute("DELETE FROM agent_log WHERE host = ? AND id <= (SELECT id FROM agent_log WHERE host = ?"
                                " ORDER BY id DESC LIMIT 1 OFFSET ?)", (h, h, self.per_host))
            self.db.commit()

    def rename(self, old: str, new: str) -> None:
        self.flush()
        self.db.execute("UPDATE agent_log SET host = ? WHERE host = ?", (new, old))
        self.db.commit()

    def clear(self, host: str | None = None) -> None:
        self.flush()
        self.db.execute("DELETE FROM agent_log" + (" WHERE host = ?" if host else ""), (host,) if host else ())
        self.db.commit()

    def prune(self, before: float) -> None:
        self.flush()
        dbprune.prune(self.db, "agent_log", before)

    def prune_steps(self, before: float):
        """The same, a committed batch per step, for the hourly clean-up to give other work a turn between."""
        self.flush()
        return dbprune.steps(self.db, "agent_log", before)


def _ts(s: str) -> float | None:
    import calendar
    try:
        return float(calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))) if s else None
    except ValueError:
        return None


# -- the search box ---------------------------------------------------------------------------------------------

_TOKEN = re.compile(r'-?(?:[A-Za-z]+:)?"[^"]*"?|\S+')


def parse(q: str) -> dict:
    """The search box as filters. Unknown key:value pairs are searched as text."""
    out = {"words": [], "not": [], "ids": set(), "devices": [], "users": [], "levels": set(), "logs": [], "sources": set(),
           "bad": []}
    # key:"two words", "a phrase", or anything up to a space; backslashes kept (CONTOSO\user1)
    parts = []
    for m in _TOKEN.finditer(q or ""):
        t = m.group(0)
        t = re.sub(r'^(-?(?:[A-Za-z]+:)?)"(.*?)"?$', r"\1\2", t) if '"' in t else t
        parts += t.split() if t.count('"') else [t]
    for p in parts[:40]:
        p = p.strip()
        if not p:
            continue
        neg = p.startswith("-") and len(p) > 1
        body = p[1:] if neg else p
        m = re.match(r"^([A-Za-z]+):(.+)$", body)
        key = _KEYS.get(m.group(1).lower()) if m else None
        if not key:
            (out["not"] if neg else out["words"]).append(body.lower())
            continue
        vals = [v.strip() for v in m.group(2).split(",") if v.strip()]
        if key == "ids":
            for v in vals:
                if re.fullmatch(r"\d{1,6}", v):
                    out["ids"].add(int(v))
                else:
                    out["bad"].append(f"{v} isn't an event ID")
        elif key == "levels":
            for v in vals:
                lv = _LEVEL_WORD.get(v.lower())
                if lv:
                    out["levels"].add(lv)
                else:
                    out["bad"].append(f"{v} isn't a level (critical, error, warning, information)")
        elif key == "sources":
            for v in vals:
                s = _SOURCE_WORD.get(v.lower())
                if s:
                    out["sources"].add(s)
                else:
                    out["bad"].append(f"{v} isn't a source ({', '.join(SOURCES)})")
        else:
            out[key].extend(v.lower() for v in vals)
    if "error" in out["levels"]:
        out["levels"].add("critical")  # errors include critical ones
    return out


def _like(word: str) -> str:
    """A LIKE pattern for a word inside JSON text (backslashes and quotes as JSON writes them)."""
    w = json.dumps(word)[1:-1]
    return "%" + w.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


# -- every source as the same row ------------------------------------------------------------------------------

def _row(ts, host, src, log, eid, level, user, message, fields=None) -> dict:
    return {"ts": ts, "host": host, "src": src, "log": log or "", "id": eid or 0, "level": level or "information",
            "user": user or "", "message": message or "", "fields": fields or {}}


def _level(s: str) -> str:
    return _LEVEL_WORD.get((s or "").strip().lower(), "information")


def _agent_rows(db, since, until, hosts, f, kinds):
    sql, args = "SELECT ts, host, kind, eid, data FROM agent_log WHERE ts >= ? AND ts <= ?", [since, until]
    sql, args = _common(sql, args, hosts, f, "eid", "data")
    sql += f" AND kind IN ({','.join('?' * len(kinds))}) ORDER BY ts DESC LIMIT ?"
    args += list(kinds) + [SCAN]
    for ts, host, kind, eid, data in db.execute(sql, args):
        try:
            d = json.loads(data)
        except ValueError:
            continue
        if kind == "events":
            yield _row(ts, host, "events", d.get("log") or "", eid, _level(d.get("level")), d.get("user"), d.get("message"),
                       {"Source": d.get("source") or ""})
        elif kind == "security":
            acct = d.get("account") or ""
            bits = [d.get("what") or f"Event {eid}", acct]
            if d.get("group"):
                bits.append(f"in {d['group']}")
            if d.get("by"):
                bits.append(f"by {d['by']}")
            if d.get("source"):
                bits.append(f"from {d['source']}")
            yield _row(ts, host, "security", "Security", eid, "information", acct, " ".join(b for b in bits if b),
                       {k: str(v) for k, v in d.items() if k in ("what", "account", "group", "by", "source") and v})
        elif kind == "failed_logons":
            top = d.get("top") or []
            who = ", ".join(f"{t.get('account') or '?'} from {t.get('source') or '?'} ({t.get('count')}"
                            f"{', ' + t['reason'] if t.get('reason') else ''})" for t in top[:5])
            yield _row(ts, host, "security", "Failed logons", 4625, "warning", (top[0].get("account") if top else "") or "",
                       f"{d.get('count')} failed logons: {who}", {"Accounts": ", ".join(t.get("account") or "" for t in top)})
        elif kind == "detections":
            ok = d.get("action_success", True)
            yield _row(ts, host, "defender", "Defender", 0, "warning" if ok else "error", d.get("user") or "",
                       f"{d.get('threat') or 'Threat'}: {d.get('resource') or ''} ({'dealt with' if ok else 'not removed'})",
                       {k: str(v) for k, v in d.items() if v not in (None, "")})


def _elog_rows(db, since, until, hosts, f):
    sql, args = "SELECT ts, host, log, eid, data FROM elog_events WHERE ts >= ? AND ts <= ?", [since, until]
    sql, args = _common(sql, args, hosts, f, "eid", "data", "log")
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(SCAN)
    for ts, host, log, eid, data in db.execute(sql, args):
        try:
            d = json.loads(data)
        except ValueError:
            continue
        fields = {"Source": d.get("source") or "", **(d.get("fields") or {})}
        yield _row(ts, host, "eventlogs", log, eid, _level(d.get("level")), d.get("user"), d.get("message"), fields)


def _syslog_rows(db, since, until, hosts, f, fw: bool):
    if f["ids"] or f["users"]:
        return  # syslog has no event IDs or users
    sql, args = "SELECT ts, host, sev, app, msg FROM syslog WHERE ts >= ? AND ts <= ?", [since, until]
    if f["logs"]:  # its program, shown as the log
        sql += " AND (" + " OR ".join("app LIKE ? ESCAPE '\\'" for _ in f["logs"]) + ")"
        args += ["%" + lg.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" for lg in f["logs"]]
    if hosts is not None:
        sql += f" AND host IN ({','.join('?' * len(hosts))})"
        args += list(hosts)
    for w in f["words"]:
        like = "%" + w.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
        sql += " AND (msg LIKE ? ESCAPE '\\' OR app LIKE ? ESCAPE '\\')"
        args += [like, like]
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(SCAN)
    for ts, host, sev, app, msg in db.execute(sql, args):
        if fw and "log_type=" in (msg or "") and sophoslog.event(msg):
            continue  # a Sophos mail or attack line: it's under Firewall, in full
        yield _row(ts, host, "syslog", app or "", 0, _SYSLOG_LEVEL.get(sev, "information"), "", msg, {"Program": app or ""} if app else {})


def _fw_rows(db, since, until, hosts, f):
    if f["ids"]:
        return
    sql, args = "SELECT ts, host, kind, data FROM fw_events WHERE ts >= ? AND ts <= ?", [since, until]
    sql, args = _common(sql, args, hosts, {**f, "ids": set()}, None, "data")
    sql += " ORDER BY ts DESC LIMIT ?"
    args.append(SCAN)
    for ts, host, kind, data in db.execute(sql, args):
        try:
            d = json.loads(data)
        except ValueError:
            continue
        yield fw_row(ts, host, kind, d)


def fw_row(ts, host, kind: str, d: dict) -> dict:
    """A Sophos mail or attack event as a row (also for hide rules, on the device's own Logs tab)."""
    if kind == "mail":
        msg = f"{d.get('kind') or 'Mail'} {d.get('action') or ''}: {d.get('subject') or '(no subject)'} from {d.get('sender') or '?'} to {d.get('recipient') or '?'}"
        if d.get("reason"):
            msg += f" ({d['reason']})"
        return _row(ts, host, "firewall", "Mail", 0, "information", d.get("recipient"), msg, {k: str(v) for k, v in d.items() if v})
    where = f"{d.get('src_ip') or '?'}{' (' + d['src_country'] + ')' if d.get('src_country') else ''}"
    to = f"{d.get('dst_ip') or ''}{':' + d['dst_port'] if d.get('dst_port') else ''}"
    return _row(ts, host, "firewall", f"Attacks ({d.get('kind') or 'IPS'})", 0, "warning",
                "", f"{d.get('message') or 'Attack'} from {where}{' to ' + to if to else ''} ({d.get('action') or ''})",
                {k: str(v) for k, v in d.items() if v})


def _common(sql, args, hosts, f, idcol, datacol, logcol=None):
    if f["users"]:  # in the data, so the database finds them however far back (checked again on the row)
        sql += " AND (" + " OR ".join(f"{datacol} LIKE ? ESCAPE '\\'" for _ in f["users"]) + ")"
        args += [_like(u) for u in f["users"]]
    if f["logs"] and logcol:  # stored as a column; for the rest the log is worked out from the row (checked there)
        sql += " AND (" + " OR ".join(f"{logcol} LIKE ? ESCAPE '\\'" for _ in f["logs"]) + ")"
        args += ["%" + lg.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%" for lg in f["logs"]]
    if hosts is not None:
        sql += f" AND host IN ({','.join('?' * len(hosts))})"
        args += list(hosts)
    if idcol and f["ids"]:
        sql += f" AND {idcol} IN ({','.join('?' * len(f['ids']))})"
        args += sorted(f["ids"])
    for w in f["words"]:
        sql += f" AND {datacol} LIKE ? ESCAPE '\\'"
        args.append(_like(w))
    return sql, args


def _text(r: dict, name: str) -> str:
    return " ".join([name, r["log"], str(r["id"] or ""), r["user"], r["message"], *map(str, r["fields"].values())]).lower()


def search(db: sqlite3.Connection, names: dict, q: str = "", since: float = 0, until: float | None = None,
           sources: set | None = None, levels: set | None = None, admin: bool = False, limit: int = 500,
           now: float | None = None, rules: list | None = None, show_hidden: bool = False, pick: dict | None = None) -> dict:
    """names: host key -> device name, for the devices that exist. Returns the newest rows (up to limit), how many
    matched, and summaries over all that matched. rules: hide rules (hidden unless show_hidden, and counted).
    pick: the tick boxes, {"inc": {facet: [values]}, "exc": {facet: [values]}} (facets: see FACETS)."""
    now = now or time.time()
    until = until or now
    f = parse(q)
    want = set(SOURCES) if not sources else set(sources) & set(SOURCES)
    if f["sources"]:
        want &= f["sources"]
    hidden = {s for s, (_, adm) in SOURCES.items() if adm and not admin}
    want -= hidden
    chips = set(levels or ())
    if "error" in chips:
        chips.add("critical")
    lv = chips & f["levels"] if chips and f["levels"] else chips | f["levels"]  # both given: only what's in both
    if (chips or f["levels"]) and not lv:
        return _empty(f, want, hidden, "The levels ticked and the level: in the search don't overlap")
    hosts = None
    if f["devices"]:
        hosts = {k for k, n in names.items() if any(d in n.lower() or d == k.lower() for d in f["devices"])}
        if not hosts:
            return _empty(f, want, hidden, "No device matches " + ", ".join(f["devices"]))
    readers = []
    if want & {"events", "security", "defender"}:
        kinds = [k for k, s in AgentLog.KINDS.items() if s in want]
        readers.append(_agent_rows(db, since, until, hosts, f, kinds))
    if "eventlogs" in want:
        readers.append(_elog_rows(db, since, until, hosts, f))
    if "syslog" in want:
        readers.append(_syslog_rows(db, since, until, hosts, f, "firewall" in want))
    if "firewall" in want:
        readers.append(_fw_rows(db, since, until, hosts, f))
    matched, capped = [], False
    for rd in readers:
        n = 0
        try:
            for r in rd:
                n += 1
                if r["host"] not in names:
                    continue  # a device since removed
                if lv and r["level"] not in lv:
                    continue
                name = names[r["host"]]
                text = _text(r, name)
                if any(w not in text for w in f["words"]) or any(w in text for w in f["not"]):
                    continue
                if f["users"] and not any(u in r["user"].lower() or u in " ".join(map(str, r["fields"].values())).lower() for u in f["users"]):
                    continue
                if f["logs"] and not any(lg in r["log"].lower() for lg in f["logs"]):
                    continue
                matched.append(r)
        except sqlite3.OperationalError:
            continue  # a table that isn't there yet
        capped = capped or n >= SCAN
    matched.sort(key=lambda r: r["ts"], reverse=True)
    # hide rules: out of the way (counted), unless shown
    hidden_n, by_rule = 0, Counter()
    if rules:
        keep = []
        for r in matched:
            hit = next((ru for ru in rules if rule_hits(ru, r)), None)
            if hit:
                hidden_n += 1
                by_rule[hit["id"]] += 1
                if not show_hidden:
                    continue
                r = {**r, "hidden_by": hit.get("note") or "a hide rule", "rule": hit["id"]}
            keep.append(r)
        matched = keep
    # the tick boxes: what's there to tick comes from everything the search found, before they're applied
    facets = {k: Counter() for k in FACETS}
    for r in matched:
        for k, v in facet_values(r).items():
            facets[k][v] += 1
    matched = [r for r in matched if picked(r, pick)]
    span = until - since if since else 7 * DAY
    bucket = 3600 if span <= 2 * DAY else DAY
    per, devs, ids, users, srcs = Counter(), Counter(), Counter(), Counter(), Counter()
    for r in matched:
        per[int(r["ts"] // bucket * bucket)] += 1
        devs[r["host"]] += 1
        srcs[r["src"]] += 1
        if r["id"]:
            ids[f"{eventlogs.short(r['log']) or SOURCES[r['src']][0]} {r['id']}"] += 1
        if r["user"]:
            users[r["user"]] += 1
    rows = [{**r, "device": names[r["host"]]} for r in matched[:limit]]
    facet_out = {k: [(v, facet_label(k, v, names), n) for v, n in c.most_common(40)] for k, c in facets.items()}
    return {"rows": rows, "total": len(matched), "capped": capped, "bucket": bucket,
            "per": sorted(per.items()), "devices": [(names[k], k, n) for k, n in devs.most_common(8)],
            "ids": ids.most_common(8), "users": users.most_common(8), "sources": dict(srcs),
            "searched": sorted(want), "hidden": sorted(hidden), "bad": f["bad"],
            "facets": facet_out, "hidden_by_rules": hidden_n, "by_rule": dict(by_rule)}


def _empty(f, want, hidden, why):
    return {"rows": [], "total": 0, "capped": False, "bucket": 3600, "per": [], "devices": [], "ids": [], "users": [],
            "sources": {}, "searched": sorted(want), "hidden": sorted(hidden), "bad": f["bad"] + [why],
            "facets": {k: [] for k in FACETS}, "hidden_by_rules": 0, "by_rule": {}}


# -- tick boxes --------------------------------------------------------------------------------------------------

FACETS = ("devices", "logs", "ids", "levels", "users")


def facet_values(r: dict) -> dict:
    out = {"devices": r["host"], "logs": f"{r['src']}|{r['log']}", "levels": r["level"]}
    if r["id"]:
        out["ids"] = str(r["id"])
    if r["user"]:
        out["users"] = r["user"]
    return out


def facet_label(k: str, v: str, names: dict) -> str:
    if k == "devices":
        return names.get(v, v)
    if k == "logs":
        src, _, log = v.partition("|")
        label = SOURCES.get(src, (src,))[0]
        log = eventlogs.short(log)
        return label if not log or log == label else f"{label}: {log}"
    if k == "levels":
        return {"critical": "Critical", "error": "Error", "warning": "Warning", "information": "Information", "verbose": "Verbose"}.get(v, v)
    return v


def picked(r: dict, pick: dict | None) -> bool:
    """Whether a row passes the tick boxes: only what's in an "inc" list (if any), and nothing in an "exc" one."""
    if not pick:
        return True
    vals = facet_values(r)
    for k, want in (pick.get("inc") or {}).items():
        if want and vals.get(k) not in set(map(str, want)):
            return False
    for k, drop in (pick.get("exc") or {}).items():
        if drop and vals.get(k) in set(map(str, drop)):
            return False
    return True


def clean_pick(raw) -> dict | None:
    if not isinstance(raw, dict):
        return None
    out = {}
    for side in ("inc", "exc"):
        d = raw.get(side) if isinstance(raw.get(side), dict) else {}
        out[side] = {k: [str(v)[:300] for v in (d.get(k) or [])][:200] for k in FACETS if isinstance(d.get(k), list) and d.get(k)}
    return out if out["inc"] or out["exc"] else None


# -- hide rules --------------------------------------------------------------------------------------------------

def clean_rule(raw: dict, names: dict) -> dict:
    """A hide rule as typed in: {hosts: [keys] (none: every device), src, log, ids, text, note, drop}. ValueError if
    it would hide everything, or says something that can't be."""
    if not isinstance(raw, dict):
        raise ValueError("A rule is a set of conditions")
    hosts = [str(h) for h in (raw.get("hosts") or []) if str(h) in names][:50]
    src = str(raw.get("src") or "")
    if src and src not in SOURCES:
        raise ValueError("Unknown source")
    ids = []
    for v in raw.get("ids") or []:
        try:
            ids.append(int(v))
        except (TypeError, ValueError):
            raise ValueError(f"{str(v)[:20]} isn't an event ID") from None
    log = str(raw.get("log") or "").strip()[:200]
    text = str(raw.get("text") or "").strip()[:300]
    if not (src or log or ids or text):
        raise ValueError("Say what to hide: a source, log, event ID or some text (on its own, a device would hide all its logs)")
    return {"hosts": hosts, "src": src, "log": log, "ids": sorted(set(ids))[:30], "text": text,
            "note": str(raw.get("note") or "").strip()[:120], "drop": bool(raw.get("drop"))}


def rule_hits(rule: dict, r: dict) -> bool:
    """r: a row (host, src, log, id, message, fields)."""
    if rule.get("hosts") and r["host"] not in rule["hosts"]:
        return False
    if rule.get("src") and r["src"] != rule["src"]:
        return False
    if rule.get("ids") and int(r.get("id") or 0) not in rule["ids"]:
        return False
    if rule.get("log") and rule["log"].lower() not in (r.get("log") or "").lower():
        return False
    if rule.get("text"):
        t = rule["text"].lower()
        if t not in (r.get("message") or "").lower() and not any(t in str(v).lower() for v in (r.get("fields") or {}).values()):
            return False
    return True


def rule_text(rule: dict, names: dict) -> str:
    """In words, for the list of rules."""
    bits = []
    if rule.get("src"):
        bits.append(SOURCES[rule["src"]][0])
    if rule.get("log"):
        bits.append(f"log containing \"{rule['log']}\"")
    if rule.get("ids"):
        bits.append("event " + ", ".join(map(str, rule["ids"])))
    if rule.get("text"):
        bits.append(f"containing \"{rule['text']}\"")
    where = ", ".join(names.get(h, h) for h in rule.get("hosts") or []) or "every device"
    return f"{', '.join(bits)} on {where}"


def row_for(src: str, host: str, log: str = "", eid: int = 0, message: str = "", fields: dict | None = None) -> dict:
    """Enough of a row to check against hide rules, for what isn't from a search (a device's own page, or arriving)."""
    return {"host": host, "src": src, "log": log or "", "id": eid or 0, "message": message or "", "fields": fields or {}}


# -- for the AI: what was found, each distinct event once ----------------------------------------------------------

def digest(rows: list, names: dict, most: int = 40) -> list[dict]:
    """Rows grouped by source, log, event ID and message (numbers aside), with how many, on how many devices, and
    when first and last: a summary that fits a question, not thousands of lines."""
    groups: dict = {}
    for r in rows:
        if r["src"] == "security":
            continue  # never sent to an AI
        key = (r["src"], r["log"], r["id"], re.sub(r"\d+", "#", (r["message"] or "").split("\n")[0][:160]))
        g = groups.get(key)
        if not g:
            g = groups[key] = {"source": SOURCES[r["src"]][0], "log": eventlogs.short(r["log"]), "id": r["id"], "level": r["level"],
                               "message": (r["message"] or "")[:400], "count": 0, "devices": set(), "first": r["ts"], "last": r["ts"]}
        g["count"] += 1
        g["devices"].add(names.get(r["host"], r["host"]))
        g["first"], g["last"] = min(g["first"], r["ts"]), max(g["last"], r["ts"])
    out = sorted(groups.values(), key=lambda g: (-{"critical": 3, "error": 2, "warning": 1}.get(g["level"], 0), -g["count"]))
    return out[:most]


def to_csv(rows: list) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Time (UTC)", "Device", "Source", "Log", "Event ID", "Level", "User", "Message", "Details"])
    for r in rows:
        w.writerow([time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(r["ts"])), r["device"], SOURCES[r["src"]][0], r["log"],
                    r["id"] or "", r["level"], r["user"], _safe(r["message"]),
                    _safe("; ".join(f"{k}={v}" for k, v in r["fields"].items() if v))])
    return buf.getvalue()


def _safe(s: str) -> str:
    """No formulas when the file is opened in Excel."""
    s = str(s or "")
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s
