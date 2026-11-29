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
        self.db.execute("DELETE FROM agent_log WHERE ts < ?", (before,))
        self.db.commit()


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
        if kind == "mail":
            msg = f"{d.get('kind') or 'Mail'} {d.get('action') or ''}: {d.get('subject') or '(no subject)'} from {d.get('sender') or '?'} to {d.get('recipient') or '?'}"
            if d.get("reason"):
                msg += f" ({d['reason']})"
            yield _row(ts, host, "firewall", "Mail", 0, "information", d.get("recipient"), msg, {k: str(v) for k, v in d.items() if v})
        else:
            where = f"{d.get('src_ip') or '?'}{' (' + d['src_country'] + ')' if d.get('src_country') else ''}"
            to = f"{d.get('dst_ip') or ''}{':' + d['dst_port'] if d.get('dst_port') else ''}"
            yield _row(ts, host, "firewall", f"Attacks ({d.get('kind') or 'IPS'})", 0, "warning",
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
           now: float | None = None) -> dict:
    """names: host key -> device name, for the devices that exist. Returns the newest rows (up to limit), how many
    matched, and summaries over all that matched."""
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
    return {"rows": rows, "total": len(matched), "capped": capped, "bucket": bucket,
            "per": sorted(per.items()), "devices": [(names[k], k, n) for k, n in devs.most_common(8)],
            "ids": ids.most_common(8), "users": users.most_common(8), "sources": dict(srcs),
            "searched": sorted(want), "hidden": sorted(hidden), "bad": f["bad"]}


def _empty(f, want, hidden, why):
    return {"rows": [], "total": 0, "capped": False, "bucket": 3600, "per": [], "devices": [], "ids": [], "users": [],
            "sources": {}, "searched": sorted(want), "hidden": sorted(hidden), "bad": f["bad"] + [why]}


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
