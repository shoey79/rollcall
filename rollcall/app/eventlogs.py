"""Other Windows event logs: the agent lists the logs each computer has (names and sizes, never contents), and
reads the ones chosen in Settings, e.g. AppLocker, for the device's Events tab and, optionally, alerts.

A choice is kept in the option `agent_event_logs` as one line per log:  "Log name|what|IDs|alert IDs"
  what:  problems  errors and warnings (and critical) only
         all       everything
         ids       only the event IDs listed
Alert IDs notify like the System log's watched events.

What agents read is signed with Rollcall's own key (with the reply's serial), so a reply changed on the way over plain
HTTP can't make agents send other logs. PowerShell's script logging (whole scripts, which can hold passwords) is never
collected, whatever is chosen; agents refuse it too.
"""
from __future__ import annotations

import calendar
import json
import re
import sqlite3
import time
from collections import Counter, deque
import dbprune

HEADER = "rollcall-agent-logs/1"
MAX_LOGS = 20
MAX_IDS = 30
WHATS = ("problems", "all", "ids")
# Never collected: PowerShell script block and pipeline logging carry whole scripts and command lines
NEVER = {
    "microsoft-windows-powershell/operational": {4103, 4104, 4105, 4106},
    "powershellcore/operational": {4103, 4104, 4105, 4106},
    "windows powershell": {800},
}
OWN_SECTIONS = {"security": "the Security log has its own section (security events and failed logons)",
                "system": "the System log is read already (watched events and errors)",
                "application": "the Application log is read already (its errors)"}

# Logs worth suggesting: (why, what, IDs, alert IDs)
SUGGEST = {
    "Microsoft-Windows-AppLocker/EXE and DLL": ("Programs AppLocker blocked (8004), or would have blocked in audit mode (8003)", "ids", [8003, 8004], []),
    "Microsoft-Windows-AppLocker/MSI and Script": ("Installers and scripts AppLocker blocked (8007), or would have (8006)", "ids", [8006, 8007], []),
    "Microsoft-Windows-AppLocker/Packaged app-Execution": ("Store apps AppLocker blocked (8022), or would have (8021)", "ids", [8021, 8022], []),
    "Microsoft-Windows-AppLocker/Packaged app-Deployment": ("Store app installs AppLocker blocked (8025), or would have (8024)", "ids", [8024, 8025], []),
    "Microsoft-Windows-CodeIntegrity/Operational": ("Drivers and files Windows refused to load, e.g. App Control (WDAC) blocks", "problems", [], []),
    "Microsoft-Windows-Windows Defender/Operational": ("Defender's own problems: failed updates and scans, protection turned off", "problems", [], []),
    "Microsoft-Windows-NTLM/Operational": ("Who still uses NTLM, once NTLM auditing is on: the list to work through before restricting it", "ids", [8001, 8002, 8003, 8004], []),
    "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational": ("Remote Desktop sign-ins, sign-outs, disconnects and reconnects", "ids", [21, 23, 24, 25], []),
    "Microsoft-Windows-TaskScheduler/Operational": ("Scheduled tasks that failed to start or run", "problems", [], []),
    "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall": ("Firewall rules added, changed or deleted, and the firewall being turned off", "ids", [2004, 2005, 2006, 2033, 2003], []),
    "Microsoft-Windows-Sysmon/Operational": ("Sysmon: remote threads injected into other processes (8) and process tampering (25)", "ids", [8, 25], []),
    "Microsoft-Windows-SMBServer/Security": ("File sharing: SMB1 attempts and refused connections", "problems", [], []),
    "Microsoft-Windows-BitLocker/BitLocker Management": ("BitLocker problems, e.g. a recovery key that couldn't be backed up", "problems", [], []),
    "Microsoft-Windows-GroupPolicy/Operational": ("Group Policy processing problems in more detail than the System log", "problems", [], []),
    "Microsoft-Windows-WMI-Activity/Operational": ("WMI errors (often behind monitoring and management tools failing)", "problems", [], []),
    "Microsoft-Windows-PrintService/Admin": ("Printer and driver problems", "problems", [], []),
    "Microsoft-Windows-PowerShell/Operational": ("PowerShell errors and warnings", "problems", [], []),
}
APPLOCKER = re.compile(r"^Microsoft-Windows-AppLocker/", re.I)
BLOCKED = {8004, 8007, 8022, 8025}   # AppLocker: stopped
AUDITED = {8003, 8006, 8021, 8024}   # audit mode: would have been stopped
_HIDE = re.compile(r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|\S+)")
_HIDE_ARG = re.compile(r"(?i)(?<![\w-])(-(?:password|passwd|pwd|secret|token|apikey|api-key|credential)\b)(\s+)(\"[^\"]*\"|'[^']*'|\S+)")  # -Password x


def _ids(text: str) -> list[int]:
    out = []
    for part in re.split(r"[,\s]+", text or ""):
        if not part:
            continue
        if not re.fullmatch(r"\d{1,5}", part) or not 0 < int(part) <= 65535:
            raise ValueError(f"{part[:20]} isn't an event ID (1 to 65535)")
        if int(part) not in out:
            out.append(int(part))
    if len(out) > MAX_IDS:
        raise ValueError(f"Up to {MAX_IDS} event IDs")
    return out


def parse(entry: str) -> dict:
    """One saved line as {log, what, ids, alert}; ValueError says what's wrong."""
    parts = [p.strip() for p in str(entry).split("|")]
    log = parts[0] if parts else ""
    if not log or len(log) > 200 or not log.isprintable():
        raise ValueError("A log needs its name, as Event Viewer shows it under Log Name")
    if log.lower() in OWN_SECTIONS:
        raise ValueError(f"{log}: {OWN_SECTIONS[log.lower()]}")
    what = (parts[1] if len(parts) > 1 else "problems").lower() or "problems"
    if what not in WHATS:
        raise ValueError(f"{log}: bring in problems, all or ids")
    ids = _ids(parts[2] if len(parts) > 2 else "")
    alert = _ids(parts[3] if len(parts) > 3 else "")
    if what == "ids" and not ids:
        raise ValueError(f"{log}: list the event IDs to bring in")
    return {"log": log, "what": what, "ids": ids, "alert": alert}


def fmt(c: dict) -> str:
    return "|".join([c["log"], c["what"], ",".join(map(str, c.get("ids") or [])), ",".join(map(str, c.get("alert") or []))])


def clean(entries: list) -> list[str]:
    """For the settings dialog: each line checked and written the one way. Raises ValueError."""
    out, seen = [], set()
    for e in entries or []:
        c = parse(e)
        if c["log"].lower() in seen:
            continue
        seen.add(c["log"].lower())
        out.append(fmt(c))
    if len(out) > MAX_LOGS:
        raise ValueError(f"Up to {MAX_LOGS} logs")
    return out


def chosen(opts: dict) -> list[dict]:
    out = []
    for e in opts.get("agent_event_logs") or []:
        try:
            out.append(parse(e))
        except ValueError:
            continue
    return out[:MAX_LOGS]


def agent_conf(opts: dict) -> list[dict]:
    """What agents are told to read (no alert IDs: alerting is Rollcall's business)."""
    return [{"log": c["log"], "what": c["what"], "ids": c["ids"]} for c in chosen(opts)]


def sign_text(conf: list[dict]) -> bytes:
    """The exact text signed; agents build the same from the reply."""
    lines = [HEADER] + [f"log={c['log']}|{c['what']}|{','.join(str(i) for i in c['ids'])}" for c in conf]
    return ("\n".join(lines) + "\n").encode("utf-8")


def never(log: str, eid: int) -> bool:
    return eid in NEVER.get((log or "").lower(), ())


def hide(text: str) -> str:
    """Anything written like password=..., in case a program logs one."""
    text = _HIDE_ARG.sub(lambda m: m.group(1) + m.group(2) + "(hidden)", text or "")
    return _HIDE.sub(lambda m: m.group(1) + m.group(2) + "(hidden)", text)


def clean_event(e: dict) -> dict | None:
    if not isinstance(e, dict):
        return None
    log = str(e.get("log") or "")[:200]
    try:
        eid = int(e.get("id") or 0)
    except (TypeError, ValueError):
        eid = 0
    if not log or log.lower() in OWN_SECTIONS or never(log, eid):
        return None
    fields = e.get("fields") if isinstance(e.get("fields"), dict) else {}
    out = {"log": log, "time": str(e.get("time") or "")[:40], "id": eid, "level": str(e.get("level") or "")[:20],
           "source": str(e.get("source") or "")[:120], "message": hide(str(e.get("message") or ""))[:600],
           "user": str(e.get("user") or "")[:120]}
    f = {}
    for k, v in list(fields.items())[:14]:
        k = str(k)[:40]
        f[k] = "(hidden)" if re.search(r"(?i)password|passwd|secret|token", k) else hide(str(v))[:240]
    if f:
        out["fields"] = f
    return out


def _ts(s: str) -> float | None:
    try:
        return float(calendar.timegm(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S"))) if s else None
    except ValueError:
        return None


def short(log: str) -> str:
    """Microsoft-Windows-AppLocker/EXE and DLL -> AppLocker: EXE and DLL"""
    m = re.match(r"^Microsoft-Windows-(.+?)/(.+)$", log or "")
    return f"{m.group(1)}: {m.group(2)}" if m else log


def applocker_row(d: dict) -> tuple[str, str, str, str]:
    """(file, publisher, user, action) for one AppLocker event, from its fields or its message."""
    f = d.get("fields") or {}
    path = f.get("FullFilePath") or f.get("FilePath") or ""
    if not path:
        m = re.match(r"^(.+?) was (?:prevented from running|allowed to run but would have been prevented|allowed to be installed but would have been prevented|prevented from being installed)", d.get("message") or "", re.I)
        path = m.group(1) if m else (d.get("message") or "")[:120]
    pub = f.get("Fqbn") or ""
    pub = "" if pub in ("-", "") else pub.split("\\")[0]
    m = re.match(r"^O=(.+?)(?:, (?:L|S|C|OU)=|$)", pub)  # the organisation from the certificate's subject
    pub = m.group(1).strip('"') if m else pub
    who = d.get("user") or f.get("TargetUser") or ""
    eid = int(d.get("id") or 0)
    action = "Blocked" if eid in BLOCKED else "Would be blocked" if eid in AUDITED else f"Event {eid}"
    return path, pub, who, action


class LogStore:
    """Events from the chosen logs, per host key, and the list of logs each computer has."""

    def __init__(self, db: sqlite3.Connection, per_host: int = 50000, conn=None):
        # Reads go through conn(): in a worker thread, a connection of that thread's own (main.py, Store.conn)
        self.conn = conn or (lambda: db)
        self.db, self.per_host = db, per_host
        db.execute("CREATE TABLE IF NOT EXISTS elog_events (id INTEGER PRIMARY KEY, host TEXT NOT NULL, ts REAL NOT NULL,"
                   " log TEXT NOT NULL, eid INTEGER NOT NULL, data TEXT NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_elog_events ON elog_events(host, log, ts)")
        db.execute("CREATE TABLE IF NOT EXISTS elog_list (host TEXT NOT NULL, name TEXT NOT NULL, records INTEGER,"
                   " kb INTEGER, last TEXT, seen REAL, PRIMARY KEY (host, name))")
        db.commit()
        self.pending: deque = deque()
        self.added = 0

    # -- the logs each computer has --
    def set_list(self, host: str, logs: list, now: float | None = None) -> int:
        now = now or time.time()
        rows = []
        for x in (logs or [])[:800]:
            if not isinstance(x, dict) or not str(x.get("n") or "").strip():
                continue
            try:
                rows.append((host, str(x["n"])[:200], int(x.get("r") or 0), int(x.get("kb") or 0), str(x.get("w") or "")[:40], now))
            except (TypeError, ValueError):
                continue
        self.db.execute("DELETE FROM elog_list WHERE host = ?", (host,))
        self.db.executemany("INSERT OR REPLACE INTO elog_list VALUES (?, ?, ?, ?, ?, ?)", rows)
        self.db.commit()
        return len(rows)

    def has_list(self, host: str) -> bool:
        return self.conn().execute("SELECT 1 FROM elog_list WHERE host = ? LIMIT 1", (host,)).fetchone() is not None

    def host_list(self, host: str) -> list[dict]:
        return [{"name": n, "records": r, "kb": kb, "last": w} for n, r, kb, w in
                self.conn().execute("SELECT name, records, kb, last FROM elog_list WHERE host = ? ORDER BY last DESC", (host,))]

    def catalog(self, hosts: set | None = None) -> list[dict]:
        """Every log any computer has, with how many have it and how full they are: suggested ones first, then the
        ones on the most computers."""
        agg: dict = {}
        for host, n, r, w in self.conn().execute("SELECT host, name, records, last FROM elog_list"):
            if hosts is not None and host not in hosts:
                continue
            a = agg.setdefault(n, {"name": n, "devices": 0, "records": 0, "last": ""})
            a["devices"] += 1
            a["records"] += r or 0
            a["last"] = max(a["last"], w or "")
        sugg = {k.lower(): (k, v) for k, v in SUGGEST.items()}
        for a in agg.values():
            s = sugg.get(a["name"].lower())
            if s:
                why, what, ids, alert = s[1]
                a["suggest"] = {"why": why, "what": what, "ids": ids, "alert": alert}
            a["short"] = short(a["name"])
            if a["name"].lower() in NEVER:
                a["never"] = sorted(NEVER[a["name"].lower()])
        return sorted(agg.values(), key=lambda a: (not a.get("suggest"), -a["devices"], a["name"].lower()))

    # -- events --
    def add(self, host: str, events: list) -> list[dict]:
        out = []
        for e in (events or [])[:2000]:
            d = clean_event(e)
            if not d:
                continue
            ts = _ts(d["time"]) or time.time()
            self.pending.append((host, ts, d["log"], d["id"], json.dumps(d, separators=(",", ":"))))
            out.append(d)
        while len(self.pending) > 50000:
            self.pending.popleft()
        return out

    def flush(self) -> None:
        # Only on the monitoring loop's thread (it saves every second); a worker thread reading reads what's saved
        if not self.pending or self.conn() is not self.db:
            return
        rows = list(self.pending)
        self.pending.clear()
        self.db.executemany("INSERT INTO elog_events (host, ts, log, eid, data) VALUES (?, ?, ?, ?, ?)", rows)
        self.db.commit()
        self.added += len(rows)
        if self.added > 5000:
            self.added = 0
            for (h,) in self.db.execute("SELECT host FROM elog_events GROUP BY host HAVING COUNT(*) > ?", (self.per_host,)).fetchall():
                self.db.execute("DELETE FROM elog_events WHERE host = ? AND id <= (SELECT id FROM elog_events WHERE host = ?"
                                " ORDER BY id DESC LIMIT 1 OFFSET ?)", (h, h, self.per_host))
            self.db.commit()

    def counts(self, host: str) -> dict:
        self.flush()
        return dict(self.conn().execute("SELECT log, COUNT(*) FROM elog_events WHERE host = ? GROUP BY log", (host,)).fetchall())

    def query(self, host: str, log: str, q: str = "", since: float = 0, limit: int = 300, now: float | None = None,
              skip=None) -> dict:
        """The newest events from one log, filtered by q, with counts per day, the commonest events and, for
        AppLocker, what it blocked grouped by program and user."""
        self.flush()
        rows = self.conn().execute("SELECT ts, data FROM elog_events WHERE host = ? AND log = ? AND ts >= ? ORDER BY ts DESC, id DESC",
                               (host, log, since)).fetchall()
        ql = q.strip().lower()
        out, per_day, top, n, hidden = [], Counter(), Counter(), 0, 0
        groups: dict = {}
        al = bool(APPLOCKER.match(log))
        for ts, data in rows:
            try:
                d = json.loads(data)
            except ValueError:
                continue
            if ql and not any(ql in str(v).lower() for v in (d.get("message"), d.get("source"), d.get("user"), d.get("id"),
                                                               *(d.get("fields") or {}).values())):
                continue
            if skip and skip(d):  # a hide rule (Search logs)
                hidden += 1
                continue
            n += 1
            per_day[time.strftime("%Y-%m-%d", time.localtime(ts))] += 1
            top[f"{re.sub(r'^Microsoft-Windows-', '', d.get('source') or '?')} {d.get('id')}"] += 1
            if al:
                path, pub, who, action = applocker_row(d)
                g = groups.setdefault((path.lower(), who.lower(), action), {"file": path, "publisher": pub, "user": who,
                                                                             "action": action, "count": 0, "last": ts})
                g["count"] += 1
                g["last"] = max(g["last"], ts)
            if len(out) < limit:
                out.append({"ts": ts, **d})
        res = {"rows": out, "total": n, "per_day": sorted(per_day.items()), "top": top.most_common(8), "hidden": hidden}
        if al:
            res["applocker"] = sorted(groups.values(), key=lambda g: (g["action"] != "Blocked", -g["count"]))[:200]
        return res

    def rename(self, old: str, new: str) -> None:
        self.flush()
        self.db.execute("UPDATE elog_events SET host = ? WHERE host = ?", (new, old))
        self.db.execute("UPDATE OR REPLACE elog_list SET host = ? WHERE host = ?", (new, old))
        self.db.commit()

    def clear(self, host: str | None = None) -> None:
        self.flush()
        for t in ("elog_events", "elog_list"):
            self.db.execute(f"DELETE FROM {t}" + (" WHERE host = ?" if host else ""), (host,) if host else ())
        self.db.commit()

    def prune(self, before: float) -> None:
        self.flush()
        dbprune.prune(self.db, "elog_events", before)

    def prune_steps(self, before: float):
        """The same, a committed batch per step, for the hourly clean-up to give other work a turn between."""
        self.flush()
        return dbprune.steps(self.db, "elog_events", before)


def alerting(events: list[dict], opts: dict) -> list[dict]:
    """Events from chosen logs whose ID is set to alert, shaped like the System log's watched events."""
    want = {c["log"].lower(): set(c["alert"]) for c in chosen(opts) if c["alert"]}
    out = []
    for d in events:
        ids = want.get(d["log"].lower())
        if ids and d["id"] in ids:
            out.append({"time": d["time"], "log": short(d["log"]), "level": d["level"] or "Information", "id": d["id"],
                        "source": d["source"], "message": d["message"][:300], "alert": True, "elog": True})
    return out[:20]
