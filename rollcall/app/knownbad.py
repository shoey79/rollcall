"""Known-bad addresses in firewalls' logs (1.134, owner 14 Dec).

Every firewall that sends syslog to Rollcall gets its own tally: lines naming an address on the known-bad lists,
counted by hour for a week, and a finding for each one that got through to an address on your side that Rollcall
doesn't know (or knows, but has no agent to raise it on). Blocked traffic is counted, never alerted on or logged:
scanners on the internet knock on every firewall all day, and the firewall dropped it. Shown on the firewall's page.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

WEEK = 7 * 86400
MAX_IPS_PER_HOUR = 500     # per firewall: past this, an hour's new addresses are counted in "other"
MAX_FOUND = 200            # findings kept per firewall (the oldest go first)

# How each firewall says what it did with the packet: its own field first (Sophos Firewall (XG): log_subtype="Denied" or
# "Allowed"; Sophos UTM: action="drop", "reject" or "accept"; pfSense / OPNsense filterlog: ",block," or ",pass,"),
# then plain words for anything else.
FIELDS = [(re.compile(r'(?i)log_subtype="?denied'), "blocked"), (re.compile(r'(?i)log_subtype="?allowed'), "allowed"),
          (re.compile(r'(?i)\baction="?(?:drop|reject|block|deny)'), "blocked"), (re.compile(r'(?i)\baction="?(?:accept|pass|allow)'), "allowed"),
          (re.compile(r"(?i),(?:block|reject),(?:in|out),"), "blocked"), (re.compile(r"(?i),pass,(?:in|out),"), "allowed")]
WORDS = [(re.compile(r"(?i)\b(?:denied|drop(?:ped)?|block(?:ed)?|reject(?:ed)?)\b"), "blocked"),
         (re.compile(r"(?i)\b(?:accept(?:ed)?|allow(?:ed)?|permit(?:ted)?)\b"), "allowed")]


def verdict(msg: str) -> str:
    """"blocked", "allowed" or "seen" (the line doesn't say)."""
    for rx, how in FIELDS + WORDS:
        if rx.search(msg or ""):
            return how
    return "seen"


class FwBad:
    def __init__(self, path: Path | None = None):
        self.path = path
        self.fws: dict = {}          # fw key -> {"hours": {hour: {ip: [blocked, allowed, seen]}}, "found": {id: {...}}}
        self.info: dict = {}         # ip -> {"what", "src"} as last seen
        self.saved_at = 0.0
        self.dirty = False
        if path:
            try:
                d = json.loads(path.read_text())
                self.fws, self.info = d.get("fws") or {}, d.get("info") or {}
            except (OSError, ValueError, AttributeError):
                pass

    def add(self, fw: str, ts: float, ip: str, info: dict, how: str, inside: str | None = None,
            device: str | None = None) -> dict | None:
        """One line naming ip. inside/device: the address on your side it got to, and its device's name if known.
        Returns the finding when it got through (allowed or not said) to an inside address, else None."""
        f = self.fws.setdefault(fw, {"hours": {}, "found": {}})
        hour = str(int(ts // 3600) * 3600)
        row = f["hours"].setdefault(hour, {})
        if ip not in row and len(row) >= MAX_IPS_PER_HOUR:
            ip_key = "other"
        else:
            ip_key = ip
        c = row.setdefault(ip_key, [0, 0, 0, 0])
        c[{"blocked": 0, "allowed": 1, "seen": 2}[how]] += 1
        c[3] = max(c[3], int(ts))
        self.info[ip] = {"what": str(info.get("what") or "")[:80], "src": str(info.get("src") or "")[:40]}
        self.dirty = True
        if how == "blocked" or not inside:
            return None
        fid = f"{inside}|{ip}"
        x = f["found"].get(fid)
        if not x:
            if len(f["found"]) >= MAX_FOUND:
                del f["found"][min(f["found"], key=lambda k: f["found"][k].get("last", 0))]
            x = f["found"][fid] = {"id": fid, "inside": inside, "ip": ip, "first": int(ts), "lines": 0}
        x.update(last=int(ts), how=how, device=device or None, lines=x["lines"] + 1, **self.info[ip])
        return x

    def ack(self, fw: str, fid: str, who: str | None) -> bool:
        x = ((self.fws.get(fw) or {}).get("found") or {}).get(fid)
        if not x:
            return False
        x["acked"] = {"at": int(time.time()), "by": (who or "")[:100]}
        self.dirty = True
        self.save(force=True)
        return True

    def forget(self, fw: str) -> None:
        if self.fws.pop(fw, None) is not None:
            self.dirty = True

    def view(self, fw: str, days: int = 1, now: float | None = None, top: int = 8) -> dict:
        """What the firewall's page shows for the last day or week."""
        now = now or time.time()
        since = now - days * 86400
        f = self.fws.get(fw) or {}
        per: dict = {}
        for hour, row in (f.get("hours") or {}).items():
            if int(hour) + 3600 <= since:
                continue
            for ip, c in row.items():
                p = per.setdefault(ip, [0, 0, 0, 0])
                for i in range(3):
                    p[i] += c[i]
                p[3] = max(p[3], c[3])
        rows = []
        for ip, (b, a, s, last) in per.items():
            result = "allowed" if a else "seen" if s else "blocked"
            rows.append({"ip": ip, **(self.info.get(ip) or {}), "lines": b + a + s, "blocked": b, "last": last, "result": result})
        rows.sort(key=lambda r: (r["result"] == "blocked", -r["lines"], -r["last"]))
        found = sorted([x for x in (f.get("found") or {}).values() if x.get("last", 0) > since or not x.get("acked")],
                       key=lambda x: (bool(x.get("acked")), -x.get("last", 0)))
        return {"days": days, "blocked_lines": sum(r["blocked"] for r in rows),
                "blocked_addrs": sum(1 for r in rows if r["blocked"] and r["ip"] != "other"),
                "reached": [x for x in found if not x.get("acked")],
                "acked": [x for x in found if x.get("acked")][:10],
                "rows": rows[:top], "more": max(0, len(rows) - top), "total": len(rows)}

    def prune(self, now: float | None = None) -> None:
        cut = (now or time.time()) - WEEK
        for f in self.fws.values():
            for hour in [h for h in f.get("hours", {}) if int(h) + 3600 < cut]:
                del f["hours"][hour]
                self.dirty = True
            for fid in [k for k, x in f.get("found", {}).items() if x.get("acked") and x.get("last", 0) < cut]:
                del f["found"][fid]
                self.dirty = True
        used = {ip for f in self.fws.values() for row in f.get("hours", {}).values() for ip in row}
        used |= {x["ip"] for f in self.fws.values() for x in f.get("found", {}).values()}
        for ip in [ip for ip in self.info if ip not in used]:
            del self.info[ip]

    def save(self, force: bool = False) -> None:
        """At most every 5 minutes (a busy firewall names bad addresses all day), or now when force."""
        if not self.path or not self.dirty or (not force and time.time() - self.saved_at < 300):
            return
        self.prune()
        try:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"fws": self.fws, "info": self.info}))
            tmp.replace(self.path)
            self.saved_at, self.dirty = time.time(), False
        except OSError:
            pass
