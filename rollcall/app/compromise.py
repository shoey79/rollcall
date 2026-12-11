"""Compromise check (1.130; owner, 11 Dec: "indicators of compromise"): tripwires, compared with each device's own normal.

The Windows agent (1.0.89 on) lists the ways an intruder stays in (services, scheduled tasks, Run keys, startup
folders, WMI subscriptions, debugger entries) and the protections one switches off (Defender's real-time and tamper
protection and its exclusions, the firewall, Remote Desktop, the setting that keeps passwords readable in memory, the
sign-in screen's accessibility tools). The first list is this device's normal. After that, anything new is listed
until someone marks it Expected, on this device or everywhere. A few things are red at once, whenever they're found;
several new things on one device within an hour go red together.

It's a second opinion and a set of tripwires, not an EDR: an intruder with full control of a machine can also
change what its agent says.
"""
from __future__ import annotations

import fnmatch
import json
import os
import re
import time
from pathlib import Path

OK, WARN, CRIT = "ok", "warn", "crit"
KINDS = {"service": "Service", "task": "Scheduled task", "run": "Run key", "startup": "Startup folder", "wmi": "WMI subscription",
         "ifeo": "Program debugger", "defexcl": "Defender exclusion", "user": "Hidden account", "access": "Accessibility tool",
         "wdigest": "Passwords in memory", "state": "Protection switched off"}
BURST, BURST_N = 3600, 3
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "taskmgr.exe", "regedit.exe", "mmc.exe", "conhost.exe"}
# What makes a command line stand out (shown as the reason, never on its own a finding)
ODD = [(re.compile(r"-(e|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I), "an encoded PowerShell command"),
       (re.compile(r"-w(indowstyle)?\s+hid", re.I), "a hidden window"),
       (re.compile(r"\\(temp|tmp)\\|\\appdata\\local\\temp\\", re.I), "runs from a Temp folder"),
       (re.compile(r"^\"?[a-z]:\\programdata\\", re.I), "runs from ProgramData"),
       (re.compile(r"\\users\\public\\", re.I), "runs from the Public folder"),
       (re.compile(r"\b(mshta|regsvr32|rundll32|certutil|bitsadmin)(\.exe)?\b.*\bhttps?://", re.I), "fetches something from the internet"),
       (re.compile(r"(iwr|invoke-webrequest|downloadstring|downloadfile|net\.webclient)", re.I), "downloads something")]
STATES = {"rdp": ("Remote Desktop turned on", True), "realtime": ("Defender's real-time protection turned off", False),
          "tamper": ("Defender's tamper protection turned off", False)}


def _s(v, n=300) -> str:
    return "".join(c for c in str(v or "") if c.isprintable())[:n]


def normalize(ioc) -> dict | None:
    """The agent's list, tidied (anything unexpected dropped)."""
    if not isinstance(ioc, dict):
        return None
    items = []
    for i in ioc.get("items") or []:
        if isinstance(i, dict) and i.get("k") in ("service", "task", "run", "startup", "wmi", "ifeo") and i.get("n"):
            items.append({"k": i["k"], "n": _s(i["n"], 200), "c": _s(i.get("c")), "x": _s(i.get("x"), 120),
                          **({"s": _s(i["s"], 80)} if isinstance(i.get("s"), str) else {})})
    d = ioc.get("defender") if isinstance(ioc.get("defender"), dict) else None
    return {"items": items[:3000],
            "access": [{"n": _s(a.get("n"), 40), "signer": _s(a["signer"], 80) if isinstance(a.get("signer"), str) else None, "orig": _s(a.get("orig"), 60)}
                       for a in ioc.get("access") or [] if isinstance(a, dict) and a.get("n")][:10],
            "wdigest": ioc.get("wdigest") if isinstance(ioc.get("wdigest"), int) and not isinstance(ioc.get("wdigest"), bool) else None,
            "rdp": ioc.get("rdp") if isinstance(ioc.get("rdp"), bool) else None,
            "firewall": [{"n": _s(f.get("n"), 20), "on": f.get("on") is True} for f in ioc.get("firewall") or [] if isinstance(f, dict) and f.get("n")][:3],
            "defender": None if d is None else {
                "realtime": d.get("realtime") if isinstance(d.get("realtime"), bool) else None,
                "tamper": d.get("tamper") if isinstance(d.get("tamper"), bool) else None,
                "exclusions": [{"t": _s(e.get("t"), 10), "v": _s(e.get("v"), 200), "gpo": e.get("gpo") is True}
                               for e in d.get("exclusions") or [] if isinstance(e, dict) and e.get("v")][:300]},
            "hidden_users": [_s(u, 40) for u in ioc.get("hidden_users") or [] if isinstance(u, str)][:20]}


def access_bad(a: dict) -> str | None:
    """Why a sign-in screen accessibility tool isn't Windows' own (the "sticky keys" trick), or None."""
    # The signature only counts when the agent could check it (None: it couldn't, so it says nothing)
    if a["signer"] and "microsoft" not in a["signer"].lower():
        return f"signed by {a['signer']}, not Microsoft"
    if a["signer"] == "":
        return "not signed"
    if a["orig"].lower().replace(".mui", "") in SHELLS:
        return f"it's really {a['orig']}"  # cmd.exe copied over sethc.exe is still signed by Microsoft
    return None


def entries(ioc: dict) -> dict:
    """key -> what it is, for everything compared. Keys hold what matters (a service's name and what it runs), so a
    service pointed at a new program is new too."""
    out = {}
    for i in ioc["items"]:
        key = f"{i['k']}|{i['n']}|{i['c']}".lower() if i["k"] != "startup" else f"startup|{i['n']}".lower()
        out[key] = {"kind": i["k"], "name": i["n"], "cmd": i["c"], "extra": i["x"], **({"signer": i["s"]} if "s" in i else {})}
    for e in (ioc.get("defender") or {}).get("exclusions") or []:
        if not e["gpo"]:  # set by Group Policy: an admin's choice, not compared
            out[f"defexcl|{e['t']}|{e['v']}".lower()] = {"kind": "defexcl", "name": e["v"], "cmd": "", "extra": e["t"]}
    for u in ioc.get("hidden_users") or []:
        out[f"user|{u}".lower()] = {"kind": "user", "name": u, "cmd": "", "extra": ""}
    return out


def always(ioc: dict) -> dict:
    """Red whenever found, normal or not: they're almost never done on purpose."""
    out = {}
    if ioc.get("wdigest") == 1:
        out["wdigest|1"] = {"kind": "wdigest", "name": "UseLogonCredential = 1", "cmd": "", "extra": "", "red": True}
    for a in ioc.get("access") or []:
        why = access_bad(a)
        if why:
            out[f"access|{a['n']}".lower()] = {"kind": "access", "name": a["n"], "cmd": "", "extra": why, "red": True}
    return out


def states(ioc: dict) -> dict:
    """name -> True when it's the safe way round, for protections that can be switched off."""
    out = {}
    if ioc.get("rdp") is not None:
        out["rdp"] = not ioc["rdp"]
    d = ioc.get("defender") or {}
    for k in ("realtime", "tamper"):
        if d.get(k) is not None:
            out[k] = d[k]
    for f in ioc.get("firewall") or []:
        out[f"firewall:{f['n']}"] = f["on"]
    return out


def odd(e: dict) -> list:
    reasons = [why for rx, why in ODD if rx.search(e.get("cmd") or "")]
    if e["kind"] in ("service", "task", "run", "ifeo", "wmi") and e.get("cmd") and "signer" in e and not e["signer"]:
        reasons.append("its program isn't signed")
    return reasons


def describe(e: dict) -> tuple[str, str]:
    """(title, plain words) for one finding."""
    k, n, c, x = e["kind"], e["name"], e.get("cmd") or "", e.get("extra") or ""
    why = odd(e)
    tail = (" Stands out: " + ", ".join(why) + ".") if why else ""
    changed = " (changed: it ran something else before)" if e.get("changed") else ""
    if k == "service":
        return f"New service{changed}", f"{n}: {c} ({x}).{tail}"
    if k == "task":
        return f"New scheduled task{changed}", f"{n} runs {c}" + (f" as {x}" if x else "") + f".{tail}"
    if k == "run":
        return f"New Run key entry{changed}", f"{n}: {c}.{tail}"
    if k == "startup":
        return "New file in a Startup folder", f"{n} ({x} bytes): it runs when someone signs in."
    if k == "wmi":
        return "New WMI event subscription", f"{n} ({x}): {c}. WMI subscriptions are a favourite way to hide something that runs."
    if k == "ifeo":
        return "Debugger attached to a program", f"{n} now starts {c} instead. Usually a developer's setting, or an intruder's trick."
    if k == "defexcl":
        return "Defender told to ignore something", f"{x} exclusion {n}, set on this device (not by Group Policy)."
    if k == "user":
        return "Hidden local account", f"{n}: an enabled local account whose name ends in $, which hides it from some lists."
    if k == "access":
        return "Accessibility tool replaced", f"{n} at the sign-in screen: {x}. Replacing it gives anyone at the sign-in screen a SYSTEM command prompt."
    if k == "wdigest":
        return "Windows set to keep passwords readable in memory", "WDigest UseLogonCredential = 1: lets anyone with admin rights read signed-in users' passwords. Almost never set on purpose since Windows 8.1."
    if k == "state":
        return STATES.get(n, (f"Firewall turned off ({n.split(':', 1)[-1]} profile)",))[0], "It was on in this device's normal." if n != "rdp" else "It was off in this device's normal."
    return KINDS.get(k, k), n


def pattern_hit(patterns, e: dict) -> bool:
    """Expected everywhere: "kind:name", with * for any characters (e.g. service:Veeam*, task:\\GoogleSystem\\*)."""
    for p in patterns or []:
        kind, _, name = str(p).partition(":")
        if kind.strip().lower() == e["kind"] and fnmatch.fnmatchcase(e["name"].lower(), name.strip().lower()):
            return True
    return False


class Store:
    """One file per agent: what's normal, what's new, and the last summary."""

    def __init__(self, folder: Path):
        self.dir = Path(folder)
        self.cache: dict = {}

    def _path(self, agent_id: str) -> Path:
        return self.dir / f"{re.sub(r'[^A-Za-z0-9_-]', '', agent_id)[:64]}.json"

    def get(self, agent_id: str) -> dict:
        if agent_id not in self.cache:
            try:
                self.cache[agent_id] = json.loads(self._path(agent_id).read_text())
            except (OSError, ValueError):
                self.cache[agent_id] = {}
        return self.cache[agent_id]

    def save(self, agent_id: str) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        p = self._path(agent_id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.cache.get(agent_id) or {}, separators=(",", ":")))
        os.replace(tmp, p)

    def update(self, agent_id: str, ioc: dict, ioc_hash: str, everywhere=(), now: float | None = None) -> dict:
        now = time.time() if now is None else now
        d = self.get(agent_id)
        cur = entries(ioc)
        first = not d.get("baseline_at")
        known = d.setdefault("known", {})
        new = d.setdefault("new", {})
        if first:
            d["baseline_at"] = now
            for k in cur:
                known[k] = now
        else:
            names_known = {"|".join(k.split("|", 2)[:2]) for k in known if k.split("|", 1)[0] in ("service", "task", "run", "wmi", "ifeo")}
            for k, e in cur.items():
                if k in known or k in new:
                    continue
                if pattern_hit(everywhere, e):
                    known[k] = now
                    continue
                parts = k.split("|", 2)
                changed = len(parts) == 3 and "|".join(parts[:2]) in names_known
                new[k] = {**e, "first": now, **({"changed": True} if changed else {})}
        for k, e in always(ioc).items():
            if k not in new and not (k in known and d.get("expected_always", {}).get(k)):
                new[k] = {**e, "first": new.get(k, {}).get("first", now)}
        # Protections: their normal is how they were at first; going the unsafe way is a finding until it comes back
        st = states(ioc)
        normal = d.setdefault("states", {})
        for k, safe in st.items():
            if k not in normal:
                normal[k] = safe
            key = f"state|{k}"
            if normal[k] and not safe:
                new.setdefault(key, {"kind": "state", "name": k, "cmd": "", "extra": "", "first": now})
            elif safe:
                new.pop(key, None)
        for k, e in new.items():
            e["gone"] = e["kind"] not in ("state", "wdigest", "access") and k not in cur
        for k in [k for k, e in new.items() if e["kind"] in ("wdigest", "access") and k not in always(ioc)]:
            new.pop(k)  # put right: nothing to look at any more
        d.update(hash=ioc_hash, at=now, counts={kind: sum(1 for e in cur.values() if e["kind"] == kind) for kind in KINDS})
        self.save(agent_id)
        return d

    def expect(self, agent_id: str, keys, now: float | None = None) -> int:
        """Mark findings Expected on this device: they become part of its normal."""
        now = time.time() if now is None else now
        d = self.get(agent_id)
        n = 0
        for k in keys:
            e = (d.get("new") or {}).pop(str(k), None)
            if e is None:
                continue
            n += 1
            if e["kind"] == "state":
                d.setdefault("states", {})[e["name"]] = False  # this is how it's meant to be now
            elif e["kind"] in ("wdigest", "access"):
                d.setdefault("expected_always", {})[str(k)] = now
                d.setdefault("known", {})[str(k)] = now
            else:
                d.setdefault("known", {})[str(k)] = now
        if n:
            self.save(agent_id)
        return n

    def forget(self, agent_id: str) -> None:
        """Start again from the next list: it becomes the normal."""
        self.cache[agent_id] = {}
        try:
            self._path(agent_id).unlink()
        except OSError:
            pass


def findings(d: dict, everywhere=()) -> list:
    """What's new on this device, newest first, each with its title, words and level."""
    out = []
    new = d.get("new") or {}
    burst = {k for k, e in new.items() if sum(1 for o in new.values() if abs(o["first"] - e["first"]) <= BURST) >= BURST_N}
    for k, e in new.items():
        if e["kind"] not in ("wdigest", "access", "state") and pattern_hit(everywhere, e):
            continue
        title, words = describe(e)
        red = bool(e.get("red")) or k in burst
        out.append({"key": k, "kind": e["kind"], "name": e["name"], "title": title, "detail": words, "first": e["first"],
                    "level": CRIT if red else WARN, "gone": bool(e.get("gone")), "odd": odd(e)})
    return sorted(out, key=lambda f: (f["level"] != CRIT, -f["first"]))


def check(d: dict, everywhere=()) -> dict | None:
    """The Compromise check for a device's agent checks, or None before its first list."""
    if not d.get("baseline_at"):
        return None
    f = findings(d, everywhere)
    n = sum((d.get("counts") or {}).values())
    if not f:
        when = time.strftime("%d %b", time.gmtime(d["baseline_at"]))
        return {"key": "compromise", "label": "Compromise check", "level": OK, "detail": f"Nothing new since this device's normal ({when}): {n} things compared"}
    lvl = CRIT if any(x["level"] == CRIT for x in f) else WARN
    head = f[0]
    return {"key": "compromise", "label": "Compromise check", "level": lvl,
            "detail": (f"{head['title']}: {head['detail']}")[:240] + (f"; {len(f) - 1} more" if len(f) > 1 else "")}
