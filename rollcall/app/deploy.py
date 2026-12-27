"""Deployment groups (1.146): an admin makes a named group, ticks the Windows agent devices in it and the winget apps
they should have, and Rollcall keeps them that way: installs what's missing, keeps it up to date (or at one version),
or removes it.

Nothing is built in: Rollcall comes with no groups, no apps and no rules. A device is only in a group when an admin
ticks it, and taking it out leaves its software where it is.

Nothing new reaches the agents. Each step is one of the actions they already know (actions.py), signed for that one
device as when an admin asks: "Install an app" (Windows agent 2.1.12), "Update an app", "Uninstall an app", each with
the one installer Rollcall chose from the app's winget manifest (appupdate.py). One step at a time on each device.

This module keeps the groups and works out, from a device's software list, what each app still needs. main.py's
deploy_loop sends the steps.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time
from pathlib import Path

WANTS = {   # what an app in a group should be
    "keep": "Install and keep up to date",
    "pin": "Install this version only",
    "once": "Install once, leave updates to it",
    "uninstall": "Uninstall",
}
WHENS = {"now": "Straight away", "window": "In a time window"}
OPENS = {"idle": "Wait until it's closed", "warn": "Warn whoever is using it, then close it"}
MAX_GROUPS, MAX_APPS, MAX_DEVICES = 100, 40, 2000
RETRY_AFTER = 6 * 3600      # a failed step is tried again after this
TRIES = 3                   # ...up to this many times, then it waits for Retry
PILOT_WAIT = 3600           # with "try one device first": the rest an hour after it worked
LIST_WAIT = 2 * 3600        # after a step, how long to wait for the device's new software list
WARN_MIN = 10
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{1,120}$")
_VER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{0,60}$")
_HM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


def version_lt(a: str, b: str) -> bool:
    import wingetidx
    return wingetidx.version_lt(str(a or ""), str(b or ""))


def clean_group(body: dict, old: dict | None = None, known_keys=None, catalogue=None) -> dict:
    """A group from the page's form, checked. Everything must be chosen: there are no defaults. catalogue(id) gives the
    winget package (id, name, ...) or None: an app must be in it, and its name is the catalogue's, never the page's
    (a name is used to find the app's copies, so "Microsoft" with Uninstall would match far too much)."""
    if not isinstance(body, dict):
        raise ValueError("Nothing to save")
    name = " ".join(str(body.get("name") or "").split())[:60]
    if not name:
        raise ValueError("Give the group a name")
    devices = list(dict.fromkeys(str(k) for k in body.get("devices") or [] if str(k).strip()))[:MAX_DEVICES]
    if known_keys is not None:
        devices = [k for k in devices if k in known_keys]
    apps, seen = [], set()
    for a in body.get("apps") or []:
        if not isinstance(a, dict):
            continue
        pid = str(a.get("id") or "").strip()
        if not _ID.match(pid) or pid.casefold() in seen:
            continue
        pkg = catalogue(pid) if catalogue else None
        if catalogue and not pkg:
            raise ValueError(f"{pid} isn't in the winget catalogue")
        if pkg:
            pid, a = str(pkg[0]), {**a, "name": pkg[1] or pkg[0]}
        want = str(a.get("want") or "")
        if want not in WANTS:
            raise ValueError(f"Choose what to do with {a.get('name') or pid}")
        ver = str(a.get("version") or "").strip()
        if want == "pin" and not _VER.match(ver):
            raise ValueError(f"Which version of {a.get('name') or pid}?")
        seen.add(pid.casefold())
        apps.append({"id": pid, "name": " ".join(str(a.get("name") or pid).split())[:80], "want": want,
                     **({"version": ver} if want == "pin" else {})})
        if len(apps) >= MAX_APPS:
            break
    when = str(body.get("when") or "")
    if when not in WHENS:
        raise ValueError("Choose when it may install")
    win = {}
    if when == "window":
        f, t = str((body.get("window") or {}).get("from") or ""), str((body.get("window") or {}).get("to") or "")
        if not _HM.match(f) or not _HM.match(t) or f == t:
            raise ValueError("Choose the time window, e.g. 19:00 to 07:00")
        win = {"from": f, "to": t}
    opened = str(body.get("open") or "")
    if any(a["want"] != "once" for a in apps) and opened not in OPENS:
        raise ValueError("Choose what happens when an app to update or remove is open")
    old = old or {}
    return {"id": old.get("id") or "g" + secrets.token_hex(5), "name": name, "devices": devices, "apps": apps, "when": when,
            **({"window": win} if win else {}), "open": opened if opened in OPENS else "",
            "pilot": body.get("pilot") is True, "alert": body.get("alert") is True,
            "paused": bool(old.get("paused")), "created": old.get("created") or int(time.time()),
            "by": old.get("by") or "", "retry": dict(old.get("retry") or {}), "run_until": old.get("run_until") or 0}


class Groups:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.groups: list[dict] = []
        try:
            d = json.loads(self.path.read_text())
        except (OSError, ValueError):
            d = {}
        for g in d.get("groups") or [] if isinstance(d, dict) else []:
            # Checked as a saved one is (a file from an import, or edited by hand): dropped if it isn't sound
            try:
                if isinstance(g, dict) and re.fullmatch(r"g[0-9a-f]{10}", str(g.get("id") or "")):
                    c = clean_group(g, {**g, "retry": {str(k)[:64]: v for k, v in dict(g.get("retry") or {}).items() if isinstance(v, (int, float))}})
                    self.groups.append({**c, "paused": g.get("paused") is True, "run_until": float(g.get("run_until") or 0)})
            except (ValueError, TypeError, AttributeError):
                continue
        self.groups = self.groups[:MAX_GROUPS]

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"groups": self.groups}, indent=1))
        os.replace(tmp, self.path)

    def get(self, gid: str) -> dict | None:
        return next((g for g in self.groups if g["id"] == gid), None)

    def put(self, body: dict, by: str, known_keys=None, catalogue=None) -> dict:
        old = self.get(str(body.get("id") or "")) if body.get("id") else None
        if body.get("id") and not old:
            raise ValueError("That group has gone")
        if not old and len(self.groups) >= MAX_GROUPS:
            raise ValueError(f"Up to {MAX_GROUPS} groups")
        g = clean_group(body, old, known_keys, catalogue)
        if any(x["name"].casefold() == g["name"].casefold() and x["id"] != g["id"] for x in self.groups):
            raise ValueError("There's already a group with that name")
        g["by"] = g["by"] or str(by or "")[:80]
        if old:
            self.groups[self.groups.index(old)] = g
        else:
            self.groups.append(g)
        self.save()
        return g

    def delete(self, gid: str) -> bool:
        n = len(self.groups)
        self.groups = [g for g in self.groups if g["id"] != gid]
        if len(self.groups) != n:
            self.save()
            return True
        return False

    def for_device(self, key: str) -> list[dict]:
        return [g for g in self.groups if key in g["devices"]]

    def forget_device(self, key: str) -> None:
        changed = False
        for g in self.groups:
            if key in g["devices"]:
                g["devices"].remove(key)
                changed = True
        if changed:
            self.save()


def in_window(g: dict, now: float) -> bool:
    if g.get("when") != "window":
        return True
    w = g.get("window") or {}
    t = time.strftime("%H:%M", time.localtime(now))
    f, to = w.get("from", ""), w.get("to", "")
    return f <= t < to if f < to else (t >= f or t < to)   # 19:00 to 07:00 runs past midnight


def copies(apps: list, pid: str, name: str, match) -> list[dict]:
    """This app's copies in a device's software list, installed for the whole computer: those the winget catalogue
    says are this package (match(app) -> package tuple), else by its name."""
    out = []
    pidf, namef = pid.casefold(), str(name or "").casefold()
    for a in apps or []:
        if a.get("scope") == "user" or a.get("gone"):
            continue
        try:
            pkg = match(a) if match else None
        except Exception:  # noqa: BLE001 - one odd name mustn't stop the rest
            pkg = None
        if pkg and str(pkg[0]).casefold() == pidf:
            out.append({**a, "_arp": pkg[4] or pkg[2] or ""})
        elif not pkg and len(namef) >= 4 and re.match(re.escape(namef) + r"(?![a-z0-9])", str(a.get("name") or "").casefold()):
            out.append({**a, "_arp": ""})   # "7-Zip 24.08 (x64)" for 7-Zip; a whole word, so Git isn't GitHub Desktop
    return out


def need(app: dict, have: list[dict], latest: str | None) -> tuple[str, str, dict | None]:
    """What one app still needs on a device: ("install"|"update"|"uninstall"|"", target version, the copy to change)."""
    want = app["want"]
    if want == "uninstall":
        return ("uninstall", "", have[0]) if have else ("", "", None)
    if not have:
        v = app.get("version") if want == "pin" else latest
        return ("install", v or "", None)
    if want == "once":
        return ("", "", None)
    if want == "pin":
        old = next((c for c in have if version_lt(c.get("version"), app["version"])), None)
        return ("update", app["version"], old) if old else ("", "", None)   # never downgraded
    if not latest:
        return ("", "", None)
    for c in have:
        if version_lt(c.get("version"), c.get("_arp") or latest):
            return ("update", latest, c)
    return ("", "", None)


def steps_for(items: list, gid: str, key: str, pid: str) -> list[dict]:
    """This group's steps for one app on one device, newest first (actions.Actions.items)."""
    pf = pid.casefold()
    return [a for a in reversed(items) if a.get("deploy") == gid and a.get("key") == key and str(a.get("pkg") or "").casefold() == pf]


def status(g: dict, key: str, app: dict, have: list[dict], latest: str | None, items: list, sw_updated: float, now: float,
           why_not: str = "", pilot_ok: bool = True) -> dict:
    """One cell of a group's grid: {"state", "detail", "op"?, "version"?, "copy"?}. States: done, due (Rollcall sends
    it next), sending (on its way), waiting (its window, the first device, its software list), failed, cant."""
    steps = steps_for(items, g["id"], key, app["id"])
    live = next((a for a in steps if a["state"] in ("sent", "waiting", "running")), None)
    if live:
        return {"state": "sending", "detail": live.get("detail") or {"sent": "Sent", "waiting": "Waiting on the device", "running": "Running"}[live["state"]]}
    op, ver, copy = need(app, have, latest)
    last = steps[0] if steps else None
    if not op:
        if app["want"] == "keep" and not latest and have:
            return {"state": "done", "detail": f"Installed {have[0].get('version') or ''} (the catalogue doesn't know its newest)".replace("  ", " ")}
        return {"state": "done", "detail": "Removed" if app["want"] == "uninstall" else f"Installed {', '.join(sorted({str(c.get('version') or '?') for c in have}))}"}
    if last and last["state"] == "done" and now - last.get("updated", 0) < LIST_WAIT and sw_updated < last.get("updated", 0):
        return {"state": "waiting", "detail": f"{last.get('detail') or 'Done'}: waiting for its next software list"}
    if (last and last["state"] == "done" and sw_updated >= last.get("updated", 0) and last.get("op") == op and last.get("version", "") == ver
            and last.get("at", 0) > (g.get("retry") or {}).get(key, 0)):
        # It said it worked, its new list came, and it still needs the same: not sent again and again (an installer
        # that reports success but changes nothing, or a name the list doesn't match), until Retry
        if op == "install":
            return {"state": "cant", "detail": f"{last.get('detail') or 'Installed'}, but it isn't in its software list under that name: not sent again (Retry to try again)"}
        now_ver = ", ".join(sorted({str(c.get("version") or "?") for c in have})) or "it"
        return {"state": "cant", "detail": f"{last.get('detail') or 'Done'}, but Windows still lists {'it' if op == 'uninstall' else 'version ' + now_ver}: not sent again (Retry to try again)"}
    if not ver and op in ("install", "update"):
        return {"state": "cant", "detail": "The winget catalogue doesn't know its newest version yet"}
    if why_not:
        return {"state": "cant", "detail": why_not}
    tries = [a for a in steps if a["state"] == "failed" and a.get("op") == op and a.get("version", "") == ver
             and a.get("at", 0) > (g.get("retry") or {}).get(key, 0)]
    cell = {"op": op, "version": ver, **({"copy": {k: copy.get(k) for k in ("name", "version", "code", "arch")}} if copy else {})}
    if tries:
        if len(tries) >= TRIES:
            return {**cell, "state": "failed", "detail": f"{tries[0].get('detail') or 'Failed'} (tried {len(tries)} times: Retry to try again)"}
        if now - tries[0].get("updated", 0) < RETRY_AFTER:
            return {**cell, "state": "failed", "detail": f"{tries[0].get('detail') or 'Failed'} (tries again later)"}
    if g.get("paused"):
        return {**cell, "state": "waiting", "detail": "The group is paused"}
    if not in_window(g, now) and now >= (g.get("run_until") or 0):
        w = g.get("window") or {}
        return {**cell, "state": "waiting", "detail": f"Waiting for {w.get('from')} to {w.get('to')}"}
    if not pilot_ok:
        return {**cell, "state": "waiting", "detail": "Waiting for the first device to finish"}
    what = {"install": f"Install {ver}", "update": f"Update to {ver}", "uninstall": "Uninstall"}[op]
    return {**cell, "state": "due", "detail": what}


def pilot_ok(g: dict, key: str, app: dict, op: str, ver: str, items: list, devices_due: list, now: float) -> bool:
    """With "try one device first": the first device (by name) that needs it goes first; the rest an hour after it
    worked there. If it failed there, the rest wait."""
    if not g.get("pilot") or not devices_due:
        return True
    pf = app["id"].casefold()
    done = [a for a in items if a.get("deploy") == g["id"] and str(a.get("pkg") or "").casefold() == pf and a.get("op") == op
            and a.get("version", "") == ver and a["state"] == "done"]
    if done:
        return now - min(a.get("updated", 0) for a in done) >= PILOT_WAIT
    tried = [a for a in items if a.get("deploy") == g["id"] and str(a.get("pkg") or "").casefold() == pf and a.get("op") == op
             and a.get("version", "") == ver and a["state"] in ("sent", "waiting", "running", "failed")]
    if tried:   # the first device is still at it, or it failed there: the rest wait, it carries on
        return key in {a["key"] for a in tried}
    return key == devices_due[0]
