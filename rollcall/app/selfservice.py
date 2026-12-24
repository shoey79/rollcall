"""Self Service on Windows workstations (1.141, owner 22 Dec): a Rollcall icon by the clock that lists, in plain words,
what the signed-in user can fix on their own computer, with one button each, and Windows' own tools in one place.

How it stays safe:
- Off until an admin turns it on, and then only on the computers chosen (groups and single computers), never on a
  server (RD and shared servers included).
- Rollcall decides what each computer may do. With each report reply it sends a policy signed with its own key, and
  one "offer" per action the user may take: an ordinary Rollcall action, signed for that computer, single-use and
  expiring. A press queues one of those offers; the agent runs it as it runs any action from Rollcall, checking the
  signature again. Nothing a user writes can make the agent run anything Rollcall didn't sign for that computer.
- The list of issues is worked out here, from the agent's own report, in plain words only: no vulnerability detail,
  no account or domain names. Files holding passwords are listed only for the profile they're in (owner, 22 Dec),
  by where they are, never what's in them.
- Every press is reported and kept, and limited per computer per hour.

This module has the settings, the decisions and the texts; main.py stores them and sends them.
"""
from __future__ import annotations

import re
import secrets
import time

# What a user may be offered, and the ordinary action each one is (action, mode, warn minutes). The agent has the
# same list (RollcallAgent.ps1, $SelfServiceKinds): a kind not on both is never offered or run.
KINDS = {
    "updates": ("updates_install", "now", 0),
    "chrome": ("chrome_update", "warn", 0),
    "edge": ("edge_update", "warn", 0),
    "defender_update": ("defender_update", "now", 0),
    "defender_scan": ("defender_scan", "now", 0),
    "updates_check": ("updates_scan", "now", 0),
    "gp_refresh": ("gp_refresh", "now", 0),
    "net_fix": ("net_fix", "now", 0),
    "sfc_scan": ("sfc_scan", "now", 0),
}
# The Tools tab, in its order: (kind, title, what it does)
TOOLS = (
    ("defender_scan", "Quick virus scan", "About 5 minutes."),
    ("defender_update", "Update virus protection", "Gets the newest virus definitions."),
    ("updates_check", "Check for updates", "Windows and Software Center."),
    ("gp_refresh", "Get the latest settings from IT", "Refreshes policies, printers and mapped drives."),
    ("net_fix", "Fix the network connection", "Gets a new network address and clears saved names."),
    ("sfc_scan", "Check for problems with system files", "About 15 minutes. Repairs are left to IT."),
)
# Restart was taken out of Self Service (owner, 24 Dec): a stored setting that still allows it is dropped quietly
RETIRED = ("restart",)
# What an admin can allow, in the settings' order: (key, label). "software" covers app updates from Rollcall and
# installs from Software Center.
ALLOW = (
    ("updates", "Install waiting Windows updates"),
    ("chrome", "Update Google Chrome"),
    ("edge", "Update Microsoft Edge"),
    ("defender_update", "Update virus protection"),
    ("defender_scan", "Quick virus scan"),
    ("updates_check", "Check for updates"),
    ("gp_refresh", "Get the latest settings from IT"),
    ("net_fix", "Fix the network connection"),
    ("sfc_scan", "Check system files"),
    ("software", "Software: app updates (never for apps from Software Center)"),
)
APP_HOW = ("detect", "self", "sc", "never")   # per app: detect / updates itself / Software Center only / never by users
OFFER_HOURS = 26          # each offer lasts a day and a bit: a fresh set comes with every report reply
LIMIT_DEFAULT = 5
PRESSES_KEPT = 200
_NAME = re.compile(r"^[^\x00-\x1f]{1,60}$")


def defaults() -> dict:
    return {"on": False, "groups": [], "hosts": [], "allow": [k for k, _ in ALLOW], "limit": LIMIT_DEFAULT, "apps": {}}


def clean(raw, current: dict | None = None) -> dict:
    """The settings as an admin sent them, checked. Raises ValueError with words for the page."""
    if not isinstance(raw, dict):
        raise ValueError("expected the self-service settings")
    out = {**defaults(), **(current or {})}
    if "on" in raw:
        out["on"] = raw["on"] is True
    for k in ("groups", "hosts"):
        if k in raw:
            v = raw[k]
            if not isinstance(v, list) or len(v) > 2000:
                raise ValueError(f"expected a list of {k}")
            items = []
            for x in v:
                x = " ".join(str(x or "").split())
                if not x or not _NAME.match(x) or (k == "hosts" and len(x) > 200):
                    raise ValueError(f"'{str(x)[:40]}' isn't a {k[:-1]} name")
                if x not in items:
                    items.append(x)
            out[k] = items
    if "allow" in raw:
        v = raw["allow"]
        known = {k for k, _ in ALLOW}
        v = [x for x in v if str(x) not in RETIRED] if isinstance(v, list) else v
        if not isinstance(v, list) or any(str(x) not in known for x in v):
            raise ValueError("unknown action in the list allowed")
        out["allow"] = [k for k, _ in ALLOW if k in {str(x) for x in v}]
    if "limit" in raw:
        try:
            n = int(raw["limit"])
        except (TypeError, ValueError):
            raise ValueError("the limit is a number of presses an hour") from None
        if not 1 <= n <= 60:
            raise ValueError("choose a limit from 1 to 60 presses an hour")
        out["limit"] = n
    if "apps" in raw:
        v = raw["apps"]
        if not isinstance(v, dict) or len(v) > 500:
            raise ValueError("expected how each app is updated")
        apps = {}
        for name, how in v.items():
            name = " ".join(str(name or "").split())[:120]
            if not name or how not in APP_HOW:
                raise ValueError(f"'{name[:40]}': choose detect, updates itself, Software Center only or never")
            if how != "detect":
                apps[name] = how
        out["apps"] = apps
    return out


def is_workstation(report: dict | None) -> bool:
    """A Windows desktop OS, never a server (RD and shared servers are servers)."""
    r = report or {}
    os_name = str(r.get("os") or "")
    return r.get("os_family", "windows") == "windows" and "windows" in os_name.casefold() and "server" not in os_name.casefold()


def chosen(cfg: dict, host_key: str, host_name: str, group: str) -> bool:
    if not cfg.get("on"):
        return False
    hosts = {str(x).casefold() for x in cfg.get("hosts") or []}
    return (host_key.casefold() in hosts or host_name.casefold() in hosts
            or (bool(group) and group.casefold() in {str(x).casefold() for x in cfg.get("groups") or []}))


def why_not(cfg: dict, report: dict | None, host_key: str, host_name: str, group: str) -> str:
    """'' when this computer gets Self Service now, else why not, in words."""
    if not cfg.get("on"):
        return "Self Service is off"
    if not chosen(cfg, host_key, host_name, group):
        return "not one of the computers chosen"
    if not is_workstation(report):
        return "only for Windows workstations, never servers"
    return ""


def profile_of(path: str) -> tuple[str, str] | None:
    """(profile folder name, the path inside it) for a file in a user's own profile, else None. Only profiles under
    the Users folder: other users' shares, system folders and other drives stay for admins only (owner, 22 Dec)."""
    m = re.match(r"^[A-Za-z]:\\Users\\([^\\]+)\\(.+)$", str(path or ""))
    if not m or m.group(1).casefold() in ("public", "default", "default user", "all users"):
        return None
    return m.group(1), m.group(2)


def files_key(files) -> str:
    """Which set of files a user chose to keep: a new file, or one gone, asks again."""
    import hashlib
    return hashlib.sha256("\n".join(sorted(set(str(f) for f in files))).encode()).hexdigest()[:16]


def issues(report: dict, checks: list[dict], findings: list[dict], now: float, reboot_since: float | None = None,
           browsers: list[str] | None = None, sc_browsers: set | None = None, kept: dict | None = None) -> list[dict]:
    """What the user sees on the To fix tab, worked out from the agent's report: plain words only.
    Each: {id, kind (what a press offers, or "" for none), title, text, level (amber/red), it_told, profile?, files?}
    sc_browsers: browsers whose own updates are off by policy, so IT delivers them through Software Center: never a
    button (owner, 24 Dec). kept: {profile: files_key} where the user chose to keep their password files (IT told).
    A waiting restart isn't shown: restarting was taken out of Self Service (owner, 24 Dec)."""
    by = {c.get("key"): c for c in checks or []}
    out = []
    pend = report.get("updates_pending")
    if isinstance(pend, int) and pend > 0:
        out.append({"id": "updates", "kind": "updates", "title": f"{pend} Windows update{'' if pend == 1 else 's'} {'is' if pend == 1 else 'are'} ready",
                    "text": "They install in the background. You can keep working.", "level": "amber"})
    for name in browsers or []:   # out of date, or not updating itself (agents.browsers_stuck, browser_latest)
        name = str(name or "")
        kind = "chrome" if "chrome" in name.casefold() else "edge" if "edge" in name.casefold() else ""
        if kind and name in (sc_browsers or set()):
            out.append({"id": kind, "kind": "", "title": f"{name} needs updating", "it_told": True,
                        "text": f"IT updates {name.split()[-1]} through Software Center. Nothing for you to do.", "level": "amber"})
        elif kind:
            out.append({"id": kind, "kind": kind, "title": f"{name} needs updating",
                        "text": f"{name.split()[-1]} closes and opens again. Your tabs come back.", "level": "amber"})
    d = by.get("defender") or {}
    if d.get("status") in ("warn", "crit") and "definition" in str(d.get("detail") or "").casefold():
        out.append({"id": "defender", "kind": "defender_update", "title": "Virus protection is out of date",
                    "text": "Getting the newest definitions takes a minute or two.", "level": "amber"})
    for v in ((by.get("disk") or {}).get("info") or {}).get("volumes") or []:
        if v.get("level") in ("warn", "crit"):
            name = str(v.get("name") or v.get("drive") or "").rstrip("\\")[:10]
            out.append({"id": f"disk:{name}", "kind": "", "title": f"Drive {name} is nearly full",
                        "text": "Nothing for you to do: IT has been told.", "level": "amber", "it_told": True})
    per = {}
    for f in findings or []:
        p = profile_of(f.get("path"))
        if p:
            per.setdefault(p[0], []).append(p[1])
    for prof, files in sorted(per.items()):
        files = sorted(set(files))
        shown = " and ".join(files[:2]) if len(files) <= 2 else f"{', '.join(files[:2])} and {len(files) - 2} more"
        title = f"Passwords saved in {len(files)} of your file{'' if len(files) == 1 else 's'}"
        if (kept or {}).get(prof) == files_key(files):   # the user chose to keep them: IT knows
            out.append({"id": f"passwords:{prof}", "kind": "", "profile": prof, "files": files[:50], "level": "amber",
                        "it_told": True, "kept": True, "title": title,
                        "text": "You chose to keep these files. IT has been told."})
            continue
        out.append({"id": f"passwords:{prof}", "kind": "", "profile": prof, "files": files[:50], "level": "amber",
                    "title": title, "text": f"{shown}. Move them to a password manager, then delete the files."})
    return out


def software(apps: list[dict], newer: dict, mecm: dict | None, cfg: dict, winget_ok: set) -> list[dict]:
    """The Software tab: each out-of-date app, and how this user can update it.
    how: "sc" (IT delivers it through Software Center: no button, owner 24 Dec), "app" (Rollcall can update it: one
    button), "wait" (IT updates it and hasn't published this version yet), "told" (IT has been told), "dup" (the new
    version is installed already in the other architecture: this older copy is IT's to remove; other: "64-bit")."""
    sc = {}   # what Software Center offers and hasn't installed, by its name (what sc_install names, signed)
    for u in (mecm or {}).get("updates") or []:
        if isinstance(u, dict) and u.get("name") and int(u.get("state", 0) or 0) in (0, 1):
            sc[str(u["name"]).casefold()] = str(u["name"])[:200]
    out = []
    for i, a in enumerate(apps or []):
        if i not in newer:
            continue
        name, ver, to = str(a.get("name") or ""), str(a.get("version") or ""), str(newer[i].get("version") or "")
        how_set = (cfg.get("apps") or {}).get(name, "detect")
        if how_set == "never":
            continue
        pkg = str(newer[i].get("id") or "")
        sc_id = next((v for k, v in sc.items() if name.casefold() in k), "")
        import appupdate
        dup = appupdate.newer_copy(apps, i, to)
        if dup:   # the newer version is there in the other architecture: this old copy is the one to remove
            out.append({"name": name[:80], "from": ver[:30], "to": to[:30], "how": "dup", "other": dup})
            continue
        if sc_id and how_set in ("detect", "sc"):
            how = "sc"
        elif pkg.casefold() in winget_ok and how_set in ("detect", "self"):
            how = "app"
        elif how_set == "sc":
            how = "wait"
        else:
            how = "told"
        out.append({"name": name[:80], "from": ver[:30], "to": to[:30], "how": how,
                    **({"pkg": pkg, "arch": "x86" if a.get("arch") == "x86" else "x64"} if how == "app" else {})})
    return out[:30]


def new_offer(kind: str, now: float, extra: dict | None = None) -> dict:
    """An ordinary Rollcall action for one press: single-use (its own id) and expiring."""
    action, mode, warn = KINDS[kind] if kind in KINDS else (kind, "now", 0)
    return {"id": secrets.token_hex(8), "kind": kind, "action": action, "mode": mode, "warn": warn,
            "expires": int(now + OFFER_HOURS * 3600), **(extra or {})}


def policy_text(device: str, cfg: dict, expires: int) -> bytes:
    """What Rollcall signs for a computer's Self Service: on, its limit, until when (the agent builds the same)."""
    return f"rollcall-selfservice/1\ndevice={device}\non=1\nlimit={int(cfg.get('limit') or LIMIT_DEFAULT)}\nexpires={int(expires)}\n".encode()


def clean_presses(raw) -> list[dict]:
    """Presses an agent reports: who, what, when and how it went. Kept short and plain."""
    out = []
    for p in raw if isinstance(raw, list) else []:
        if not isinstance(p, dict):
            continue
        kind = str(p.get("kind") or "")
        if kind not in KINDS and kind not in ("sc_install", "app_update", "show_files", "open_sc", "keep_files", "restart"):
            continue
        try:
            at = float(p.get("at") or 0)
        except (TypeError, ValueError):
            continue
        out.append({"id": re.sub(r"[^0-9a-f]", "", str(p.get("id") or ""))[:16], "kind": kind, "at": at,
                    "user": re.sub(r"[^\w.\- ]", "", str(p.get("user") or ""))[:40],
                    "state": str(p.get("state") or "")[:20] if p.get("state") in ("queued", "running", "done", "failed", "refused", "waiting") else "",
                    "detail": str(p.get("detail") or "")[:200], "what": str(p.get("what") or "")[:80]})
    return out[:50]


KIND_WORDS = {"restart": "restarted to finish updates", "updates": "installed Windows updates", "chrome": "updated Google Chrome",
              "edge": "updated Microsoft Edge", "defender_update": "updated virus protection", "defender_scan": "ran a quick virus scan",
              "updates_check": "checked for updates", "gp_refresh": "got the latest settings from IT", "net_fix": "fixed the network connection",
              "sfc_scan": "checked system files", "sc_install": "installed from Software Center", "app_update": "updated an app",
              "show_files": "looked at files holding passwords", "open_sc": "opened Software Center",
              "keep_files": "chose to keep files holding passwords"}


def press_words(p: dict) -> str:
    w = KIND_WORDS.get(p.get("kind"), "pressed a button")
    if p.get("kind") in ("sc_install", "app_update") and p.get("what"):
        w = f"{'installed' if p['kind'] == 'sc_install' else 'updated'} {p['what']}"
    if p.get("state") in ("queued", "running"):
        w = "started: " + w
    return w


def waiting_check(presses: list[dict], kind: str, what: str, checked: float) -> str:
    """After an update is asked for, its button stays away until a software check after it finished (owner, 24 Dec:
    VLC updated, the button came back with the next reply). "busy" while it runs, "done" until that check, else ""."""
    for p in reversed(presses or []):
        if p.get("kind") != kind or (what and p.get("what") != what):
            continue
        if p.get("state") in ("queued", "running", "waiting"):
            return "busy"
        if p.get("state") == "done":
            return "done" if (checked or 0) <= (p.get("done_at") or p.get("at") or 0) else ""
        return ""   # failed or refused: offered again
    return ""


def kept_files(presses: list[dict]) -> dict:
    """{profile: files_key} for each profile whose user chose to keep their password files (the newest choice)."""
    out = {}
    for p in presses or []:
        if p.get("kind") == "keep_files" and p.get("what") and p.get("files"):
            out[p["what"]] = p["files"]
    return out


def now() -> float:
    return time.time()


class Store:
    """The settings and every computer's presses, in one file in the add-on's data folder."""

    def __init__(self, path):
        import json
        from pathlib import Path
        self.path = Path(path)
        self.cfg, self.presses = defaults(), {}
        try:
            d = json.loads(self.path.read_text())
            self.cfg = clean(d.get("cfg") or {}, defaults())
            self.presses = {str(k): [p for p in v if isinstance(p, dict)][-PRESSES_KEPT:]
                            for k, v in (d.get("presses") or {}).items() if isinstance(v, list)}
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        import json
        import privfile
        privfile.write(self.path, json.dumps({"cfg": self.cfg, "presses": self.presses}))

    def record(self, key: str, presses: list[dict]) -> list[dict]:
        """An agent's presses, newest state of each kept (by its id). Returns those not seen before."""
        have = self.presses.setdefault(key, [])
        by_id = {p.get("id"): p for p in have if p.get("id")}
        new = []
        t = time.time()
        for p in presses:
            if p.get("id") and p["id"] in by_id:
                old = by_id[p["id"]]
                if p.get("state") == "done" and old.get("state") != "done":
                    old["done_at"] = t   # Rollcall's own clock, to compare with its next software check
                old.update({k: p[k] for k in ("state", "detail") if p.get(k)})
            else:
                if p.get("state") == "done":
                    p["done_at"] = t
                have.append(p)
                new.append(p)
        have.sort(key=lambda p: p.get("at") or 0)
        del have[:-PRESSES_KEPT]
        if presses:
            self.save()
        return new

    def recent(self, keys=None, n: int = 50) -> list[dict]:
        out = [{**p, "key": k} for k, v in self.presses.items() if keys is None or k in keys for p in v]
        return sorted(out, key=lambda p: -(p.get("at") or 0))[:n]
