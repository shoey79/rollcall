"""Each person's own dashboard choices (owner's request, 9 Dec): the new or classic style, light, dark or the device's
own setting, and which tab Rollcall opens on.

Kept here, by Home Assistant user id, rather than in the browser, so a choice follows the person to any computer or
phone, the way What's new does. Someone who hasn't chosen gets the `ui_style` option (Settings, Display), "classic"
unless an admin changes it, the device's own light or dark, and the Overview.
"""
from __future__ import annotations

import json
import logging
import re
import threading
from pathlib import Path

log = logging.getLogger("ping_monitor")

STYLES = ("classic", "new")
THEMES = ("auto", "light", "dark")
_TAB = re.compile(r"^[a-z0-9]{1,16}$")   # a tab's id (main.clean_views), or "" for the Overview
MAX_USERS = 500


def clean(changes) -> dict:
    """The parts of a change that are valid; anything else is refused."""
    if not isinstance(changes, dict):
        raise ValueError("expected an object")
    out = {}
    for k, v in changes.items():
        if k == "style":
            if v not in STYLES:
                raise ValueError("style is classic or new")
        elif k == "theme":
            if v not in THEMES:
                raise ValueError("theme is auto, light or dark")
        elif k in ("fold_tabs", "eol_open"):   # "Your tabs" folded (9 Dec); an end-of-life OS's vulnerabilities shown (10 Dec)
            if not isinstance(v, bool):
                raise ValueError(f"{k} is true or false")
        elif k == "uptime_range":   # the Overview's uptime box (10 Dec)
            if v not in ("24h", "7d", "30d"):
                raise ValueError("uptime_range is 24h, 7d or 30d")
        elif k == "start":
            v = str(v or "")
            if v and v != "home" and not _TAB.match(v):
                raise ValueError("start is a tab's id")
        else:
            raise ValueError(f"unknown setting {k!r}")
        out[k] = v
    return out


class UiPrefs:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.Lock()
        self.users: dict[str, dict] = {}
        self.loaded = False

    def _load(self) -> None:
        """Read on first use, not at start-up: a backup being restored is put in place after the add-on starts."""
        if self.loaded:
            return
        self.loaded = True
        path = self.path
        try:
            raw = json.loads(path.read_text())
            self.users = {str(k): v for k, v in (raw.get("users") or {}).items() if isinstance(v, dict)}
        except FileNotFoundError:
            pass
        except (OSError, ValueError) as e:
            log.warning("Couldn't read the dashboard choices (%s); starting afresh", e)

    def get(self, uid: str, default_style: str) -> dict:
        self._load()
        mine = self.users.get(uid or "local") or {}
        style = mine.get("style") if mine.get("style") in STYLES else (default_style if default_style in STYLES else "classic")
        return {"style": style, "theme": mine.get("theme") if mine.get("theme") in THEMES else "auto",
                "start": str(mine.get("start") or ""), "fold_tabs": mine.get("fold_tabs") is True,
                "eol_open": mine.get("eol_open") is True,
                "uptime_range": mine.get("uptime_range") if mine.get("uptime_range") in ("24h", "7d", "30d") else "7d",
                "chosen": "style" in mine,
                "default_style": default_style}

    def set(self, uid: str, changes: dict) -> None:
        changes = clean(changes)
        with self.lock:
            self._load()
            key = uid or "local"
            if key not in self.users and len(self.users) >= MAX_USERS:
                raise ValueError("too many people")
            self.users[key] = {**(self.users.get(key) or {}), **changes}
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"users": self.users}, indent=1))
            tmp.replace(self.path)
