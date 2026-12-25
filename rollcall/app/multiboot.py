"""One PC, several operating systems (GitHub #29, 1.143): devices combined into one PC.

Each OS keeps its own device entry, agent, checks and history; combining only changes how they're shown and alerted
on. The first device is the PC's main entry (the one listed); the others are listed under it. Whichever OS is running
is monitored as usual; the others are "not running" (never an offline alert). When none is running, the main entry
alerts as the PC, by its own schedule; the others stay quiet.

Stored in multiboot.json as {"links": {other_key: main_key}}, so "Separate again" just removes a line.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

MAX_MEMBERS = 4   # a main entry and up to three more operating systems


class Store:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.links: dict[str, str] = {}
        self.hidden: set[str] = set()   # devices where "Not needed here" was pressed (the offer to combine isn't shown)
        try:
            raw = json.loads(self.path.read_text())
            links = raw.get("links") if isinstance(raw, dict) else None
            if isinstance(links, dict):
                self.links = {str(k): str(v) for k, v in links.items() if isinstance(k, str) and isinstance(v, str) and k != v}
            hid = raw.get("hidden") if isinstance(raw, dict) else None
            if isinstance(hid, list):
                self.hidden = {str(k) for k in hid if isinstance(k, str)}
        except (OSError, ValueError):
            pass

    def save(self) -> None:
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"links": self.links, "hidden": sorted(self.hidden)}, indent=1))
        os.replace(tmp, self.path)

    def main_of(self, key: str) -> str:
        """The PC's main entry for this device (itself when it's the main one or not combined)."""
        return self.links.get(key, key)

    def members(self, key: str) -> list[str]:
        """Every device of this one's PC, main entry first; [] when it isn't combined."""
        main = self.main_of(key)
        others = sorted(k for k, v in self.links.items() if v == main)
        return [main, *others] if others else []

    def combine(self, key: str, into: str, exists) -> str:
        """Lists `key` (and any devices already under it) under `into`'s PC. Returns the main entry's key."""
        if key == into:
            raise ValueError("A device can't be combined with itself")
        main = self.main_of(into)
        if main == key or self.main_of(key) == main:
            raise ValueError("They're already the same PC")
        moving = [key, *[k for k, v in self.links.items() if v == key]]
        if len(set(self.members(main) or [main]) | set(moving)) > MAX_MEMBERS:
            raise ValueError(f"A PC can have up to {MAX_MEMBERS} operating systems")
        for k in moving:
            if not exists(k):
                raise ValueError("That device isn't there any more")
            self.links[k] = main
        self.save()
        return main

    def separate(self, key: str) -> list[str]:
        """Takes `key` out of its PC. The main entry separated: the next one becomes the main entry for the rest."""
        main = self.main_of(key)
        rest = [k for k in self.members(main) if k != key]
        if not rest:
            return []
        for k in list(self.links):
            if k == key or self.links[k] == main:
                del self.links[k]
        if len(rest) > 1:
            for k in rest[1:]:
                self.links[k] = rest[0]
        self.save()
        return rest

    def forget(self, key: str) -> None:
        """A device was removed: take it out (its PC carries on with the others)."""
        if key in self.links or key in self.links.values():
            self.separate(key)
        if key in self.hidden:
            self.hidden.discard(key)
            self.save()

    def hide(self, key: str) -> None:
        self.hidden.add(key)
        self.save()

    def show_all(self) -> None:
        if self.hidden:
            self.hidden.clear()
            self.save()


def running(members: list[dict], now: float, fresh: float) -> str:
    """Which member is running: {key, agent, live (agent service connected), seen (last report), up (answering now)}.
    An agent's word comes first, as two operating systems on one PC usually share its address, so a ping answers for
    whichever is up: the member whose agent service is connected or reported most recently (within `fresh`). With no
    agent speaking, the first member answering (main entry first). "" when none is."""
    talking = [m for m in members if m.get("agent") and (m.get("live") or (m.get("seen") and now - m["seen"] <= fresh))]
    if talking:
        return max(talking, key=lambda m: (bool(m.get("live")), m.get("seen") or 0))["key"]
    for m in members:
        if not m.get("agent") and m.get("up"):
            return m["key"]
    return ""
