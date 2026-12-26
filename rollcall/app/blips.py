"""Shared blips (owner, 26 Dec: "3 Smart IR receivers going offline, all at the same time... they respond to requests...
but RC sees them as down"). Devices that keep missing a single check at the same moment, and all answer again at the
retry, almost always share something that hiccupped (their Wi-Fi access point, or that network's router), not three
failures at once.

Rollcall notes each single missed check (missed once, answering again at the retry). Two devices whose single misses
came within `window` seconds of each other LINK_MIN times in the last week are linked, and linked devices form a group.
For a device in a group, a first miss doesn't turn it amber; at the retry:
  - answering again, and another of its group missed at the same moment: a shared blip. Neither up nor down in its
    uptime (a grey mark on its bar), no alert, and counted here;
  - answering again, alone: an ordinary single miss, counted as down as before (it was never shown amber);
  - still not answering: amber, then red, as usual (the first miss counts as down).
Kept in blips.json beside the other add-on files, for a week."""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

log = logging.getLogger("rollcall.blips")

WEEK = 7 * 86400
LINK_MIN = 3          # single misses at the same moment, in a week, that link two devices
MAX_PER_DEVICE = 500  # single misses (and blips) kept for each device


class Blips:
    def __init__(self, path: Path | None):
        self.path = path
        self.misses: dict[str, list[float]] = {}   # each device's single misses (when it first missed)
        self.blips: dict[str, list[float]] = {}    # those found shared
        self._links: tuple[float, float, dict] | None = None   # (worked out at, window, links)
        self._dirty = False
        self._load()

    # -- kept -------------------------------------------------------------------------------------------------------
    def _load(self) -> None:
        if not self.path:
            return
        try:
            d = json.loads(self.path.read_text())
            for name in ("misses", "blips"):
                got = d.get(name) or {}
                setattr(self, name, {str(k): sorted(float(t) for t in v if isinstance(t, (int, float)))[-MAX_PER_DEVICE:]
                                     for k, v in got.items() if isinstance(v, list)})
        except FileNotFoundError:
            pass
        except (OSError, ValueError, TypeError, AttributeError) as e:
            log.warning("Couldn't read the shared blips (%s); starting afresh", e)

    def save(self) -> None:
        """Written when something changed (the monitoring loop calls it now and then)."""
        if not self._dirty or not self.path:
            return
        self._dirty = False
        tmp = self.path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps({"misses": self.misses, "blips": self.blips}))
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("Couldn't save the shared blips: %s", e)

    def _prune(self, now: float) -> None:
        for d in (self.misses, self.blips):
            for k in list(d):
                d[k] = [t for t in d[k] if t > now - WEEK][-MAX_PER_DEVICE:]
                if not d[k]:
                    del d[k]

    def forget(self, key: str) -> None:
        """A device removed: its misses and blips go, and it's no longer in anyone's group."""
        if self.misses.pop(key, None) is not None or self.blips.pop(key, None) is not None:
            self._dirty, self._links = True, None

    # -- noting -----------------------------------------------------------------------------------------------------
    def note_miss(self, key: str, at: float, now: float | None = None) -> None:
        """A single missed check: missed at `at`, answering again at the retry."""
        now = now or time.time()
        lst = self.misses.setdefault(key, [])
        if not lst or abs(lst[-1] - at) > 1:
            lst.append(at)
            lst.sort()
        self._prune(now)
        self._dirty, self._links = True, None

    def mark_blip(self, key: str, at: float) -> bool:
        """Its miss at `at` was shared. False if it was already counted."""
        lst = self.blips.setdefault(key, [])
        if any(abs(t - at) <= 1 for t in lst):
            return False
        lst.append(at)
        lst.sort()
        self._dirty = True
        return True

    def is_blip(self, key: str, at: float) -> bool:
        return any(abs(t - at) <= 1 for t in self.blips.get(key, []))

    # -- groups -----------------------------------------------------------------------------------------------------
    def links(self, window: float, now: float | None = None) -> dict[str, set[str]]:
        """Each device linked to the others it keeps missing with (LINK_MIN or more times in a week)."""
        now = now or time.time()
        if self._links and self._links[1] == window and now - self._links[0] < 60:
            return self._links[2]
        since = now - WEEK
        recent = {k: [t for t in v if t > since] for k, v in self.misses.items()}
        recent = {k: v for k, v in recent.items() if len(v) >= LINK_MIN}
        keys, out = sorted(recent), {}
        for i, a in enumerate(keys):
            for b in keys[i + 1:]:
                bs, j, n = recent[b], 0, 0
                for t in recent[a]:   # both lists are in order: one pass
                    while j < len(bs) and bs[j] < t - window:
                        j += 1
                    if j < len(bs) and abs(bs[j] - t) <= window:
                        n += 1
                if n >= LINK_MIN:
                    out.setdefault(a, set()).add(b)
                    out.setdefault(b, set()).add(a)
        self._links = (now, window, out)
        return out

    def group(self, key: str, window: float, now: float | None = None) -> set[str]:
        """The others in its group (everyone reachable through links), or nothing."""
        links, seen, todo = self.links(window, now), set(), [key]
        while todo:
            k = todo.pop()
            for p in links.get(k, ()):
                if p not in seen and p != key:
                    seen.add(p)
                    todo.append(p)
        return seen

    def groups(self, window: float, now: float | None = None) -> list[set[str]]:
        links, out, seen = self.links(window, now), [], set()
        for k in sorted(links):
            if k in seen:
                continue
            g = {k} | self.group(k, window, now)
            seen |= g
            out.append(g)
        return out

    def shared_with(self, key: str, at: float, window: float, now: float | None = None) -> list[tuple[str, float]]:
        """The others in its group that missed within `window` of `at`: (device, when it missed)."""
        out = []
        for p in sorted(self.group(key, window, now)):
            near = [t for t in self.misses.get(p, []) if abs(t - at) <= window]
            if near:
                out.append((p, min(near, key=lambda t: abs(t - at))))
        return out

    def count(self, key: str, now: float | None = None, days: float = 7) -> tuple[int, float | None]:
        """How many shared blips in the last `days`, and the newest."""
        now = now or time.time()
        lst = [t for t in self.blips.get(key, []) if t > now - days * 86400]
        return len(lst), (lst[-1] if lst else None)
