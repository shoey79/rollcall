"""Rollcall's own disk reads and writes (owner, 12 Dec: Home Assistant's disk was reading 200-600 MB/s, twice, and
Rollcall was a suspect). Once a minute, what Rollcall itself read from and wrote to disk (/proc/self/io, the whole
process), kept for a day in memory, with what it was busy with at the time, so a heavy minute can be put down to
something (or Rollcall cleared). A minute reading more than WARN_BPS is written to the log, naming what it was doing.
"""
from __future__ import annotations

import collections
import contextlib
import time

WARN_BPS = 50 * 1024 * 1024     # 50 MB/s over a minute: worth a line in the log
KEEP = 1440                     # a day of minutes


def read_proc(path: str = "/proc/self/io") -> tuple[int, int, int] | None:
    """(bytes read from disk, bytes written to disk, bytes read in all) by this process so far, or None where it can't
    be read. Reads from disk are only what the disk actually had to fetch: a file Linux already holds in memory (its
    page cache, e.g. read again soon after) costs the disk nothing and counts 0 there, but is in "read in all"."""
    try:
        with open(path) as f:
            d = dict(line.strip().split(": ", 1) for line in f if ": " in line)
        return int(d["read_bytes"]), int(d["write_bytes"]), int(d.get("rchar") or 0)
    except (OSError, KeyError, ValueError):
        return None


class DiskIO:
    def __init__(self, reader=read_proc):
        self.reader = reader
        self.minutes: collections.deque = collections.deque(maxlen=KEEP)   # (ts, read B/s, write B/s, busy with)
        self.busy: dict = {}       # what Rollcall is doing now -> how many at once
        self.seen: set = set()     # what it did during the current minute
        self.last = None

    @contextlib.contextmanager
    def doing(self, what: str):
        """Around something that may read a lot: the minute it falls in is put down to it."""
        self.busy[what] = self.busy.get(what, 0) + 1
        self.seen.add(what)
        try:
            yield
        finally:
            self.busy[what] -= 1
            if not self.busy[what]:
                del self.busy[what]

    def sample(self, now: float | None = None) -> dict | None:
        """Called once a minute. Returns the minute just measured (or None for the first, or when it can't be read)."""
        now = time.time() if now is None else now
        cur = self.reader()
        if cur is None:
            return None
        cur = tuple(cur) + (0,) * (3 - len(cur))
        prev, self.last = self.last, (now, cur[0], cur[1], cur[2])
        if prev is None or now <= prev[0]:
            return None
        secs = now - prev[0]
        what = sorted(self.seen | set(self.busy))
        self.seen = set(self.busy)
        row = {"at": now, "read": max(0, cur[0] - prev[1]) / secs, "write": max(0, cur[1] - prev[2]) / secs, "what": what,
               "all": max(0, cur[2] - prev[3]) / secs}
        self.minutes.append((row["at"], row["read"], row["write"], what, row["all"]))
        return row

    def summary(self, now: float | None = None) -> dict:
        """For the dashboard: now, the day's peak and what it was doing, and 48 half-hour maximums (oldest first)."""
        now = time.time() if now is None else now
        rows = [r for r in self.minutes if now - r[0] <= 86400]
        if not rows:
            return {"read": None, "write": None, "peak": None, "bins": []}
        peak = max(rows, key=lambda r: r[1])
        most = max(rows, key=lambda r: r[4] if len(r) > 4 else 0)
        # Nothing read from disk all day: no "peak" to name (1.133: it named the first minute, at 0 KB/s)
        peak_out = {"at": peak[0], "read": peak[1], "what": peak[3]} if peak[1] > 0 else None
        half = 1800
        top = int(now // half) * half
        bins = [0.0] * 48
        for at, rd, *_ in rows:
            i = 47 - int((top - int(at // half) * half) // half)
            if 0 <= i < 48:
                bins[i] = max(bins[i], rd)
        last = rows[-1]
        return {"read": last[1], "write": last[2], "peak": peak_out, "quiet": peak_out is None,
                "all": last[4] if len(last) > 4 else None,
                "all_peak": {"at": most[0], "read": most[4], "what": most[3]} if len(most) > 4 and most[4] > 0 else None,
                "bins": [round(b) for b in bins], "busy": sorted(self.busy)}
