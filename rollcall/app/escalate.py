"""Acknowledging alerts, and escalating those nobody acknowledges (1.144, owner 26 Dec).

Each red alert Rollcall sends (one per notification tag: ping_monitor_<device> or ping_monitor_<device>__<check>) is
kept here while it's open. The Home Assistant app's notification has an Acknowledge button; pressing it (or
Acknowledge on the dashboard) marks the alert as seen, by whom and when. With escalate_minutes set, an open alert
nobody has acknowledged after that long goes to escalate_services, once. It closes when it's no longer red (back up,
paused, removed), whether or not a "back up" notification was sent. Kept in escalate.json across restarts."""
from __future__ import annotations

import json
import logging
import os
import time
from pathlib import Path

log = logging.getLogger("rollcall.escalate")

ACTION = "RC_ACK|"        # the notification button's action: RC_ACK|<tag>
MAX_OPEN = 500


def action_for(tag: str) -> str:
    return ACTION + tag


def tag_from_action(action) -> str:
    a = str(action or "")
    return a[len(ACTION):] if a.startswith(ACTION) and len(a) <= 300 else ""


class Alerts:
    def __init__(self, path: Path | None):
        self.path = path
        self.open: dict[str, dict] = {}   # tag -> {at, title, message, critical, escalated, acked_at, acked_by}
        try:
            got = json.loads(path.read_text()) if path else {}
            self.open = {str(k): v for k, v in (got.get("open") or {}).items() if isinstance(v, dict)}
        except FileNotFoundError:
            pass
        except (OSError, ValueError, AttributeError) as e:
            log.warning("Couldn't read the open alerts (%s); starting afresh", e)

    def save(self) -> None:
        if not self.path:
            return
        tmp = self.path.with_suffix(".tmp")
        try:
            tmp.write_text(json.dumps({"open": self.open}))
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("Couldn't save the open alerts: %s", e)

    def raised(self, tag: str, title: str, message: str, critical: bool, now: float | None = None) -> None:
        """A red alert went out: open (or still open, with its newest words)."""
        now = now or time.time()
        a = self.open.get(tag)
        if a:
            a.update(title=title[:300], message=message[:2000])
        else:
            if len(self.open) >= MAX_OPEN:
                del self.open[min(self.open, key=lambda k: self.open[k].get("at", 0))]
            self.open[tag] = {"at": now, "title": title[:300], "message": message[:2000], "critical": bool(critical),
                              "escalated": None, "acked_at": None, "acked_by": ""}
        self.save()

    def closed(self, tag: str) -> bool:
        if self.open.pop(tag, None) is not None:
            self.save()
            return True
        return False

    def ack(self, tag: str, by: str, now: float | None = None) -> dict | None:
        """Acknowledged: the open alert, or None (not open, or already acknowledged)."""
        a = self.open.get(tag)
        if not a or a.get("acked_at"):
            return None
        a.update(acked_at=now or time.time(), acked_by=(by or "someone")[:80])
        self.save()
        return a

    def for_device(self, key: str) -> list[str]:
        p = f"ping_monitor_{key}"
        return [t for t in self.open if t == p or t.startswith(p + "__")]

    def due(self, minutes: int, now: float | None = None) -> list[tuple[str, dict]]:
        """Open, not acknowledged, not yet escalated, and older than `minutes`."""
        if minutes <= 0:
            return []
        now = now or time.time()
        return [(t, a) for t, a in self.open.items()
                if not a.get("acked_at") and not a.get("escalated") and now - a.get("at", now) >= minutes * 60]

    def view(self) -> list[dict]:
        return [{"tag": t, "at": a.get("at"), "escalated": a.get("escalated"), "acked_at": a.get("acked_at"),
                 "acked_by": a.get("acked_by") or ""} for t, a in self.open.items()]
