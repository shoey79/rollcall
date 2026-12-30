"""Decommissioned devices (1.149, owner 30 Dec: a server thought powered off for decommissioning "powered itself back on
after a powercut, and sat on Sept 2025 patches"): paused with no time limit, and a red alert the moment it's back online,
once each time it comes back.

Run from the repository root:  python3 -m pytest tests/test_decom.py
"""
import asyncio
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def fake():
    notes = []
    m = types.SimpleNamespace(agent_settings={"hosts": {}}, _save_agent_settings=lambda: None, notes=notes)

    async def notify(title, msg, nid, critical=False, cat=None):
        notes.append((title, msg, critical))

    async def persist(*a):
        pass
    m.notify, m.persist = notify, persist
    for n in ("decom_of", "set_decom", "decom_watch"):
        setattr(m, n, types.MethodType(getattr(main.Monitor, n), m))
    h = types.SimpleNamespace(key="srv01", name="SRV01", ip="192.168.1.20", host="srv01", agent_report={"last_patch": "2025-09-09"})
    return m, h


def test_back_online_alerts_once_each_time():
    m, h = fake()
    m.set_decom(h, True, "admin")
    asyncio.run(m.decom_watch(h, False, 1000.0))
    assert not m.notes
    asyncio.run(m.decom_watch(h, True, 2000.0))
    asyncio.run(m.decom_watch(h, True, 2300.0))            # still up: not again
    assert len(m.notes) == 1
    title, msg, critical = m.notes[0]
    assert "decommissioned, but back online" in title and critical and "2025-09-09" in msg and "by admin" in msg
    asyncio.run(m.decom_watch(h, False, 3000.0))           # off again
    asyncio.run(m.decom_watch(h, True, 4000.0))            # and back: alerts again
    assert len(m.notes) == 2


def test_resume_puts_it_back_in_service():
    m, h = fake()
    m.set_decom(h, True, "admin")
    m.set_decom(h, False, "admin")
    asyncio.run(m.decom_watch(h, True, 2000.0))
    assert not m.notes and m.decom_of(h) is None


def test_wired_in():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert "await self.decom_watch(h, alive, now)" in src and 'self.set_decom(h, False, by)   # resumed' in src
    assert 'decom = body.get("decom") is True' in src
    assert 'id="pauseDecom"' in PAGE and "decom: true" in PAGE
