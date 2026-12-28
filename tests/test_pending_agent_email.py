"""A new agent waiting for approval is emailed (under Email about: agents); a repeat ask isn't. Names are made up.

Run from the repository root:  python3 -m pytest tests/test_pending_agent_email.py
"""
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import emailer  # noqa: E402
import main  # noqa: E402


def _fake():
    sent = []

    async def pending_notice():
        return None
    return SimpleNamespace(email=SimpleNamespace(alert=lambda *a: sent.append(a)), pending_notice=pending_notice), sent


def test_new_request_is_emailed():
    m, sent = _fake()
    rec = {"hostname": "PC01", "ips": ["192.168.1.20"], "os": "Windows 11 Pro", "replaces": None}
    asyncio.run(main.Monitor.agent_pending_notice(m, rec))
    assert len(sent) == 1
    title, msg, level, cat, tag = sent[0]
    assert title == "New agent waiting for approval: PC01" and level == "info" and cat == "agents" and tag == "agent_pending"
    assert "192.168.1.20" in msg and "Windows 11 Pro" in msg and msg.endswith("under Agents.")


def test_replacing_and_odd_names():
    m, sent = _fake()
    rec = {"hostname": "PC01\r\nBcc: x@example.com", "ips": [], "source_ip": "10.0.1.5", "replaces": "abc"}
    asyncio.run(main.Monitor.agent_pending_notice(m, rec))
    title, msg = sent[0][0], sent[0][1]
    assert "\r" not in title and "\n" not in title
    assert "10.0.1.5" in msg and "replacing" in msg


def test_info_is_sent_at_once_and_agents_category_turns_it_off():
    opts = {"email_send": "smtp", "email_to": ["admin@example.local"]}
    e = emailer.Emailer(lambda: opts, {}, lambda: None)
    started = []
    e._flush_task = SimpleNamespace(done=lambda: False)   # don't start the real sender
    e.alert("New agent waiting for approval: PC01", "x", "info", "agents", "agent_pending")
    started.append(len(e.queue))
    opts["email_about_agents"] = False
    e.alert("New agent waiting for approval: PC02", "x", "info", "agents", "agent_pending")
    assert started == [1] and len(e.queue) == 1


def test_only_new_requests_call_it():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'if state == "new":\n            await monitor.agent_pending_notice(rec)' in src
