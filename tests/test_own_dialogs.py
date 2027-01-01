"""Rollcall's own questions and messages, not the browser's (1.150, owner 31 Dec: "Can any prompts be "proper" rollcall
ones not browser"): no confirm(), alert() or prompt() calls left in the page, and each question is waited for.

Run from the repository root:  python3 -m pytest tests/test_own_dialogs.py
"""
import re
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_no_browser_dialogs_left():
    code = "\n".join(re.findall(r"<script(?![^>]*src)[^>]*>([\s\S]*?)</script>", PAGE))
    code = re.sub(r"`[^`]*`|\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'", '""', code)   # not words inside text
    for name in ("confirm", "alert", "prompt"):
        assert not re.search(r"(?<![\w.$])%s\s*\(" % name, code), name
    assert "function rcAsk(msg" in PAGE and '<form method="dialog" novalidate><div class="dlg-head">' in PAGE


def test_questions_are_waited_for():
    asks = re.findall(r"(.{0,12})\brc(?:Confirm|Prompt)\(", PAGE)
    assert len(asks) >= 60
    bad = [a for a in asks if "await " not in a and "const rc" not in a and "=>" not in a]
    assert not bad, bad[:5]
    assert "dlg.onclose = () => { if (!dlg.open) finish(" in PAGE   # a late close event from the last one is ignored


def test_security_score_change_says_what():
    """'Down 1 since last month' didn't say 1 what (owner, 1 Jan): percentage points, from last month's score."""
    assert "percentage point${Math.abs(diff) === 1 ? \"\" : \"s\"} from last month's ${S.last_month}%" in PAGE
    assert "since last month" not in PAGE


def test_many_devices_button_beside_close():
    """Actions on many devices: the action's button on the bar at the bottom beside Close, as on one device's (owner, 1 Jan)."""
    assert '<button id="manyClose" class="primary">Close</button><span id="manyGoSlot" class="gospot"></span>' in PAGE
    assert "manyGo(`<span class=\"muted\" id=\"manyN\">" in PAGE and 'justify-content:flex-end;align-items:center;gap:10px"><span class="muted" id="manyN">' not in PAGE
    for fn in ("function manyShow(b) {\n  MANY.batch = b; manyGo(\"\");", "clearInterval(MANY.timer); manyGo(\"\");"):
        assert fn in PAGE


def test_backup_bands_are_named():
    """The shaded bands on a device's charts are backups: a legend key and a line in the hover (owner, 1 Jan: "What do
    these vertical lines indicate?"); their own <title> is under the hover layer."""
    assert '<span><i class="bk"></i>Backing up</span>' in PAGE
    assert "Backing up: <b>${esc(job || \"Backup\")}</b>" in PAGE and "${rows}${bks}" in PAGE
    assert ".mlegend i.bk,.mtip i.bk{" in PAGE


def test_agent_version_alert_lands_on_its_own_section():
    """An Agent version alert's link opened the Agent tab with nothing about the version (owner, 1 Jan): it has its own
    section, saying what's wrong, with Open Agents; and a device that hasn't reported since Rollcall got the newer agent
    (off) is "Updating", not stuck."""
    assert 'version: ["agent", "Agent version"]' in PAGE
    assert 'html += sect("Agent version", ' in PAGE and "data-open-agents" in PAGE
    assert 'if (e.target.closest("[data-open-agents]")) return openAgents();' in PAGE
    main = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'unseen = auto and behind and float(getattr(h, "agent_seen", 0) or 0) + 60 < float(since)   # not the report being read now' in main
    assert "(svc_wait or unseen or auto and behind" in main
