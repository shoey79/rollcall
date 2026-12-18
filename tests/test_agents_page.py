"""Manage > Agents says less at once (1.134, owner 14 Dec): the long explanations sit behind "i" buttons."""
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
AGENTS = PAGE[PAGE.index("function tlsHtml(t) {"):PAGE.index("html += sect(`Approved (")]


def test_long_explanations_are_behind_i_buttons():
    tip = '<button type="button" class="tip" aria-label="More about this">i<span class="tiptext">'
    assert "const more = html => `" + tip in PAGE
    for words in ("With internal networks listed, each agent chooses",
                  "At their next report, agents older than version",
                  "They double-click it and accept the administrator prompt",
                  "Sends uptime, CPU, memory, storage, interfaces",
                  "Older agents keep using the address that worked last",
                  "Turn on HTTPS and Rollcall makes its own certificate",
                  "Their updates are checked with a key made from their token"):
        at = AGENTS.index(words)
        assert AGENTS.rfind("more(", 0, at) > AGENTS.rfind(")}", 0, at) or AGENTS.rfind("more(", 0, at) > AGENTS.rfind("</p>", 0, at), words


def test_router_and_firewall_agents_no_longer_said_to_update_only_by_hand():
    assert "which only update when downloaded again" not in PAGE


def test_the_last_wake_shows_by_the_buttons():
    """Owner, 14 Dec: after Wake, the button only said "Sent"; where it went was a hover, nothing on a phone."""
    assert "wakeLine(h);" in PAGE and "function wakeLine(h)" in PAGE
    at = PAGE.index("function wakeLine(h)")
    line = PAGE[at:PAGE.index("document.getElementById(\"detActions\").addEventListener", at)]
    assert "Wake sent at" in line and "Couldn't send it from" in line and "86400" in line
    assert "if (j.last_wake) h.last_wake = j.last_wake;" in PAGE and "alert(b.title)" not in PAGE


def test_the_wake_lines_go_after_a_day():
    """Owner, 18 Dec: the line saying when and by whom should go after 24 hours; a failed Wake's line too."""
    at = PAGE.index("function wakeLine(h)")
    line = PAGE[at:PAGE.index("document.getElementById(\"detActions\").addEventListener", at)]
    assert "Date.now() / 1000 - w.at > 86400" in line and "Date.now() - e.at < 86400000" in line
    assert "wakeErr[h.key] = {text: " in PAGE
