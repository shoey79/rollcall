"""Browser updates says when what's installed was reported, once that's over a day ago (1.150, owner 30 Dec: a PC off
for 8 days showed Chrome "up to date", which it was, as of its last report).

Run from the repository root:  python3 -m pytest tests/test_browser_as_of.py
"""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_as_of_its_last_report():
    i = PAGE.index('html += sect("Browser updates", asOf +')
    block = PAGE[i - 700:i]
    assert "d.received && nowS - d.received > 86400" in block and "Installed is as of its last report" in block
