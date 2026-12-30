"""Opening Settings at one setting shows its section's heading when it's the section's first (1.149, owner 30 Dec:
"Open WireGuard settings" opened just below the "Remote PCs over WireGuard" heading).

Run from the repository root:  python3 -m pytest tests/test_settings_jump.py
"""
from pathlib import Path

PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_jump_shows_the_heading():
    i = PAGE.index("async function openSettings(jump)")
    body = PAGE[i:i + 2500]
    assert 'sec = el && el.closest(".st-sec")' in body and 'if (first) sec.scrollIntoView({block: "start"});' in body
