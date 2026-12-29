"""On a device's Security tab, Defender's detections come straight after the Microsoft Defender section (owner, 29 Dec:
"the boxes ... are apart from each other")."""
from pathlib import Path

PAGE = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_detections_follow_defender():
    i = PAGE.index('html += sect("Microsoft Defender"')
    j = PAGE.index("detsHtml();", i)
    assert PAGE.index("\n  }", i) > j            # still inside the Defender block, before anything else is drawn
    assert PAGE.count('sect("Defender detections (24 h)"') == 1 and "if (!c.defender) detsHtml();" in PAGE
