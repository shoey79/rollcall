"""DOCS.md's Options table is made from settingslib and config.yaml by tools/docs_options.py."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_options_table_up_to_date():
    r = subprocess.run([sys.executable, str(ROOT / "tools" / "docs_options.py"), "--check"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, "Run python tools/docs_options.py to update DOCS.md's Options table.\n" + r.stdout + r.stderr


def test_every_image_linked_exists():
    import re
    docs = (ROOT / "rollcall" / "DOCS.md").read_text() + (ROOT / "README.md").read_text()
    for name in set(re.findall(r"docs/images/([\w.-]+\.png)", docs)):
        assert (ROOT / "docs" / "images" / name).exists(), name


def test_links_within_the_guide_go_somewhere():
    import re
    docs = (ROOT / "rollcall" / "DOCS.md").read_text()
    targets = set(re.findall(r'<a id="([\w-]+)"', docs))
    for h in re.findall(r"^#+ (.+)$", docs, re.M):
        targets.add(re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-"))
    missing = sorted(set(re.findall(r"\]\(#([\w-]+)\)", docs)) - targets)
    assert not missing, missing
