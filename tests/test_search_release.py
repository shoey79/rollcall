"""Search finds a Windows release such as "25H2" (1.149, owner 30 Dec: searching "25h2" found nothing, though a device
was on it): the release is worked out from the build, so the search looks at that as well as the build itself.

Run from the repository root:  python3 -m pytest tests/test_search_release.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import search  # noqa: E402


class H:
    name, host, ip, notes, services = "PC01", "pc01.example.local", "", "", []


def test_release_is_searched():
    r = {"os": "Microsoft Windows 11 Pro", "os_build": "10.0.26200.7462", "os_family": "windows"}
    f = search.fields(H(), None, r, {}, {}, None)
    assert search.match(f, "25h2") == [{"where": "OS release", "text": "25H2"}]
    assert not search.match(search.fields(H(), None, {"os": "Ubuntu 24.04"}, {}, {}, None), "25h2")


def test_page_quick_match():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'a.os_build || "", a.os_release || ""' in page
