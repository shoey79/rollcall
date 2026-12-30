"""Device web pages (review S2, 1.150): no eval allowed, a warning before a device's page is first opened, and the
module says plainly that pages aren't in an origin of their own.

Run from the repository root:  python3 -m pytest tests/test_webproxy_warn.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import webproxy  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_no_eval_and_honest_description():
    c = webproxy.csp("/api/hosts/k/web/http/80/", "https://ha.example.local:8123")
    assert "'unsafe-eval'" not in c and "connect-src https://ha.example.local:8123/api/hosts/k/web/http/80/" in c
    assert "served sandboxed" not in webproxy.__doc__ and "NOT in an origin of its own" in webproxy.__doc__


def test_warned_before_opening():
    i = PAGE.index('const w = e.target.closest("[data-web]");')
    assert "Open it only for a device you trust" in PAGE[i:i + 900] and 'window.open(w.dataset.web, "_blank", "noopener")' in PAGE[i:i + 900]
