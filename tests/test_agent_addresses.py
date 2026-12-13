"""Where the agents report to (owner, 13 Dec): stays editable, but the two easy mistakes are caught before every agent
is told. Rollcall's own HTTPS typed in (agents would check it against the usual authorities, not Rollcall's key), and
an address that doesn't lead back to Rollcall. Made-up addresses only."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_update_signing_e2e import HAVE_ADDON_DEPS, Addon, UI, call  # noqa: E402

pytestmark = pytest.mark.skipif(not HAVE_ADDON_DEPS, reason="needs the add-on's packages")


def test_addresses_are_checked_before_agents_are_told(tmp_path):
    a = Addon(tmp_path / "a", https=True).start()
    try:
        post = lambda body: call(a.ui + "/api/agents/servers", body, UI, "POST")   # noqa: E731
        st, body = post({"inside": a.agent_url, "outside": ""})                      # answers as Rollcall: saved
        assert st == 200, body
        st, body = post({"inside": f"https://127.0.0.1:{a.https_port}", "outside": ""})
        j = json.loads(body)
        assert st == 400 and "Leave this as http://" in j["error"] and j["suggest"]["inside"].startswith("http://127.0.0.1:")
        st, body = post({"inside": a.agent_url, "outside": "http://192.0.2.77:8100"})   # nothing there (RFC 5737)
        j = json.loads(body)
        assert st == 409 and j["unreached"] == ["http://192.0.2.77:8100"] and "save it anyway" in j["warn"]
        assert a.api("/api/agents")["servers"]["outside"] == ""                        # not saved
        st, body = post({"inside": a.agent_url, "outside": "http://192.0.2.77:8100", "confirm": True})
        assert st == 200 and a.api("/api/agents")["servers"]["outside"] == "http://192.0.2.77:8100"
        st, _ = post({"inside": a.agent_url, "outside": "http://192.0.2.77:8100"})       # unchanged: not asked again
        assert st == 200
    finally:
        a.stop()


def test_the_page_explains_and_shows_what_answered():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'id="agDerived"' in page and "function agDerived()" in page and 'id="agSaveAnyway"' in page
    assert "What answered wasn't Rollcall" in page   # a web filter's block page, not just "Download failed (403)"
