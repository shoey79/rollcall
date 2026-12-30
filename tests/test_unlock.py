"""Account unlocks set against the lockout (1.149, owner 30 Dec: "my account was locked out ... I unlocked it but feel
unlocks should also flag and be set against this alert to say so").

Run from the repository root:  python3 -m pytest tests/test_unlock.py
"""
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as agentlib  # noqa: E402
import main  # noqa: E402
import overview  # noqa: E402

NOW = 1_800_000_000.0
LOCK = {"id": 4740, "account": "jsmith", "source": "MAC01", "time": "2027-01-15T08:00:00Z", "_rx": NOW - 600}
UNLOCK = {"id": 4767, "account": "CONTOSO\\jsmith", "by": "CONTOSO\\admin", "time": "2027-01-15T08:05:00Z", "_rx": NOW - 300}
FAILED = [{"count": 20, "_rx": NOW - 600, "top": [{"account": "jsmith", "source": "192.168.1.50", "count": 18}]}]


def host(sec):
    return {"key": "dc01", "name": "DC01", "failed_logons": FAILED, "security": sec}


def test_card_shows_it_unlocked():
    g = overview.signins([host([LOCK])], NOW)
    assert g["lockouts"] == 1 and g["unlocked"] == 0 and g["top"][0]["locked"]
    g = overview.signins([host([LOCK, UNLOCK])], NOW)
    assert g["lockouts"] == 0 and g["unlocked"] == 1
    t = g["top"][0]
    assert not t["locked"] and t["unlocked_by"] == "CONTOSO\\admin" and t["unlocked_at"] == UNLOCK["time"]
    relock = {**LOCK, "time": "2027-01-15T08:10:00Z"}         # locked out again after the unlock
    g = overview.signins([host([LOCK, UNLOCK, relock])], NOW)
    assert g["lockouts"] == 1 and g["top"][0]["locked"]


def test_unlocks_alert_where_lockouts_do():
    assert 4767 in agentlib.security_alert_ids({})
    assert 4767 in agentlib.security_alert_ids({"agent_security_alert_ids": [4740, 1102]})
    assert 4767 not in agentlib.security_alert_ids({"agent_security_alert_ids": [1102]})


def test_the_alert_says_when_it_was_locked():
    h = types.SimpleNamespace(agent_history={"security": [LOCK]})
    m = types.SimpleNamespace(hosts={"dc01": h})
    got = main.Monitor.lockout_before(m, h, UNLOCK)
    assert got.endswith("from MAC01") and len(got.split()[0]) == 5
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'title = "🔓 account unlocked"' in src
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()
    assert "unlocked by ${esc(t.unlocked_by" in page and '<span>unlocked</span>' in page
