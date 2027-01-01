"""Defender's definitions measured from now, not from the last report (owner, 1 Jan: a PC off for 9 days was listed as
"Protected, definitions updated today" on the Overview, while its page said 9 days old).

Run from the repository root:  python3 -m pytest tests/test_defender_age_now.py
"""
import sys
import time
import types
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import agents as A  # noqa: E402

DAY = 86400


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_age_from_the_update_date_or_the_report():
    now = time.time()
    assert A.defender_age({"signature_age_days": 0, "signature_updated": iso(now - 9.5 * DAY)}, iso(now - 9.4 * DAY), now)[0] == 9
    # an older agent: no date, so the report's time less the age it sent
    assert A.defender_age({"signature_age_days": 1}, iso(now - 9 * DAY), now)[0] == 10
    assert A.defender_age({"signature_age_days": 65535}, None, now) == (65535, None)
    assert A.defender_age({}, None, now) == (None, None)


def test_check_uses_now_and_a_date():
    now = time.time()
    r = A.normalize_report({"os_family": "windows", "collected": iso(now - 9 * DAY), "checks": {"defender": {
        "mode": "Normal", "realtime": True, "signature_age_days": 0, "signature_updated": iso(now - 9.2 * DAY)}}})
    c = next(c for c in A.evaluate(r, {}, now)["checks"] if c["key"] == "defender")
    assert c["level"] == A.WARN and c["detail"].startswith("Virus definitions from ") and "today" not in c["detail"]


def test_overview_card_rows_and_counts():
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    i = src.index('if "defender" in want:')
    part = src[i:i + 3000]
    assert "agentlib.defender_age(d, rep.get(\"collected\"), now)" in part
    assert 'r.update(tag="warning", tone="amber", state=AMBER' in part and "rows = ovlib.worst_first(rows)" in part
    assert 'd.get("signature_age_days") for d in defs' not in part
