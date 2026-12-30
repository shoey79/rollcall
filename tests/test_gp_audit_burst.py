"""Audit policy changes Group Policy makes (4719 by the computer itself) are one line per minute, never an alert
(Windows agent 2.1.20); one made by an account still alerts. Names are made up.

Run from the repository root:  python3 -m pytest tests/test_gp_audit_burst.py
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as agentlib  # noqa: E402

AGENT = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def _burst(**kw):
    return {"time": "2026-12-28T00:03:00Z", "id": 4719, "what": "Audit policy re-applied by Group Policy", "account": "",
            "by": "SYSTEM (CONTOSO\\DC01$)", "gp": True, "count": 212, "subcats": ["Logon", "Credential Validation"], **kw}


def test_a_group_policy_burst_never_alerts_but_a_person_still_does():
    gp = _burst()
    person = {"time": "2026-12-28T00:05:00Z", "id": 4719, "what": "Audit policy changed", "account": "", "by": "CONTOSO\\admin"}
    items = [gp, person]
    agentlib.apply_sec_filters(items, [], set(agentlib.DEFAULT_SECURITY_ALERT_IDS))
    assert gp["alert"] is False and person["alert"] is True
    # "gp" only counts with SYSTEM as the one who made it, and only on a 4719
    for fake in (_burst(by="CONTOSO\\admin"), _burst(id=1102)):
        agentlib.apply_sec_filters([fake], [], set(agentlib.DEFAULT_SECURITY_ALERT_IDS))
        assert fake["alert"] is True


def test_normalize_keeps_the_burst_fields_and_checks_them():
    r = agentlib.normalize_report({"hostname": "DC01", "security": {"items": [
        _burst(subcats=["x" * 200] + [1, None] + [f"s{i}" for i in range(20)], count="lots"),
        {"id": 1102, "gp": "yes", "by": "SYSTEM", "count": 3}]}})
    a, b = r["security"]["items"]
    assert a["gp"] is True and a["count"] == 0 and len(a["subcats"]) == 8 and a["subcats"][0] == "x" * 80
    assert b["gp"] is False                        # not a 4719, and "yes" isn't true


def test_the_agent_folds_them_per_minute():
    sec = AGENT[AGENT.index("function Get-SecurityReport("):AGENT.index("$report.items = $items")]
    assert "[string]$sf['SubjectUserSid'] -eq 'S-1-5-18' -or [string]$sf['SubjectUserName'] -eq $self" in sec
    assert "$k = $p[0].TimeCreated.ToString('yyyyMMddHHmm')" in sec
    assert "what = 'Audit policy re-applied by Group Policy'" in sec and "gp = $true; count = [int]$g.n" in sec
    assert "if ($rest.Count -lt 300) { [void]$rest.Add($e) }" in sec   # the bursts don't use up the 300
    assert "$AgentVersion = '2.1.43'" in AGENT and AGENT.isascii()


def test_the_page_says_what_the_line_is():
    assert "Not an alert: Group Policy setting it at a refresh." in PAGE
    assert "${x.count || 0} change${x.count === 1 ? \"\" : \"s\"} in a minute" in PAGE
