"""MECM (Configuration Manager) as an update source (owner's request, 30 Nov): the Windows agent reads the local
ConfigMgr client; failed or overdue updates and a client that's stopped sending inventory turn amber; and a server
that stops answering inside its maintenance window says it's restarting for updates, alerting only if it isn't back
after the window. Made-up servers and updates."""
import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agents as A  # noqa: E402
import main  # noqa: E402

PWSH = os.environ.get("PWSH") or ""
iso = lambda ts: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))  # noqa: E731


def test_check():
    now = time.time()
    m = {"version": "5.00.9128.1007", "site": "PS1", "inventory": iso(now - 86400),
         "updates": [{"kb": "5044281", "name": "2026-11 Cumulative Update", "state": 14, "deadline": iso(now + 2 * 86400)},
                     {"kb": "5043050", "name": "2026-10 .NET", "state": 12, "deadline": iso(now - 5 * 86400)}],
         "windows": [{"start": iso(now + 3600), "end": iso(now + 3 * 3600), "type": 4}]}
    c = A.mecm_check(m, now)
    assert c["level"] == A.OK and c["detail"].startswith("1 update(s) to install, next deadline") and "maintenance window" in c["detail"]
    m["updates"].append({"kb": "5041580", "name": "2026-09 Cumulative Update", "state": 13, "error": -2145124329})
    m["updates"].append({"kb": "5040000", "name": "Old one", "state": 6, "deadline": iso(now - 2 * 86400)})
    m["inventory"] = iso(now - 20 * 86400)
    c = A.mecm_check(m, now)
    assert c["level"] == A.WARN
    assert "1 update(s) failed to install (KB5041580; 0x80240017)" in c["detail"]
    assert "1 update(s) past their deadline and not installed (KB5040000)" in c["detail"] and "20 days" in c["detail"]
    assert c["ids"] == ["failed|5041580", "late|5040000", "stale"]                     # acknowledging remembers these
    assert A.mecm_check(None, now) is None
    # In evaluate: from the report's checks
    got = A.evaluate({"hostname": "SRV01", "checks": {"mecm": m}}, {}, now=now)
    assert any(x["key"] == "mecm" and x["level"] == A.WARN for x in got["checks"])


def test_window():
    now = time.time()
    m = {"windows": [{"start": iso(now - 600), "end": iso(now + 3000), "type": 4}, {"start": iso(now - 600), "end": iso(now + 9000), "type": 2}]}
    assert abs(A.mecm_window(m, now) - (now + 3000)) < 2
    assert A.mecm_window({"windows": [{"start": iso(now - 600), "end": iso(now + 3000), "type": 6}]}, now) is None   # business hours aren't one
    assert A.mecm_window({"windows": [{"start": iso(now + 600), "end": iso(now + 3000), "type": 1}]}, now) is None    # not yet
    assert A.mecm_window(None, now) is None


def test_down_inside_the_window_waits_then_alerts(tmp_path, monkeypatch):
    from test_wordpress import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    h = m.hosts["srv01"]
    now = time.time()
    h.agent_id = "a1"
    h.agent_report = {"checks": {"mecm": {"windows": [{"start": iso(now - 600), "end": iso(now + 1200), "type": 4}]}}}
    sent = []

    async def alert(host, reason):
        sent.append(reason)
    m._alert_down = alert

    async def fire(*a, **k):
        pass
    m.ha.fire = fire
    h.status = main.RED
    asyncio.run(m.on_change(h, main.GREEN, main.RED, "down"))
    assert not sent and h.down_quiet and abs(h.mecm_hold - (now + 1200 + m.WINDOW_GRACE)) < 5
    snap = next(x for x in m.snapshot()["hosts"] if x["key"] == "srv01")
    assert snap["mecm_hold"] == h.mecm_hold
    asyncio.run(m.settle_window(h, now + 600))
    assert not sent                                                               # still in the window
    asyncio.run(m.settle_window(h, h.mecm_hold + 1))
    assert sent == ["after_window"] and not h.mecm_hold and not h.down_quiet
    # Back up inside the window: no alert at all, and nothing to say it's back
    sent.clear()
    h.status = main.RED
    asyncio.run(m.on_change(h, main.GREEN, main.RED, "down"))
    notes = []

    async def notify(*a, **k):
        notes.append(a)
    m.notify = notify
    h.status = main.GREEN
    asyncio.run(m.on_change(h, main.RED, main.GREEN, "up"))
    assert not sent and not notes and not h.mecm_hold
    # Outside any window: alerts as usual
    h.agent_report = {"checks": {}}
    h.status = main.RED
    asyncio.run(m.on_change(h, main.GREEN, main.RED, "down"))
    assert sent == ["down"]


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_windows_agent_reads_the_client():
    src = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text()
    fn = re.search(r"(function Get-MecmReport.*?\n}\n)", src, re.S).group(1)
    helpers = re.search(r"(function ConvertTo-UtcString.*?\n}\n)", src, re.S).group(1) + re.search(r"(function Limit-Text.*?\n}\n)", src, re.S).group(1)
    script = helpers + r"""
function Get-CimInstance { param([string]$Namespace, [string]$ClassName, $ErrorAction)
    switch ($ClassName) {
        'SMS_Client' { if ($global:NoClient) { throw 'Invalid namespace' }; [pscustomobject]@{ ClientVersion = '5.00.9128.1007' } }
        'SMS_Authority' { [pscustomobject]@{ Name = 'SMS:PS1'; CurrentManagementPoint = 'mecm.example.local' } }
        'InventoryActionStatus' { @([pscustomobject]@{ InventoryActionID = '{00000000-0000-0000-0000-000000000001}'; LastCycleStartedDate = [datetime]'2026-12-01T02:00:00' },
                                    [pscustomobject]@{ InventoryActionID = '{00000000-0000-0000-0000-000000000002}'; LastCycleStartedDate = [datetime]'2026-11-01T02:00:00' }) }
        'CCM_SoftwareUpdate' { [pscustomobject]@{ ArticleID = '5044281'; Name = '2026-11 Cumulative Update'; EvaluationState = 13; Deadline = [datetime]'2026-12-05T20:00:00'; ErrorCode = -2145124329; PercentComplete = 0 } }
        'CCM_ServiceWindow' { [pscustomobject]@{ StartTime = [datetime]'2026-12-06T02:00:00'; EndTime = [datetime]'2026-12-06T05:00:00'; Type = 4 } }
    }
}
""" + fn + r"""
$a = Get-MecmReport
$global:NoClient = $true
$b = Get-MecmReport
@{ a = $a; none = ($null -eq $b) } | ConvertTo-Json -Depth 5 -Compress
"""
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr
    j = json.loads(p.stdout.strip().splitlines()[-1])
    a = j["a"]
    assert j["none"] and a["version"] == "5.00.9128.1007" and a["site"] == "PS1" and a["mp"] == "mecm.example.local"
    assert a["inventory"].startswith("2026-12-01")
    u = a["updates"][0] if isinstance(a["updates"], list) else a["updates"]
    assert u["kb"] == "5044281" and u["state"] == 13 and u["error"] == -2145124329 and u["deadline"].startswith("2026-12-05")
    w = a["windows"][0] if isinstance(a["windows"], list) else a["windows"]
    assert w["type"] == 4
    c = A.mecm_check(a, time.time())
    assert c and "failed to install" in c["detail"]
