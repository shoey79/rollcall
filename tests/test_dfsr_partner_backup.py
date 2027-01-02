"""DFS-R partner trouble while the partner (or this server) is being backed up is expected (owner, 2 Jan: "the partner is
being backed up"); and a printer supply acknowledged while low alerts again once it's empty (owner, 2 Jan: acknowledged
at 2%, nothing at 0%). Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_dfsr_partner_backup.py
"""
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import agents as A  # noqa: E402

NOW = time.time()


def iso(t):
    return datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


WIN_START, WIN_END = NOW - 9 * 3600, NOW - 8 * 3600       # SRV02 backed up 9 to 8 hours ago
PART = {"srv02": {"windows": [[WIN_START, WIN_END, "File servers", "done"]], "usual": None}}


def dfsr(events=(), errors=()):
    return {"folders": [{"name": "Web", "group": "WebServer$", "state": 4}], "service": "Running", "wmi_error": "",
            "events": list(events), "errors": list(errors)}


def test_partner_named_in_the_message():
    e = {"id": 5012, "message": "The DFS Replication service failed to communicate with partner SRV02 for replication group WebServer$. The partner..."}
    assert A.dfsr_partner_of(e) == "SRV02"
    assert A.dfsr_partner_of({"id": 5014, "partner": "SRV02.contoso.local"}) == "SRV02.contoso.local"
    assert A.dfsr_partners({"checks": {"dfsr": dfsr([{"id": 5014, "partner": "SRV02"}], [e])}}) == {"SRV02"}


def test_in_the_partners_backup_is_quiet():
    down = {"id": 5014, "time": iso(WIN_START + 600), "partner": "SRV02.contoso.local"}
    err = {"id": 5012, "level": 2, "count": 3, "time": iso(WIN_START + 900), "folder": "",
           "message": "The DFS Replication service failed to communicate with partner SRV02 for replication group WebServer$."}
    v = dfsr([down], [err])
    assert A.dfsr_state(v, NOW)[0] == A.WARN                                  # without the backup windows: amber
    quiet = A.dfsr_quiet({"backup": {"now": NOW, "partners": PART}})
    assert "SRV02" in quiet(down) and "File servers" in quiet(down)
    assert A.dfsr_state(v, NOW, None, quiet)[0] == A.OK
    # the same, outside the window: still amber
    late = {**down, "time": iso(WIN_END + 3 * 3600)}
    assert A.dfsr_state(dfsr([late]), NOW, None, quiet)[0] == A.WARN
    # another partner, not being backed up: amber
    other = {**down, "partner": "SRV03"}
    assert A.dfsr_state(dfsr([other]), NOW, None, quiet)[0] == A.WARN
    # SYSVOL too
    assert A.sysvol_state({"state": 4, "events": [down]}, NOW, quiet)[0] == A.OK


def test_own_backup_is_quiet():
    down = {"id": 5014, "time": iso(WIN_START + 600), "partner": "SRV03"}
    quiet = A.dfsr_quiet({"backup": {"now": NOW, "windows": PART["srv02"]["windows"]}})
    assert A.dfsr_state(dfsr([down]), NOW, None, quiet)[0] == A.OK


def test_printer_supply_acked_low_alerts_when_empty():
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    ns = {"re": __import__("re")}
    for name in ("snmp_low", "snmp_ack_level"):
        i = src.index(f"def {name}(")
        exec(src[i:src.index("\n\n\n", i)], ns)
    assert ns["snmp_ack_level"]({"level": "warn", "detail": "2% left"}) == "warn-low"
    assert ns["snmp_ack_level"]({"level": "warn", "detail": "empty"}) == "warn"
    assert ns["snmp_ack_level"]({"level": "warn", "detail": "nearly full"}) == "warn-low"
    assert ns["snmp_ack_level"]({"level": "crit", "detail": "paper jam"}) == "crit"
    assert ns["snmp_low"]({"detail": "2% left"}) and not ns["snmp_low"]({"detail": "empty"})
    assert 'or acks.get(i["what"]) == "warn-low" and i["level"] == "warn" and snmp_low(i)' in src
