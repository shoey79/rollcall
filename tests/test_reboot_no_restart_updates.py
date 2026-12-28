"""Updates that never need a restart don't make a short-lived "Reboot pending" count (1.147, owner 28 Dec: Edge's own
update, installed through Windows Update, showed "Reboot pending: Yes" until it cleared by itself).

Run from the repository root:  python3 -m pytest tests/test_reboot_no_restart_updates.py
"""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as A  # noqa: E402

EDGE = "Microsoft Edge-Stable Channel Version 159 Update for x64 based Editions (Build 159.0.4402.78)"


def _run(packages, since_mins=10, reasons=("Windows component servicing",)):
    now = time.time()
    r = {"pending_reboot": True, "reboot_reasons": list(reasons), "reboot_packages": list(packages), "os_build": "10.0.26100.9711"}
    out = A.evaluate(r, {}, now=now, settings={"reboot_since": now - since_mins * 60})
    return out["reboot_finishing"], next(c["detail"] for c in out["checks"] if c["key"] == "updates")


def test_edge_update_alone_is_finishing():
    fin, detail = _run([EDGE])
    assert fin is True and "Reboot pending" not in detail and "finishing an update" in detail
    for x in ("Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.441.1.0)",
              "Windows Malicious Software Removal Tool x64 - v5.141 (KB890830)", "Microsoft Edge WebView2 Runtime"):
        assert _run([x])[0] is True


def test_a_real_update_still_counts():
    fin, detail = _run([EDGE, "2026-12 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5140000)"])
    assert fin is False and detail.startswith("Reboot pending (KB5140000")


def test_after_an_hour_it_counts():
    fin, detail = _run([EDGE], since_mins=70)
    assert fin is False and detail.startswith("Reboot pending")


def test_page_and_report():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    main = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert "r.reboot_finishing === true ? \"Not yet" in page
    assert 'report["reboot_finishing"] = bool(result.get("reboot_finishing"))' in main
