"""Fixes installed but not turned on (1.135, owner 14 Dec)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import agents  # noqa: E402
import patchfix as P  # noqa: E402


def keys(fx, server=False, dc=False):
    return [f["key"] for f in P.findings(P.clean(fx), server, dc)]


def test_each_fix():
    good = {"cert_padding": 1, "cert_padding_wow": 1, "wow64": True, "fso": 72, "fso_mask": 3, "sb_on": 1, "sb_status": "Updated",
            "ldap_signing": 2}
    assert keys(good, server=True, dc=True) == []
    assert keys({**good, "cert_padding_wow": 0}) == ["cert_padding"]
    assert keys({k: v for k, v in good.items() if k not in ("fso", "fso_mask")}, server=True) == ["spectre"]
    assert keys({**good, "fso": 3}, server=True) == ["spectre"] and keys({**good, "fso": 3}) == []      # a PC: not listed
    assert keys({**good, "sb_status": "InProgress"}) == ["secure_boot"] and keys({**good, "sb_on": 0, "sb_status": ""}) == []
    assert keys({**good, "spooler_privacy": 0}) == ["spooler_privacy"]
    dc = {**good, "netlogon": 0, "cert_binding": 1, "pac_signature": 2, "ldap_signing": 1, "ldap_binding": 0}
    assert keys(dc, dc=True) == ["netlogon", "cert_binding", "pac_signature", "ldap_signing", "ldap_binding"]
    assert keys(dc) == []                                                                       # not a DC
    assert P.findings(None, True, True) == [] and P.clean({"other": 1, "fso": True})["wow64"] is False


def test_check_and_ignore():
    rep = agents.normalize_report({"hostname": "DC01", "os": "Microsoft Windows Server 2019 Standard", "roles": ["Domain controller"],
                                   "fixes": {"cert_padding": 1, "cert_padding_wow": 1, "wow64": True, "fso": 72, "fso_mask": 3,
                                             "netlogon": 0, "ldap_signing": 2}})
    c = next(c for c in agents.evaluate(rep, {})["checks"] if c["key"] == "fixes")
    assert c["level"] == agents.WARN and "Netlogon" in c["detail"] and "CVE-2020-1472" in c["detail"]
    c = next(c for c in agents.evaluate(rep, {}, settings={"ignore": ["fix:netlogon"]})["checks"] if c["key"] == "fixes")
    assert c["level"] == agents.OK


def test_agent_reads_a_fixed_list_only():
    ps = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
    body = ps[ps.index("function Get-FixSettings"):ps.index("function Get-BrowserFile")]
    assert "Set-ItemProperty" not in body and "New-ItemProperty" not in body and "UEFICA2023Status" in body
    page = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert "Installed but not turned on (" in page
