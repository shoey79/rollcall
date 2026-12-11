"""Exchange updates (1.130; owner, 11 Dec: "Does Rollcall check Exchange version updates?"): the server's Exchange build
against Microsoft's security updates for its CU (from the same MSRC data as Windows), a newer CU, and Exchange
2016/2019 getting no more security updates.

Run from the repository root:  python3 -m pytest tests/test_exchange_updates.py
"""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import vulns as V  # noqa: E402


def month(vulns):
    """A cut-down CVRF month: products, then each CVE's fixes (KB, fixed build, products) and score."""
    names = {"1": "Microsoft Exchange Server Subscription Edition RTM", "2": "Microsoft Exchange Server 2019 Cumulative Update 15",
             "3": "Windows Server 2019", "4": "Microsoft Exchange Server Subscription Edition CU1"}
    return {"ProductTree": {"FullProductName": [{"ProductID": k, "Value": v} for k, v in names.items()]},
            "Vulnerability": [{"CVE": cve, "CVSSScoreSets": [{"BaseScore": score, "ProductID": [p for p, _kb, _b in fixes]}],
                               "Threats": [{"Type": 1, "Description": {"Value": "Exploited:Yes" if expl else "Exploited:No"}}],
                               "Remediations": [{"Type": 2, "FixedBuild": b, "ProductID": [p], "Description": {"Value": kb}} for p, kb, b in fixes]}
                              for cve, score, expl, fixes in vulns]}


IDX = V.msrc_merge([
    V.msrc_compact(month([("CVE-2026-10001", 8.0, False, [("1", "5100001", "15.02.2562.037"), ("2", "5100002", "15.02.1748.039"),
                                                         ("3", "5100003", "10.0.17763.7000")])])),
    V.msrc_compact(month([("CVE-2026-10002", 9.8, True, [("1", "5133453", "15.02.2562.060"), ("4", "5133454", "15.02.2700.010")])])),
])


def test_exchange_fixes_are_indexed_apart_from_windows():
    assert IDX[V.exchange_key("15.2.2562")] == {"CVE-2026-10001": [37, 8.0, False, "KB5100001"], "CVE-2026-10002": [60, 9.8, True, "KB5133453"]}
    assert IDX[V.exchange_key("15.2.1748")]["CVE-2026-10001"][0] == 39
    assert "CVE-2026-10001" in IDX[V.msrc_key("10.0.17763", "server")]                # Windows as before
    assert not any("CVE-2026-10002" in v for k, v in IDX.items() if not k.startswith("exchange/"))


def test_a_server_behind_its_latest_security_update():
    f = V.exchange_findings("15.2.2562.58", IDX, set(), 9, product="Exchange SE")
    assert [(x["cve"], x["fixed"], x["ref"], x["exploited"], x["what"]) for x in f] == [("CVE-2026-10002", "15.2.2562.60", "KB5133453", True, "Exchange SE")]
    assert V.exchange_latest("15.2.2562.58", IDX) == {"build": "15.2.2562.60", "ref": "KB5133453", "behind": True, "newer_cu": "15.2.2700"}
    assert V.exchange_latest("15.2.2562.60", IDX)["behind"] is False
    assert V.exchange_findings("15.2.2562.60", IDX, set(), 0) == []
    assert V.exchange_latest("15.2.9999.1", IDX) is None                                # a build Microsoft doesn't list


def test_the_build_comes_from_the_installed_programs():
    apps = [{"name": "Microsoft Exchange Server Language Pack", "version": "15.2.2562.17"},
            {"name": "Microsoft Exchange Server Subscription Edition", "version": "15.2.2562.17", "file_ver": "15.02.2562.058"},
            {"name": "7-Zip", "version": "24.08"}]
    assert V.exchange_build(apps) == ("15.2.2562.58", "Exchange SE")                     # the program file has the update
    assert V.exchange_build([{"name": "Microsoft Exchange Server 2019 Cumulative Update 15", "version": "15.2.1748.10"}]) == ("15.2.1748.10", "Exchange 2019")
    assert V.exchange_build([{"name": "Microsoft Exchange Server 2019 Management Tools", "version": "15.2.1748.10"}]) is None
    assert V.exchange_end("15.2.1748.10", "Exchange 2019").startswith("Exchange 2019 gets no more security updates")
    assert V.exchange_end("15.1.2507.40", "Exchange 2016")
    assert V.exchange_end("15.2.2562.58", "Exchange SE") is None


def test_the_check_on_the_server(tmp_path, monkeypatch):
    main = pytest.importorskip("main")
    from test_ip_change_and_acks import monitor
    from types import SimpleNamespace
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "ex", "name": "EX01", "host": "10.0.1.20", "checks": []}])
    h = m.hosts["ex"]
    h.agent_id = "a1"
    apps = [{"name": "Microsoft Exchange Server Subscription Edition", "version": "15.2.2562.17", "file_ver": "15.02.2562.058"}]
    m.software = lambda aid: {"apps": apps}
    m.vulnfeeds = SimpleNamespace(msrc=IDX, kev=set(), osv={}, covered=set(), version=1)
    c = m.exchange_update_check(h)
    assert c["level"] == main.agentlib.WARN and c["detail"].startswith("Exchange SE 15.2.2562.58 is behind its latest security update (15.2.2562.60, KB5133453), which fixes 1 CVE")
    assert "1 more" in c["detail"]                                                       # and a newer CU
    assert [f["cve"] for f in m.exchange_findings(h)] == ["CVE-2026-10002"]
    m.agent_settings["hosts"]["ex"] = {"ignore": ["exchange:updates"]}
    assert m.exchange_update_check(h)["level"] == main.agentlib.OK
    apps[0] = {"name": "Microsoft Exchange Server 2019 Cumulative Update 15", "version": "15.2.1748.39"}
    m.agent_settings["hosts"]["ex"] = {}
    assert "no more security updates" in m.exchange_update_check(h)["detail"]
    apps.clear()
    assert m.exchange_update_check(h) is None                                            # not an Exchange server
