"""More Overview cards (1.139, owner 21 Dec): chosen in Settings for everyone, each built from what Rollcall already
checks, so a card agrees with the devices' own pages. Made-up names and addresses only."""
import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import overview as ov  # noqa: E402
import sophoslog  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
NOW = 1_800_000_000.0
DAY = 86400


def test_chosen_keeps_the_settings_order_and_starts_with_the_old_four():
    assert ov.chosen(None) == ["disks", "backups", "signins", "certs"]
    assert ov.chosen(["VPN", "outages", "nonsense", "disks"]) == ["disks", "outages", "vpn"]
    assert ov.chosen([]) == []
    assert set(ov.DEFAULT) <= set(ov.CARDS) and {g for g, *_ in ov.CARDS.values()} == set(ov.GROUPS)


def test_outages_from_history():
    rows = [(0, 1), (60, 0), (120, 0), (300, 1),      # 4 minutes down
            (360, 0), (420, 1),                          # one missed check: not an outage
            (500, 2), (600, 0), (700, 0)]                # down since 600, still down
    assert ov.outages(rows, 1000, 0) == [(60, 300), (600, None)]
    assert ov.outages(rows, 1000, 400) == [(600, None)]  # only what overlaps the last 7 days


@pytest.mark.parametrize("days,pending,state", [(None, False, "unknown"), (5, False, "ok"), (45, False, "late"),
                                                (90, False, "old"), (90, True, "restart")])
def test_patch_state(days, pending, state):
    assert ov.patch_state(days, pending) == state


def test_support_state():
    assert ov.support_state("2020-01-14", NOW) == "out"
    soon = time.strftime("%Y-%m-%d", time.gmtime(NOW + 60 * DAY))
    assert ov.support_state(soon, NOW) == "soon"
    assert ov.support_state("2099-01-01", NOW) == "ok" and ov.support_state(None, NOW) == "unknown" and ov.support_state("x", NOW) == "unknown"


def test_bars_and_versions():
    b = ov.hours([NOW - 10, NOW - 3600 - 10, NOW - 25 * 3600], NOW)
    assert b["vals"][-1] == 1 and b["vals"][-2] == 1 and sum(b["vals"]) == 2 and b["step"] == 3600
    assert max(["9.8", "10.2", "10.10"], key=ov.vkey) == "10.10"
    assert ov.HARDWARE.search("UPS on battery") and ov.HARDWARE.search("Fan 2 slow")
    assert not ov.HARDWARE.search("VPN Site3_IPsec down") and not ov.HARDWARE.search("Port 12 down")


def test_firewall_day_summary(tmp_path):
    db = sqlite3.connect(tmp_path / "fw.db")
    st = sophoslog.EventStore(db)
    mail = 'device="SFW" log_type="Anti-Spam" log_component="SMTP" from_email_address="offers@deals.example" to_email_address="{to}@contoso.local"'
    for i, to in enumerate(["jsmith", "akhan", "jsmith"]):
        assert st.add("fw01", NOW - 100 * (i + 1), mail.format(to=to))
    st.add("fw01", NOW - 50, 'log_type="Anti-Virus" log_component="SMTP" from_email_address="hr@payroll.example" to_email_address="x@contoso.local"')
    st.add("fw01", NOW - 2 * DAY, mail.format(to="old"))           # over a day ago
    st.add("fw01", NOW - 30, 'log_type="IDP" src_ip="198.51.100.23" signature_msg="SQL injection" dst_ip="192.168.1.20"')
    st.flush()
    m = st.last_day("mail", NOW)
    assert m["total"] == 4 and m["types"] == {"Anti-Spam": 3, "Anti-Virus": 1}
    assert m["top"][0]["what"] == "offers@deals.example" and m["top"][0]["count"] == 3 and m["top"][0]["to"] == 2
    a = st.last_day("attack", NOW, ["fw01"])
    assert a["types"] == {"IPS": 1} and a["top"][0]["what"] == "198.51.100.23"
    assert st.last_day("mail", NOW, [])["total"] == 0


@pytest.fixture
def mon(tmp_path, monkeypatch):
    import main
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [
        {"id": "dc01", "name": "DC01", "host": "10.0.1.10", "checks": []},
        {"id": "pc01", "name": "PC01", "host": "192.168.1.20", "checks": []},
        {"id": "ups01", "name": "UPS01", "host": "192.168.1.30", "checks": []},
        {"id": "fw01", "name": "FW01", "host": "192.168.1.1", "checks": []}])
    from types import SimpleNamespace
    m.agents = m.agents or SimpleNamespace(agents={})
    dc, pc = m.hosts["dc01"], m.hosts["pc01"]
    for h, os_name, lp, pending in ((dc, "Microsoft Windows Server 2012 R2 Standard", "2026-12-01T03:00:00", False),
                                    (pc, "Microsoft Windows 11 Pro", "2027-01-01T03:00:00", True)):
        h.agent_id, h.agent_seen = f"a-{h.key}", time.time()
        h.agent_report = {"os": os_name, "os_family": "windows", "last_patch": lp, "pending_reboot": pending,
                          "reboot_reasons": ["Windows Update"] if pending else [], "uptime_s": 9 * DAY,
                          "checks": {"dhcp": [{"scope": "192.168.1.0", "name": "Office", "in_use_pct": 88, "free": 30, "active": True}]} if h is dc else {}}
    S = main.Service
    dc.agent_checks = [S(key="agent_ad", label="AD", kind="agent", port=None, url=None, desc="", status=main.GREEN, detail="Replication OK"),
                       S(key="agent_dfsr", label="DFS Replication", kind="agent", port=None, url=None, desc="", status=main.AMBER, detail="FS01 backlog 1,240 files"),
                       S(key="agent_defender", label="Defender", kind="agent", port=None, url=None, desc="", status=main.GREEN, detail="Up to date"),
                       S(key="agent_vulns", label="Vulnerabilities", kind="agent", port=None, url=None, desc="", status=main.RED, detail="1 known-exploited"),
                       S(key="agent_version", label="Agent version", kind="agent", port=None, url=None, desc="", status=main.AMBER, detail="Agent 1.0.1; Rollcall has 1.0.2")]
    pc.agent_checks = [S(key="agent_defender", label="Defender", kind="agent", port=None, url=None, desc="", status=main.RED, detail="Trojan found", acked=False),
                       S(key="agent_vulns", label="Vulnerabilities", kind="agent", port=None, url=None, desc="", status=main.GREEN, detail="None")]
    m.hosts["ups01"].snmp_items = [{"level": "crit", "what": "UPS", "detail": "on battery"}]
    m.hosts["fw01"].snmp_items = [{"level": "crit", "what": "VPN", "detail": "Site3 down"}]
    m.hosts["fw01"].snmp_data = {"vpn": {"tunnels": [{"name": "Site3", "active": True, "up": False, "type": "host to host", "status": "down"},
                                                     {"name": "Site2", "active": True, "up": True}, {"name": "Old", "active": False}]},
                                 "printer": None}
    m.hosts["ups01"].snmp_data = {"printer": {"supplies": [{"name": "Black", "type": "toner", "pct": 4}, {"name": "Waste", "type": "waste toner", "pct": 2, "receptacle": True}]}}
    m._ov_slow = (time.time(), {"outages": [{"key": "pc01", "name": "PC01", "start": time.time() - 3600, "end": time.time() - 3000},
                                            {"key": "ups01", "name": "UPS01", "start": time.time() - 600, "end": None}],
                                "vulns": {"7-Zip": {"devices": {"dc01"}, "exploited": True, "worst": 7.8, "fixed": "24.09"}},
                                "software": {}})
    return m


def test_the_cards_from_what_rollcall_checks(mon):
    m = mon
    all_ = [k for k in ov.CARDS if k not in ("disks", "backups", "certs", "signins")]
    c = m.more_cards(all_, True, time.time())
    rep = c["replication"]
    assert rep["rows"][0]["name"] == "DC01" and rep["rows"][0]["tone"] == "amber"
    # Side by side (owner, 24 Dec): a column each, its servers by name, any with a problem first
    assert rep["kind"] == "groups"
    g = {x["name"]: x for x in rep["groups"]}
    assert g["Active Directory"]["tag"] == "no errors" and g["Active Directory"]["total"] == 1 and g["Active Directory"]["tone"] == "green"
    bad = next(x for x in rep["groups"] if x["bad"])
    assert bad["servers"][0]["name"] == "DC01" and bad["servers"][0]["tone"] == "amber" and bad["tag"] == "1 with a problem"
    d = c["defender"]
    # A ring like the other cards, with what's true of every device underneath (owner, 24 Dec)
    assert d["kind"] == "ring" and d["counts"].get("crit") == 1 and d["rows"][0]["name"] == "PC01" and d["rows"][0]["check"] == "defender"
    assert [r["name"] for r in d["rows"][1:]] == ["Definitions updated today", "Definitions 1 to 7 days old",
                                                   "Quick scan in the last 7 days", "Real-time protection on"]
    assert c["vulns"]["counts"] == {"exploited": 1, "none": 1} and c["vulns"]["rows"][0]["tag"] == "exploited"
    assert c["agents"]["counts"] == {"behind": 1, "ok": 1}
    assert c["patches"]["counts"].get("restart") == 1 and c["patches"]["total"] == 2                # PC01 waits to restart
    assert c["support"]["counts"]["out"] == 1 and c["support"]["rows"][0]["name"] == "Windows Server 2012 R2"
    assert c["restarts"]["big"][0][0] == "1" and c["restarts"]["rows"][0]["name"] == "PC01"
    assert c["outages"]["big"][0][0] == "2" and c["outages"]["rows"][0]["tag"] == "down"          # still down: first
    assert [r["name"] for r in c["power"]["rows"]] == ["UPS01"]                                  # the VPN isn't hardware
    assert c["vpn"]["counts"] == {"down": 1, "up": 1}                                            # an inactive tunnel isn't counted
    assert [r["meter"] for r in c["printers"]["rows"]] == [4]                                    # a waste box isn't a supply
    assert c["dhcp"]["rows"][0]["right"] == "88%" and c["dhcp"]["rows"][0]["tone"] == "amber"
    assert c["email"] is None and c["firewall"] is None                                         # no firewall logs here
    assert c["software"] is None                                                                 # no software lists


def test_the_summary_sends_only_the_ticked_cards_in_order(mon):
    m = mon
    m.opts["overview_cards"] = ["vpn", "disks", "defender"]
    s = m.overview_summary(True, time.time())
    assert s["order"] == ["disks", "defender", "vpn"] and "backups" not in s and "signins" not in s
    assert s["defender"]["kind"] == "ring" and s["vpn"]["kind"] == "ring"
    m.opts["overview_cards"] = []
    assert m.overview_summary(True, time.time() + 60) == {"order": []}
    ch = {c["key"]: c for c in m.overview_choices()}
    assert ch["vpn"]["has"] and not ch["email"]["has"] and ch["email"]["needs"] and len(ch) == len(ov.CARDS)


def test_the_page_draws_them_and_settings_ticks_them():
    assert "function ovGeneric(" in PAGE and "const OV_MORE = {" in PAGE and "function ovPickField(" in PAGE
    for k in ov.CARDS:
        if k not in ("disks", "backups", "certs", "signins"):
            assert f"  {k}: [" in PAGE or f" {k}: [" in PAGE, k
    assert 'f.key === "overview_cards"' in PAGE and "Nothing to show yet: needs" in PAGE


def test_email_rows_have_the_subject(tmp_path):
    """(owner, 25 Dec: "include the subject line of the email in quarantine") the newest subject, and how many others."""
    db = sqlite3.connect(tmp_path / "fw.db")
    st = sophoslog.EventStore(db)
    line = 'log_type="Anti-Spam" log_component="SMTP" from_email_address="offers@deals.example" to_email_address="a@contoso.local" email_subject="{s}"'
    for i, s in enumerate(["You have won", "Final notice", "You have won"]):
        st.add("fw01", NOW - 300 + i * 100, line.format(s=s))
    st.add("fw01", NOW - 50, 'log_type="Anti-Spam" log_component="SMTP" from_email_address="x@spam.example" to_email_address="a@contoso.local"')
    st.flush()
    top = {x["what"]: x for x in st.last_day("mail", NOW)["top"]}
    assert top["offers@deals.example"]["subjects"] == ["You have won", "Final notice"]   # newest first, once each
    assert top["x@spam.example"]["subjects"] == []
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert '+ (f" · “{x[\'subjects\'][0]}”" + (f" and {len(x[\'subjects\']) - 1} more"' in src


def test_a_programs_line_opens_its_devices(mon):
    """1.146: each program on the Known vulnerabilities card (Google Chrome, Windows...) opens a window of the devices that
    have it, worst first, each with its version, CVEs and what fixes it, opening the device's Vulnerabilities tab."""
    import main
    m = mon
    per = {"dc01": {"cves": {"CVE-2026-0001", "CVE-2026-0002"}, "installed": {"23.01"}, "worst": 7.8, "exploited": True, "fixed": "24.09"},
           "pc01": {"cves": {"CVE-2026-0002"}, "installed": {"24.01"}, "worst": 9.1, "exploited": False, "fixed": "24.09"}}
    m._ov_slow[1]["vulns"]["7-Zip"].update(devices={"dc01", "pc01"}, per=per)
    row = m.more_cards(["vulns"], True, time.time())["vulns"]["rows"][0]
    assert row["prog"] == "7-Zip" and "key" not in row
    got = m.vuln_program_devices("7-Zip")
    assert [i["name"] for i in got] == ["DC01", "PC01"]                         # exploited first
    assert got[0]["small"] == "version 23.01 · 2 CVEs · fixed in 24.09" and got[0]["tag"] == "exploited" and got[0]["check"] == "vulns"
    assert got[1]["small"].endswith("not alerting here (excluded or quietened)")  # its check is green: the card's ring said so
    assert m.vuln_program_devices("Nothing") == []
    PAGE = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text()
    SRC = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text()
    assert 'data-ovopen="vulns" data-ovprog="${esc(x.prog)}"' in PAGE and '"&prog=" + encodeURIComponent(prog)' in PAGE
    assert 'monitor.vuln_program_devices, req.query["prog"]' in SRC and main.Monitor.vuln_program_devices
