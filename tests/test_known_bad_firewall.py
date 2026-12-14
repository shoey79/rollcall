"""Known-bad addresses in firewalls' logs (1.134, owner 14 Dec): counted on the firewall's page, not a warning in
Rollcall's own log for every scanner the firewall dropped; one that got through to your side is a finding there."""
import logging
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import knownbad as K  # noqa: E402

BAD = {"192.0.2.125": {"what": "scanner", "src": "Spamhaus"}, "198.51.100.23": {"what": "QakBot botnet controller", "src": "Feodo Tracker"}}
UTM_DROP = ('ulogd[4831]: id="2001" severity="info" sys="SecureNet" sub="packetfilter" name="Packet dropped" action="drop" '
            'fwrule="60001" initf="ppp0" srcip="192.0.2.125" dstip="203.0.113.9"')
XG_DENIED = 'device="SFW" log_type="Firewall" log_subtype="Denied" src_ip="192.0.2.125" dst_ip="203.0.113.9" dst_port="22"'
XG_ALLOWED = 'device="SFW" log_type="Firewall" log_subtype="Allowed" src_ip="10.0.1.57" dst_ip="198.51.100.23" dst_port="443"'
PF_BLOCK = "filterlog[123]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,0,0,DF,6,tcp,60,192.0.2.125,203.0.113.9,51234,22,0,S"
PF_PASS = "filterlog[123]: 7,,,1000000104,igb1,match,pass,out,4,0x0,,64,0,0,DF,6,tcp,60,10.0.1.57,198.51.100.23,51234,443,0,S"


@pytest.mark.parametrize("line,want", [(UTM_DROP, "blocked"), (XG_DENIED, "blocked"), (PF_BLOCK, "blocked"),
                                       (XG_ALLOWED, "allowed"), (PF_PASS, "allowed"),
                                       ('action="accept" srcip="10.0.1.5"', "allowed"), ("192.0.2.125 said hello", "seen")])
def test_each_firewalls_words_for_blocked_and_allowed(line, want):
    assert K.verdict(line) == want


def test_counted_by_hour_and_got_through_as_findings(tmp_path):
    f = K.FwBad(tmp_path / "kb.json")
    now = time.time()
    for i in range(5):
        assert f.add("utm01", now - 60 * i, "192.0.2.125", BAD["192.0.2.125"], "blocked") is None
    x = f.add("utm01", now - 30, "198.51.100.23", BAD["198.51.100.23"], "allowed", inside="10.0.1.57")
    assert x["inside"] == "10.0.1.57" and x["lines"] == 1 and x["device"] is None
    v = f.view("utm01", 1, now)
    assert v["blocked_lines"] == 5 and v["blocked_addrs"] == 1 and len(v["reached"]) == 1
    assert [r["ip"] for r in v["rows"]] == ["198.51.100.23", "192.0.2.125"]              # what got through first
    assert v["rows"][1]["what"] == "scanner" and v["rows"][1]["result"] == "blocked"
    old = f.add("utm01", now - 3 * 86400, "192.0.2.125", BAD["192.0.2.125"], "blocked")
    assert old is None and f.view("utm01", 1, now)["blocked_lines"] == 5 and f.view("utm01", 7, now)["blocked_lines"] == 6
    assert f.ack("utm01", "10.0.1.57|198.51.100.23", "admin")
    v = f.view("utm01", 1, now)
    assert not v["reached"] and v["acked"][0]["acked"]["by"] == "admin"
    f.save(force=True)
    g = K.FwBad(tmp_path / "kb.json")                                                    # kept through a restart
    assert g.view("utm01", 7, now)["blocked_lines"] == 6 and g.view("utm01", 1, now)["acked"]
    g.forget("utm01")
    assert g.view("utm01", 7, now)["total"] == 0


def test_firewall_lines_go_to_its_page_not_rollcalls_log(tmp_path, monkeypatch, caplog):
    pytest.importorskip("main")
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "utm01", "name": "UTM01", "host": "10.0.1.1", "checks": []},
                                            {"id": "prn01", "name": "PRN01", "host": "10.0.1.60", "checks": []}])
    m.fwbad = K.FwBad(tmp_path / "kb.json")
    m.badlist = BAD
    told = []
    m.publish_soon = lambda h: told.append(h.key)
    fw = m.hosts["utm01"]
    with caplog.at_level(logging.INFO):
        for line in (UTM_DROP, XG_DENIED, PF_BLOCK):
            m._bad_in_syslog(fw, time.time(), line)
        m._bad_in_syslog(fw, time.time(), XG_ALLOWED)
        m._bad_in_syslog(fw, time.time(), PF_PASS.replace("10.0.1.57", "10.0.1.60"))
    assert not [r for r in caplog.records if "known-bad" in r.getMessage() and r.levelno >= logging.INFO]
    v = m.fwbad.view("utm01", 1)
    assert v["blocked_lines"] == 3 and v["blocked_addrs"] == 1
    got = {x["inside"]: x for x in v["reached"]}
    assert got["10.0.1.57"]["device"] is None and got["10.0.1.60"]["device"] == "PRN01"   # a known device without an agent
    assert told == ["utm01", "utm01"]
    st = {x["key"]: x for x in m.snapshot()["hosts"]}
    assert st["utm01"]["known_bad"] == {"got_through": 2} and st["prn01"]["known_bad"] is None


def test_the_box_on_the_firewalls_page():
    from pathlib import Path
    page = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    box = page[page.index("function knownBadBox(kb)"):page.index("function renderOverview(")]
    for words in ("Known-bad addresses", "Blocked coming in", "Got through", "Show the log lines", "Acknowledge",
                  "as a device", "and ${kb.more} more", "counted here, not alerted on", "24 hours", "7 days"):
        assert words in box, words
    assert "html += knownBadBox(kb);" in page and 'get(base + "/known-bad?days=" + kbDays)' in page
