"""One set of network alerts for a device with both an agent and SNMP (1.133, owner 13 Dec). The same network card
showed twice, as an SNMP port and as the agent's adapter, each with its own Alert tick, so it could alert twice.
Made-up names only."""
import sys
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import main  # noqa: E402


def _mon(nic_watch=None, last_report=None):
    M = main.Monitor
    m = types.SimpleNamespace(opts={"agent_stale_minutes": 15},
                              agent_settings={"hosts": {"fw01": {"nic_watch": nic_watch or {}}}},
                              agents=types.SimpleNamespace(agents={"a1": {"last_report": time.time() if last_report is None else last_report}}))
    for n in ("port_links", "agent_fresh", "snmp_port_watch", "nic_watch_merged"):
        setattr(m, n, types.MethodType(getattr(M, n), m))
    m._mac = M._mac
    return m


def _host(watch=()):
    h = main.Host(key="fw01", name="FW01", host="192.168.1.1", agent_id="a1")
    h.snmp_watch = list(watch)
    h.snmp_data = {"ports": [
        {"index": 1, "name": "hn0", "alias": ""},
        {"index": 2, "name": "hn1", "alias": "LAN_VLAN10"},
        {"index": 3, "name": "port3", "alias": "UPLINK", "mac": "00:15:5d:00:00:03"},
        {"index": 4, "name": "port4", "alias": "BACKUP_NET"},
        {"index": 5, "name": "ge-9", "alias": ""}]}
    h.agent_report = {"checks": {"nics": {"adapters": [
        {"name": "hn1", "desc": "LAN_VLAN10", "mac": "00:15:5d:00:00:01", "status": "up"},
        {"name": "eth3", "desc": "", "mac": "00-15-5D-00-00-03", "status": "up"},          # by MAC
        {"name": "eth4", "desc": "backup_net", "mac": "", "status": "up"},                  # by description
        {"name": "hn0", "desc": "", "mac": "", "status": "disabled"}]}}}
    return h


def test_ports_and_adapters_are_matched():
    assert _mon().port_links(_host()) == {1: "hn0", 2: "hn1", 3: "eth3", 4: "eth4"}   # ge-9: SNMP only


def test_one_alert_while_the_agent_reports():
    m, h = _mon({"hn1": {"name": "hn1"}}), _host(watch=[2, 3, 5])
    assert m.snmp_port_watch(h) == {5}                       # 2 and 3 alert from the agent's adapters instead
    nw = m.nic_watch_merged(h)
    assert set(nw) == {"hn1", "eth3"}                        # port 3's tick carries over to its adapter


def test_snmp_alerts_when_the_agent_is_quiet():
    m, h = _mon({"hn1": {"name": "hn1"}}, last_report=time.time() - 3600), _host(watch=[3, 5])
    assert m.snmp_port_watch(h) == {2, 3, 5}                 # hn1's tick, by its SNMP port; 3 and 5 as ticked


def test_no_agent_or_no_snmp_is_as_before():
    m, h = _mon(), _host(watch=[2, 5])
    h.agent_report = None
    assert m.port_links(h) == {} and m.snmp_port_watch(h) == {2, 5}
