"""Sophos Firewall: more of its own MIB, and every SNMP device's interface addresses (1.138.0-test.3, owner 20 Dec).
Addresses are documentation ranges (2001:db8::/32, 203.0.113.0/24) and carrier-grade NAT; names are made up."""
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import apiv1  # noqa: E402
import snmp  # noqa: E402

S = snmp.SFOS


def ip_index(addr: str) -> str:
    import ipaddress
    a = ipaddress.ip_address(addr)
    b = a.packed
    return f"{1 if a.version == 4 else 2}.{len(b)}." + ".".join(str(x) for x in b)


class FakeSession:
    """Answers GET and walk from a flat {oid: value}; anything else is END (noSuchObject)."""

    def __init__(self, data):
        self.data, self.timeouts = data, 0

    async def get(self, oids):
        return {o: self.data.get(o, snmp.END) for o in oids}

    async def walk(self, root, limit=1000):
        p = root + "."
        out = {}
        for o in sorted(self.data, key=lambda o: [int(x) for x in o.split(".")]):
            if o.startswith(p):
                out[o[len(p):]] = self.data[o]
        return out


def addr_table():
    d = {}
    rows = [("127.0.0.1", 1, 1, 8, 2), ("192.168.1.254", 5, 1, 24, 2), ("192.168.1.255", 5, 3, 24, 2),   # broadcast: skipped
            ("100.80.1.10", 22, 1, 10, 4), ("203.0.113.7", 7, 1, 19, 4),
            ("2001:db8:1:2:215:5dff:fe00:1", 22, 1, 64, 5), ("2001:db8:a:b01::1", 21, 1, 64, 2),
            ("fe80::215:5dff:fe00:1", 22, 1, 64, 5), ("::1", 1, 1, 128, 2)]
    for a, ifi, typ, plen, org in rows:
        i = ip_index(a)
        d[f"{snmp.IP_ADDR}.3.{i}"] = ifi
        d[f"{snmp.IP_ADDR}.4.{i}"] = typ
        d[f"{snmp.IP_ADDR}.5.{i}"] = f"1.3.6.1.2.1.4.32.1.5.{ifi}.{i}.{plen}"
        d[f"{snmp.IP_ADDR}.6.{i}"] = org
    for ifi, name in ((1, "lo"), (5, "Port1"), (7, "Port2"), (21, "Port1.68"), (22, "Port3")):
        d[f"1.3.6.1.2.1.31.1.1.1.1.{ifi}"] = name
    return d


def test_addresses_from_ipaddresstable():
    out = asyncio.run(snmp.read_addresses(FakeSession(addr_table())))
    got = [(a["name"], a["address"], a["prefix"], a["origin"], a["kind"]) for a in out]
    assert got == [("Port1", "192.168.1.254", 24, "manual", "private"),
                   ("Port1.68", "2001:db8:a:b01::1", 64, "manual", "public"),   # documentation ranges stand in for public
                   ("Port2", "203.0.113.7", 19, "DHCP", "public"),
                   ("Port3", "100.80.1.10", 10, "DHCP", "carrier NAT"),
                   ("Port3", "2001:db8:1:2:215:5dff:fe00:1", 64, "auto (SLAAC)", "public")]
    # loopback, link-local and broadcast are left out
    assert not any(a["address"] in ("127.0.0.1", "::1", "192.168.1.255") or a["address"].startswith("fe80") for a in out)


def test_ipv4_only_devices_use_the_older_table():
    d = {f"{snmp.IP_ADDR_V4}.2.192.168.1.2": 3, f"{snmp.IP_ADDR_V4}.3.192.168.1.2": "255.255.255.0",
         f"{snmp.IP_ADDR_V4}.2.127.0.0.1": 1, "1.3.6.1.2.1.2.2.1.2.3": "eth0"}
    out = asyncio.run(snmp.read_addresses(FakeSession(d)))
    assert [(a["name"], a["address"], a["prefix"], a["version"]) for a in out] == [("eth0", "192.168.1.2", 24, 4)]


def test_addresses_read_every_five_minutes():
    prev = {"addresses": [{"name": "x"}], "addresses_at": time.time() - 60}
    assert asyncio.run(snmp.read_addresses(FakeSession({}), prev)) is prev["addresses"]


def test_public_addresses_are_labelled_public():
    assert snmp._kind(4, "8.8.8.8") == "public" and snmp._kind(6, "2a00:1450::1") == "public"
    assert snmp._kind(4, "100.64.0.1") == "carrier NAT" and snmp._kind(4, "169.254.1.1") == "skip"
    assert snmp._kind(4, "10.0.1.1") == "private" and snmp._kind(6, "fd00::1") == "private"


def sophos_data():
    d = {f"{S}.1.1.0": "FW01", f"{S}.1.2.0": "XGS 2100", f"{S}.1.3.0": "SFOS 21.0.1 MR-1", f"{S}.1.6.0": "8.08.1",
         f"{S}.2.4.1.0": 120000, f"{S}.2.4.2.0": 92, f"{S}.2.5.1.0": 8192, f"{S}.2.5.2.0": 61, f"{S}.2.6.0": 3,
         f"{S}.4.1.0": 1, f"{S}.4.4.0": 3, f"{S}.4.5.0": 4, f"{S}.4.7.0": 1,
         f"{S}.9.1.0": 0, f"{S}.9.2.0": 455,
         f"{S}.9.3.1.2.1": 4200, f"{S}.9.3.1.2.2": 4100, f"{S}.9.4.1.2.1": 1, f"{S}.9.4.1.2.2": 2,
         f"{S}.5.1.1.0": 3, f"{S}.5.1.2.0": "Dec 31 2999", f"{S}.5.2.1.0": 3, f"{S}.5.2.2.0": "2027-03-01",
         f"{S}.5.3.1.0": 4, f"{S}.5.3.2.0": "Jan 15 2026", f"{S}.5.4.1.0": 2, f"{S}.5.4.2.0": "-"}
    for i in snmp.SFOS_SERVICES:
        d[f"{S}.3.{i}.0"] = 3
    d[f"{S}.3.1.0"], d[f"{S}.3.10.0"] = 1, 5    # POP3 stopped (not used), IPS dead
    return d


def test_reads_the_sophos_mib():
    sf = asyncio.run(snmp.read_sophos(FakeSession(sophos_data())))
    assert sf["info"] == {"name": "FW01", "model": "XGS 2100", "firmware": "SFOS 21.0.1 MR-1", "ips": "8.08.1"}
    assert sf["resources"]["disk_pct"] == 92 and sf["resources"]["live_users"] == 3
    assert sf["ha"] == {"on": True, "state": "primary", "peer": "faulty", "load_balancing": "off"}
    assert sf["health"]["cpu_c"] == 45.5 and "npu_c" not in sf["health"]        # 0: not answered
    assert [p["up"] for p in sf["health"]["psus"]] == [True, False] and len(sf["health"]["fans"]) == 2
    states = {x["name"]: x["state"] for x in sf["services"]}
    assert states["POP3"] == "stopped" and states["IPS"] == "dead" and states["IPsec VPN"] == "running"
    lic = {x["name"]: x for x in sf["licences"]}
    assert lic["Network protection"]["status"] == "subscribed" and lic["Network protection"]["expires"] > time.time()
    assert lic["Web protection"]["status"] == "expired" and lic["Email protection"]["expires"] is None
    assert "Sandstorm" not in lic   # not answered: left out


def test_licences_read_every_six_hours():
    prev = {"licences": [{"name": "old"}], "licences_at": time.time() - 3600}
    sf = asyncio.run(snmp.read_sophos(FakeSession(sophos_data()), prev))
    assert sf["licences"] == [{"name": "old"}]


def test_licence_dates():
    import datetime as dt
    for t in ("Dec 31 2027", "2027-12-31", "31 Dec 2027", "Dec 31, 2027", "31st Dec 2027"):
        assert dt.datetime.fromtimestamp(snmp.sfos_date(t), dt.timezone.utc).date() == dt.date(2027, 12, 31), t
    assert snmp.sfos_date("Unlimited") is None and snmp.sfos_date("") is None


def test_an_xg_that_answers_nothing_more():
    assert asyncio.run(snmp.read_sophos(FakeSession({}))) is None


def test_sophos_alerts_only_for_what_is_clearly_wrong():
    sf = asyncio.run(snmp.read_sophos(FakeSession(sophos_data())))
    worst, items = snmp.evaluate({"sophos": sf, "uptime_s": 999999}, set(), None)
    got = {(i["level"], i["what"], i["detail"]) for i in items}
    assert got == {("warn", "Service IPS", "dead"), ("crit", "Power supply 2", "down"), ("warn", "HA", "the peer is faulty"),
                   ("warn", "Firewall disk", "92% full")}   # POP3 stopped: no alert
    assert worst == "crit"


def test_api_lists_a_devices_addresses():
    a = [{"name": "Port3", "address": "2001:db8:1:2::1", "version": 6, "prefix": 64, "origin": "auto (SLAAC)", "kind": "public", "ifindex": 22}]
    d = apiv1.device({"key": "fw01", "name": "FW01"}, a)
    assert d["addresses"] == [{"name": "Port3", "address": "2001:db8:1:2::1", "version": 6, "prefix": 64, "origin": "auto (SLAAC)", "kind": "public"}]
    assert "addresses" not in apiv1.device({"key": "pc01", "name": "PC01"}, [])


def test_internet_addresses_become_sensors(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "fw01", "name": "FW01", "host": "10.0.1.1", "checks": []}])
    h = m.hosts["fw01"]
    h.snmp_data = {"addresses": [
        {"name": "Port3", "address": "2001:db8:1:2::9", "version": 6, "prefix": 64, "origin": "random", "kind": "public"},
        {"name": "Port3", "address": "2001:db8:1:2:215:5dff:fe00:1", "version": 6, "prefix": 64, "origin": "auto (SLAAC)", "kind": "public"},
        {"name": "Port3", "address": "100.80.1.10", "version": 4, "prefix": 10, "origin": "DHCP", "kind": "carrier NAT"},
        {"name": "Port1", "address": "192.168.1.254", "version": 4, "prefix": 24, "origin": "manual", "kind": "private"}]}
    ents = {e: (v, a) for e, v, a in m._addr_entities(h)}
    assert set(ents) == {"sensor.ping_monitor_fw01_ipv6_port3", "sensor.ping_monitor_fw01_ipv4_port3"}   # not the LAN
    v6, attrs = ents["sensor.ping_monitor_fw01_ipv6_port3"]
    assert v6 == "2001:db8:1:2:215:5dff:fe00:1" and attrs["origin"] == "auto (SLAAC)" and len(attrs["addresses"]) == 2   # not the temporary one
    # and on the Overview's certificates card, the firewall's licences
    h.snmp_data["sophos"] = {"licences": [
        {"name": "Network protection", "status": "subscribed", "date": "", "expires": time.time() + 20 * 86400},
        {"name": "Email protection", "status": "not subscribed", "date": "", "expires": None}]}
    lic = m._licence_items(time.time())
    assert [(x["device"], x["name"], x["source"]) for x in lic] == [("FW01", "Network protection", "licence")]
    sm = m.overview_summary(True)
    assert sm["certs"]["licences"] == 1 and sm["certs"]["counts"] == {"soon": 1}
