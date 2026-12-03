"""iDRAC 7 and later over SNMP (owner's request, 2 Dec): its temperatures, power draw, fans, power supplies, disks and
memory from IDRAC-MIB-SMIv2, judged per part as an iLO's are, read every 5 minutes, with graphs of power and
temperature. The server and its values are made up."""
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import snmp  # noqa: E402
from test_startup_vpn_route import _FakeSnmp  # noqa: E402

I = snmp.IDR


def idrac(**over):
    v = {f"{snmp.IDRAC}.1.0": 3, f"{snmp.IDRAC}.3.0": 3, f"{snmp.IDRAC}.4.0": 4,
         f"{I}.1.3.2.0": "ABC1234", f"{I}.1.3.12.0": "PowerEdge R640", f"{I}.1.1.8.0": "6.10.30.00", f"{I}.1.3.1.0": "srv01.example.local"}
    t, f, p, a, m = (snmp.DELL_TABLES[k][0] for k in ("temps", "fans", "psus", "amps", "memory"))
    for i, (loc, reading, warn, crit) in enumerate([("System Board Inlet Temp", 210, 380, 420), ("System Board Exhaust Temp", 340, 700, 750),
                                                    ("CPU1 Temp", 480, 900, 950)], 1):
        v.update({f"{t}.5.1.{i}": 3, f"{t}.6.1.{i}": reading, f"{t}.8.1.{i}": loc, f"{t}.10.1.{i}": crit, f"{t}.11.1.{i}": warn})
    for i in range(1, 4):
        v.update({f"{f}.5.1.{i}": 3, f"{f}.6.1.{i}": 5160 + i, f"{f}.8.1.{i}": f"System Board Fan{i}"})
    for i in (1, 2):
        v.update({f"{p}.5.1.{i}": 3, f"{p}.8.1.{i}": f"PS{i} Status", f"{p}.10.1.{i}": 230})
    v.update({f"{a}.5.1.1": 3, f"{a}.6.1.1": 182, f"{a}.8.1.1": "System Board Pwr Consumption",
              f"{a}.5.1.2": 3, f"{a}.6.1.2": 8, f"{a}.8.1.2": "PS1 Current 1"})
    for i, slot in enumerate(("A1", "A2", "B1", "B2"), 1):
        v.update({f"{m}.5.1.{i}": 3, f"{m}.8.1.{i}": f"DIMM.Socket.{slot}"})
    c, pd, vd = (snmp.DELL_TABLES[k][0] for k in ("ctl", "pdisk", "vdisk"))
    v.update({f"{c}.2.1": "PERC H730P Mini", f"{c}.8.1": "25.5.9.0001", f"{c}.38.1": 3})
    for i in range(1, 5):
        v.update({f"{pd}.2.{i}": f"Physical Disk 0:1:{i - 1}", f"{pd}.4.{i}": 3, f"{pd}.6.{i}": "ST600MM0208", f"{pd}.11.{i}": 571776,
                  f"{pd}.24.{i}": 3, f"{pd}.35.{i}": 2, f"{pd}.55.{i}": f"Physical Disk 0:1:{i - 1}"})
    v.update({f"{vd}.2.1": "OS", f"{vd}.4.1": 2, f"{vd}.6.1": 1143552, f"{vd}.13.1": 6, f"{vd}.20.1": 3, f"{vd}.34.1": "Virtual Disk 0"})
    v.update(over)
    return v


def test_reads_sensors_and_storage():
    d = asyncio.run(snmp.read_dell(_FakeSnmp(idrac())))
    hw = d["hw"]
    assert d["system"] == "OK" and d["power"] == "on" and hw["power"] == "ON"
    assert hw["tag"] == "ABC1234" and hw["model"] == "PowerEdge R640" and hw["firmware"] == "6.10.30.00"
    assert hw["temps"][0] == {"label": "Inlet Temp", "location": "", "status": "OK", "reading": 21.0, "caution": 38.0, "critical": 42.0}
    assert len(hw["fans"]) == 3 and hw["fans"][0]["speed"] == "5161" and hw["fans"][0]["unit"] == "RPM"
    assert hw["watts"] == 182 and hw["power_summary"]["reading"] == "182 Watts"
    assert [p["label"] for p in hw["psus"]] == ["PS1 Status", "PS2 Status"] and hw["psus"][0]["capacity"] == "230 V in"
    ctl = hw["controllers"][0]
    assert ctl["model"] == "PERC H730P Mini" and ctl["status"] == "OK" and ctl["firmware"] == "25.5.9.0001"
    assert ctl["logical"][0] == {"label": "Virtual Disk 0", "status": "OK", "capacity": "1117 GB", "raid": "RAID 10", "state": "online", "drives": []}
    assert len(ctl["drives"]) == 4 and ctl["drives"][0]["media"] == "HDD" and ctl["drives"][0]["config"] == "online"
    assert hw["memory"] == {"count": 4, "problems": []}
    worst, items = snmp.evaluate({"uptime_s": 99999, "ports": [], "dell": d}, set(), None)
    assert worst == "ok" and items == []


def test_each_part_alerts_on_its_own():
    t, pd, m, f = (snmp.DELL_TABLES[k][0] for k in ("temps", "pdisk", "memory", "fans"))
    d = asyncio.run(snmp.read_dell(_FakeSnmp(idrac(**{f"{snmp.IDRAC}.1.0": 5, f"{snmp.IDRAC}.3.0": 4,
                                                       f"{t}.6.1.1": 395, f"{pd}.24.3": 5, f"{pd}.4.3": 7, f"{m}.5.1.2": 4, f"{f}.5.1.3": 5}))))
    worst, items = snmp.evaluate({"uptime_s": 99999, "ports": [], "dell": d}, set(), None)
    got = {i["what"]: (i["level"], i["detail"]) for i in items}
    assert worst == "crit"
    assert got["Temperature Inlet Temp"] == ("warn", "39.5°C (limit 38°C)")             # over its own warning level
    assert got["Drive Physical Disk 0:1:2"][0] == "crit" and "Critical" in got["Drive Physical Disk 0:1:2"][1]
    assert got["Memory DIMM.Socket.A2"] == ("warn", "Warning")
    assert got["Fan3"][0] == "crit"
    assert "System" not in got and "Storage" not in got                                  # the particulars say why already
    # Nothing particular to say: the overall status shows
    d2 = asyncio.run(snmp.read_dell(_FakeSnmp(idrac(**{f"{snmp.IDRAC}.1.0": 4}))))
    _w, items = snmp.evaluate({"uptime_s": 99999, "ports": [], "dell": d2}, set(), None)
    assert [(i["what"], i["level"]) for i in items] == [("System", "warn")]
    # Powered off
    d3 = asyncio.run(snmp.read_dell(_FakeSnmp(idrac(**{f"{snmp.IDRAC}.4.0": 3}))))
    assert ("Server", "warn") in [(i["what"], i["level"]) for i in snmp.evaluate({"uptime_s": 99999, "ports": [], "dell": d3}, set(), None)[1]]


def test_read_every_five_minutes():
    class Counting(_FakeSnmp):
        walks = 0

        async def walk(self, root, limit=3000):
            Counting.walks += 1
            return await super().walk(root, limit)
    s = Counting(idrac())
    a = asyncio.run(snmp.read_dell(s))
    n = Counting.walks
    b = asyncio.run(snmp.read_dell(s, a))
    assert Counting.walks == n and b["hw"] is a["hw"]                                     # within 5 minutes: kept
    a["hw"]["read"] = time.time() - snmp.DELL_EVERY - 1
    c = asyncio.run(snmp.read_dell(s, a))
    assert Counting.walks > n and c["hw"] is not a["hw"]
    # The tables don't answer this time: the last reading stays
    d = asyncio.run(snmp.read_dell(_FakeSnmp({f"{snmp.IDRAC}.1.0": 3, f"{snmp.IDRAC}.3.0": 3, f"{snmp.IDRAC}.4.0": 4}), {**a, "hw": {**a["hw"], "read": 0}}))
    assert d["hw"]["temps"] == a["hw"]["temps"]


def test_graph_readings_recorded_from_a_fresh_reading(tmp_path, monkeypatch):
    import main
    from test_wordpress import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "drac", "name": "SRV01-iDRAC", "host": "10.0.1.11", "checks": []}])
    h = m.hosts["drac"]
    d = asyncio.run(snmp.read_dell(_FakeSnmp(idrac())))

    async def fake_poll(*a, **k):
        return {"uptime_s": 99999, "ports": [], "dell": d, "took_ms": 5, "requests": 3}
    monkeypatch.setattr(main.snmplib, "poll", fake_poll)
    ok, _ms, detail = asyncio.run(m.snmp_check(h, time.time()))[:3]
    assert ok and detail.startswith("182 W, 4 drives OK, 3 fans, 2 power supplies, 21°C inlet")
    assert set(m.metrics.series("drac")) >= {"power", "temp|Inlet Temp", "temp|CPU1 Temp"}
