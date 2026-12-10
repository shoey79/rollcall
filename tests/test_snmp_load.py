"""CPU and memory over SNMP for the device page's small graphs (owner, 10 Dec): HOST-RESOURCES-MIB, with Linux's cache
and buffers taken off the memory in use, and Cisco's and Juniper's own figures where they have them. Against an SNMP
stand-in; made-up figures only.

Run from the repository root:  python3 -m pytest tests/test_snmp_load.py
"""
import asyncio
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import netvendor as nv  # noqa: E402
import snmp  # noqa: E402

S = snmp.HR_STORAGE


class FakeSession:
    def __init__(self, table):
        self.t = {k.strip("."): v for k, v in table.items()}
        self.asked = []

    async def get(self, oids, **_):
        self.asked.append(("get", tuple(oids)))
        return {o: self.t[o] for o in oids if o in self.t}

    async def walk(self, root, limit=3000, **_):
        root = root.strip(".")
        self.asked.append(("walk", root))
        return {k[len(root) + 1:]: v for k, v in self.t.items() if k.startswith(root + ".")}


# A Linux NAS as net-snmp lists it: two cores, 8 GB of RAM in 1 KB units, of which 6 GB "used" but 3 GB of that is
# cache and 1 GB buffers; a disk row too, which isn't memory
NAS = {
    f"{snmp.HR_CPU}.196608": 30, f"{snmp.HR_CPU}.196609": 50,
    f"{S}.2.1": snmp.HR_RAM, f"{S}.3.1": "Physical memory", f"{S}.4.1": 1024, f"{S}.5.1": 8 * 1024 * 1024, f"{S}.6.1": 6 * 1024 * 1024,
    f"{S}.2.6": "1.3.6.1.2.1.25.2.1.1", f"{S}.3.6": "Memory buffers", f"{S}.4.6": 1024, f"{S}.5.6": 8 * 1024 * 1024, f"{S}.6.6": 1024 * 1024,
    f"{S}.2.7": "1.3.6.1.2.1.25.2.1.1", f"{S}.3.7": "Cached memory", f"{S}.4.7": 1024, f"{S}.5.7": 3 * 1024 * 1024, f"{S}.6.7": 3 * 1024 * 1024,
    f"{S}.2.31": "1.3.6.1.2.1.25.2.1.4", f"{S}.3.31": "/", f"{S}.4.31": 4096, f"{S}.5.31": 1000, f"{S}.6.31": 900,
}


def test_host_resources_cpu_and_memory():
    s = FakeSession(NAS)
    got = asyncio.run(snmp.read_hr_load(s))
    assert got["cpu_pct"] == 40.0                      # the average of the cores
    assert got["mem_pct"] == 25.0                      # (6 - 3 - 1) of 8 GB: cache and buffers aren't in use
    rows = got["hr_mem"]
    assert rows["ram"] == "1" and rows["cached"] == "7" and rows["buffers"] == "6"
    # Next poll: which rows are which is remembered, so only the figures are asked for
    s2 = FakeSession(NAS)
    again = asyncio.run(snmp.read_hr_load(s2, rows))
    assert again["mem_pct"] == 25.0
    assert ("walk", f"{S}.2") not in s2.asked and ("walk", f"{S}.3") not in s2.asked
    # ...looked up again after 6 hours
    s3 = FakeSession(NAS)
    asyncio.run(snmp.read_hr_load(s3, {**rows, "at": time.time() - 7 * 3600}))
    assert ("walk", f"{S}.2") in s3.asked


def test_a_device_with_only_some_of_it():
    # Windows' SNMP service: processors and RAM, no cache rows
    win = {f"{snmp.HR_CPU}.4": 12, f"{S}.2.5": snmp.HR_RAM, f"{S}.3.5": "Physical Memory", f"{S}.4.5": 65536,
           f"{S}.5.5": 262144, f"{S}.6.5": 196608}
    got = asyncio.run(snmp.read_hr_load(FakeSession(win)))
    assert got["cpu_pct"] == 12.0 and got["mem_pct"] == 75.0
    # Nothing at all: nothing made up
    got = asyncio.run(snmp.read_hr_load(FakeSession({})))
    assert "cpu_pct" not in got and "mem_pct" not in got


def test_cisco_and_juniper_figures():
    cisco = {"cpu": [{"name": "CPU", "pct_1m": 10, "pct_5m": 22}, {"name": "CPU 2", "pct_1m": 5, "pct_5m": 7}],
             "memory": [{"name": "Processor", "used": 300, "free": 700}, {"name": "lsmpi_io", "used": 99, "free": 1}]}
    assert nv.load(cisco) == (22.0, 30.0)              # the busiest CPU; the I/O pool (full by design) left out
    juniper = {"components": [{"name": "Routing Engine 0", "cpu_pct": 7, "mem_pct": 38}, {"name": "FPC 0", "cpu_pct": 60, "mem_pct": 80}]}
    assert nv.load(juniper) == (7.0, 38.0)              # the routing engine, not the line cards
    assert nv.load({}) == (None, None)


def test_kept_for_the_graphs_every_5_minutes(tmp_path, monkeypatch):
    sys.path.insert(0, str(ROOT / "tests"))
    import json
    import main
    from test_upstream import FakeHA
    for name, fn in (("HOSTS_PATH", "hosts.json"), ("IMPORT_MARK", "imported.json"), ("MAINT_PATH", "maint.json"),
                     ("AGENT_SETTINGS", "agent_settings.json"), ("DISCOVERY_PATH", "discovery.json")):
        monkeypatch.setattr(main, name, tmp_path / fn)
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    (tmp_path / "hosts.json").write_text(json.dumps([{"id": "nas", "name": "NAS01", "host": "10.0.1.20", "checks": []}]))
    m = main.Monitor(dict(main.DEFAULTS), main.Store(tmp_path / "db.sqlite"), FakeHA())
    h = m.hosts["nas"]
    figures = iter([(40, 25), (41, 26), (60, 30), (None, None)])

    async def poll(ip, community, **_k):
        cpu, mem = next(figures)
        d = {"discovery": {"at": 1.0, "poe": [], "poe_groups": [], "ports": {}}, "per": 12, "ports": [], "hr": True}
        if cpu is not None:
            d.update(cpu_pct=cpu, mem_pct=mem)
        return d
    monkeypatch.setattr(main.snmplib, "poll", poll)
    for t in (1000.0, 1100.0, 1400.0, 1800.0):
        asyncio.run(m.snmp_check(h, t))
    assert m.metrics.recent(h.key, "cpu", 0, 5000, 10) == [60.0, 40.0]     # 1100 was too soon after 1000; 1800 had none
    assert m.metrics.recent(h.key, "mem", 0, 5000, 10) == [30.0, 25.0]
