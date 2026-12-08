"""Hardware specs from the agents (owner's request, 2 Dec): processors, memory modules and slots, disks and the BIOS,
read daily and sent only when they change; shown in a Hardware section of the device's details. The command output
below is made up, in the formats lscpu, dmidecode and lsblk print."""
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agents as A  # noqa: E402

spec = importlib.util.spec_from_file_location("rollcall_agent_linux_hw", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
AG = importlib.util.module_from_spec(spec)
spec.loader.exec_module(AG)

PWSH = os.environ.get("PWSH") or ""
AGENT = ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1"

LSCPU = """Architecture:            x86_64
CPU(s):                  32
Model name:              Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz
Thread(s) per core:      2
Core(s) per socket:      8
Socket(s):               2
CPU max MHz:             3000.0000
"""
DMI17 = """# dmidecode 3.5
Handle 0x1100, DMI type 17, 84 bytes
Memory Device
	Size: 32 GB
	Locator: A1
	Type: DDR4
	Speed: 2666 MT/s
	Manufacturer: 00AD00B300AD
	Part Number: HMA84GR7AFR4N-VK
	Configured Memory Speed: 2400 MT/s

Handle 0x1101, DMI type 17, 84 bytes
Memory Device
	Size: No Module Installed
	Locator: A2
	Type: Unknown
	Speed: Unknown

Handle 0x1102, DMI type 17, 84 bytes
Memory Device
	Size: 32768 MB
	Locator: B1
	Type: DDR4
	Speed: 2666 MT/s
	Manufacturer: Not Specified
	Part Number: Not Specified
"""
DMI16 = """Handle 0x1000, DMI type 16, 23 bytes
Physical Memory Array
	Location: System Board Or Motherboard
	Maximum Capacity: 768 GB
"""
LSBLK = json.dumps({"blockdevices": [
    {"name": "sda", "model": "PERC H730P Mini ", "size": 959656755200, "rota": True, "tran": None, "type": "disk"},
    {"name": "nvme0n1", "model": "Samsung SSD 980 1TB", "size": 1000204886016, "rota": False, "tran": "nvme", "type": "disk"},
    {"name": "sr0", "model": "DVD", "size": 1073741312, "rota": True, "tran": "sata", "type": "rom"},
    {"name": "loop0", "model": None, "size": 1000, "rota": False, "tran": None, "type": "loop"}]})


def test_linux_parsers():
    cpu = AG.cpu_specs(LSCPU)
    assert len(cpu) == 2 and cpu[0] == {"name": "Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz", "cores": 8, "threads": 16, "mhz": 3000, "socket": "CPU 1"}
    # No lscpu: /proc/cpuinfo
    info = "\n\n".join(f"processor\t: {i}\nmodel name\t: Intel(R) Core(TM) i5-8500 CPU @ 3.00GHz\nphysical id\t: 0\ncpu cores\t: 6" for i in range(6))
    assert AG.cpu_specs("", info) == [{"name": "Intel(R) Core(TM) i5-8500 CPU @ 3.00GHz", "cores": 6, "threads": 6, "mhz": 0, "socket": "CPU 1"}]
    mem = AG.memory_specs(DMI17, DMI16, "MemTotal:       65843204 kB\n")
    assert mem["total_mb"] == 64300 and mem["slots"] == 3 and mem["max_mb"] == 768 * 1024
    assert mem["modules"][0] == {"slot": "A1", "size_mb": 32768, "type": "DDR4", "speed": 2400, "maker": "00AD00B300AD", "part": "HMA84GR7AFR4N-VK"}
    assert mem["modules"][1]["slot"] == "B1" and mem["modules"][1]["maker"] == "" and mem["modules"][1]["speed"] == 2666
    assert AG.memory_specs("", "", "MemTotal: 2048000 kB\n") == {"total_mb": 2000, "modules": []}   # no dmidecode
    disks = AG.disk_specs(LSBLK)
    assert disks == [{"name": "sda", "model": "PERC H730P Mini", "size_gb": 960, "media": "HDD", "bus": ""},
                     {"name": "nvme0n1", "model": "Samsung SSD 980 1TB", "size_gb": 1000, "media": "SSD", "bus": "nvme"}]


def test_linux_bios_and_daily_cache(tmp_path, monkeypatch):
    d = tmp_path / "dmi"
    d.mkdir()
    for k, v in {"bios_vendor": "Dell Inc.", "bios_version": "2.19.0", "bios_date": "03/07/2024"}.items():
        (d / k).write_text(v + "\n")
    assert AG.bios_specs(str(d)) == {"vendor": "Dell Inc.", "version": "2.19.0", "date": "2024-03-07"}
    calls = []
    monkeypatch.setattr(AG, "cpu_specs", lambda: calls.append(1) or [])
    monkeypatch.setattr(AG, "memory_specs", lambda: {"total_mb": 1, "modules": []})
    monkeypatch.setattr(AG, "disk_specs", lambda: [])
    st = {}
    a = AG.hardware_specs(st, now=1000)
    assert AG.hardware_specs(st, now=1000 + 3600) is a and len(calls) == 1          # reused within the day
    AG.hardware_specs(st, now=1000 + 86401)
    assert len(calls) == 2


def test_linux_hardware_read_again_after_restart_or_memory_change(monkeypatch):
    """1.0.30: a restart, or the memory total moving by more than 5% (no sooner than an hour), reads it again."""
    calls, proc = [], {"/proc/stat": "cpu 1 2 3\nbtime 1765000000\n", "/proc/meminfo": "MemTotal:       16384000 kB\n"}
    monkeypatch.setattr(AG, "read", lambda p, *a, **k: proc.get(p, ""))
    monkeypatch.setattr(AG, "cpu_specs", lambda: calls.append(1) or [])
    monkeypatch.setattr(AG, "memory_specs", lambda: {"total_mb": 1, "modules": []})
    monkeypatch.setattr(AG, "disk_specs", lambda: [])
    monkeypatch.setattr(AG, "bios_specs", lambda *a: None)
    st = {}
    AG.hardware_specs(st, now=1000)
    AG.hardware_specs(st, now=1100)
    assert len(calls) == 1
    proc["/proc/meminfo"] = "MemTotal:       32768000 kB\n"
    AG.hardware_specs(st, now=1200)
    assert len(calls) == 1                               # within the hour
    AG.hardware_specs(st, now=1000 + 3700)
    assert len(calls) == 2                               # more memory: read again
    proc["/proc/stat"] = "btime 1765090000\n"
    AG.hardware_specs(st, now=1000 + 3800)
    assert len(calls) == 3                               # restarted


def test_linux_report_sends_only_on_change(monkeypatch):
    hw = {"cpu": [], "memory": {"total_mb": 1, "modules": []}, "disks": []}
    monkeypatch.setattr(AG, "hardware_specs", lambda state: hw)
    state = {}
    r = AG.build_report(state, {})
    assert r["hardware"] == hw and r["hw_hash"]
    state["hw_sent"] = r["hw_hash"]
    assert "hardware" not in AG.build_report(state, {})
    src = (ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py").read_text()
    assert 'state["hw_sent"] = report["hw_hash"]' in src and 'get("send_hardware")' in src


def test_server_cleans_what_it_keeps():
    raw = {"cpu": [{"name": "  Intel(R)   Xeon(R) ", "cores": "8", "threads": 16, "mhz": -5, "socket": "CPU1"}, "junk"],
           "memory": {"total_mb": 65536, "slots": 24, "max_mb": 786432,
                      "modules": [{"slot": "A1", "size_mb": 32768, "type": "DDR4", "speed": 2666, "maker": "Not Specified", "part": "P" * 99},
                                  {"slot": "A2", "size_mb": 0}]},
           "bios": {"vendor": "Dell Inc.", "version": "2.19.0", "date": "2024-03-07T00:00"}, "board": {"maker": "To be filled by O.E.M.", "product": ""},
           "extra": "dropped"}
    c = A.clean_hardware(raw)
    assert c["cpu"] == [{"name": "Intel(R) Xeon(R)", "cores": 8, "threads": 16, "mhz": 0, "socket": "CPU1"}]
    assert c["memory"]["slots"] == 24 and len(c["memory"]["modules"]) == 1 and len(c["memory"]["modules"][0]["part"]) == 40
    assert c["bios"] == {"vendor": "Dell Inc.", "version": "2.19.0", "date": ""} and "board" not in c and "extra" not in c and "disks" not in c
    assert A.clean_hardware("nonsense") is None
    # A single module sent as an object (PowerShell's ConvertTo-Json can do that) is still a list of one
    assert len(A.clean_hardware({"memory": {"modules": {"slot": "DIMM1", "size_mb": 8192}}})["memory"]["modules"]) == 1


def test_server_stores_asks_and_shows(tmp_path, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    import main
    from test_wordpress import monitor
    monkeypatch.setattr(main, "SOFTWARE_DIR", tmp_path / "software")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    agent = {"id": "a1", "hostname": "SRV01"}
    m._store_hardware(agent, {"cpu": [{"name": "Xeon", "cores": 8, "threads": 16}], "memory": {"modules": [{"slot": "A1", "size_mb": 32768}]}}, "h1", time.time())
    m._hw.clear()
    assert m.hardware("a1")["hash"] == "h1" and m.hardware("a1")["hw"]["cpu"][0]["cores"] == 8         # read back from disk
    assert "a1" not in m.want_hw


@pytest.mark.skipif(not PWSH, reason="needs PowerShell")
def test_windows_agent_reads_specs(tmp_path):
    src = AGENT.read_text(encoding="utf-8")
    fn = "".join(re.search(r"(function %s.*?\n}\n)" % f, src, re.S).group(1) for f in ("ConvertTo-UtcString", "Get-HardwareText", "Get-HardwareSpecs"))
    script = r"""
$global:Calls = 0
$global:Boot = [datetime]'2026-12-08T11:46:00'; $global:Mem = 16384 * 1024
function Get-CimInstance { param([string]$ClassName, $ErrorAction)
    if ($ClassName -eq 'Win32_OperatingSystem') { return [pscustomobject]@{ LastBootUpTime = $global:Boot; TotalVisibleMemorySize = $global:Mem } }
    $global:Calls++
    switch ($ClassName) {
        'Win32_Processor' { @([pscustomobject]@{ Name = 'Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz  '; NumberOfCores = 8; NumberOfLogicalProcessors = 16; MaxClockSpeed = 2095; SocketDesignation = 'CPU1' },
                              [pscustomobject]@{ Name = 'Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz'; NumberOfCores = 8; NumberOfLogicalProcessors = 16; MaxClockSpeed = 2095; SocketDesignation = 'CPU2' }) }
        'Win32_PhysicalMemory' { @([pscustomobject]@{ DeviceLocator = 'A1'; Capacity = [uint64]34359738368; SMBIOSMemoryType = 26; MemoryType = 0; ConfiguredClockSpeed = 2400; Speed = 2666; Manufacturer = '00AD00B300AD'; PartNumber = 'HMA84GR7AFR4N-VK   ' },
                                   [pscustomobject]@{ DeviceLocator = 'B1'; Capacity = [uint64]34359738368; SMBIOSMemoryType = 0; MemoryType = 24; ConfiguredClockSpeed = 0; Speed = 1600; Manufacturer = 'Not Specified'; PartNumber = '' }) }
        'Win32_PhysicalMemoryArray' { [pscustomobject]@{ Use = 3; MemoryDevices = 24; MaxCapacityEx = [uint64]805306368; MaxCapacity = 0 } }
        'Win32_BIOS' { [pscustomobject]@{ Manufacturer = 'Dell Inc.'; SMBIOSBIOSVersion = '2.19.0'; ReleaseDate = [datetime]'2024-03-07' } }
        'Win32_BaseBoard' { [pscustomobject]@{ Manufacturer = 'Dell Inc.'; Product = '0X3D66' } }
    }
}
""" + fn + r"""
$State = @{}
$a = Get-HardwareSpecs $State
$n = $global:Calls
$b = Get-HardwareSpecs $State
$again = $global:Calls
$global:Mem = 32768 * 1024; $null = Get-HardwareSpecs $State; $soon = $global:Calls          # within the hour: not yet
$State.hw_at = [int64]$State.hw_at - 3700; $null = Get-HardwareSpecs $State; $memMoved = $global:Calls
$global:Boot = [datetime]'2026-12-09T07:00:00'; $null = Get-HardwareSpecs $State; $rebooted = $global:Calls
@{ a = $a; b = $b; calls = $n; again = $again; soon = $soon; mem = $memMoved; boot = $rebooted } | ConvertTo-Json -Depth 6 -Compress
"""
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=90)
    assert p.returncode == 0, p.stderr
    j = json.loads(p.stdout.strip().splitlines()[-1])
    a = j["a"]
    assert len(a["cpu"]) == 2 and a["cpu"][0] == {"name": "Intel(R) Xeon(R) Silver 4110 CPU @ 2.10GHz", "cores": 8, "threads": 16, "mhz": 2095, "socket": "CPU1"}
    m = a["memory"]
    assert m["slots"] == 24 and m["max_mb"] == 768 * 1024
    assert m["modules"][0] == {"slot": "A1", "size_mb": 32768, "type": "DDR4", "speed": 2400, "maker": "00AD00B300AD", "part": "HMA84GR7AFR4N-VK"}
    assert m["modules"][1]["type"] == "DDR3" and m["modules"][1]["speed"] == 1600 and m["modules"][1]["maker"] == ""
    assert a["bios"] == {"vendor": "Dell Inc.", "version": "2.19.0", "date": "2024-03-07"} and a["board"]["product"] == "0X3D66"
    assert j["again"] == j["calls"] and j["b"]["memory"]["slots"] == 24                    # the day's result reused
    assert j["soon"] == j["again"]                       # memory moved, but read within the hour: kept for now
    assert j["mem"] > j["soon"]                          # a VM given more memory: read again (1.0.79)
    assert j["boot"] > j["mem"]                          # and after a restart
    c = A.clean_hardware(j["b"])
    assert len(c["memory"]["modules"]) == 2 and c["cpu"][1]["socket"] == "CPU2"
