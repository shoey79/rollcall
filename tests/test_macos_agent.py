"""The macOS agent (owner, 24 Dec: "I do actually have one Mac (an iMac from 2015)"), run under sh with macOS's
commands stood in, shaped like Monterey on a 2015 iMac. GitHub CI also runs it on a real Mac (tests.yml, macOS job).
Names, addresses and serial numbers are made up.

Run from the repository root:  python3 -m pytest tests/test_macos_agent.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as A  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "rollcall-agent-macos.sh"

SYSCTL = {"hw.model": "iMac16,2", "kern.hv_vmm_present": "0", "kern.boottime": "{ sec = 1764000000, usec = 123 } Mon Nov 24 16:00:00 2025",
          "hw.memsize": str(16 * 1024 ** 3), "vm.loadavg": "{ 1.50 1.20 1.00 }", "hw.ncpu": "4"}
IFCONFIG = {
    "lo0": "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000",
    "en0": "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether a4:5e:60:00:00:01\n\tinet6 fe80::1c2b:3d4e:5f60:7182%en0 prefixlen 64 secured scopeid 0x4\n\tinet 192.168.1.40 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet6 2001:db8:10::40 prefixlen 64 autoconf secured\n\tinet6 2001:db8:10::9f3a prefixlen 64 autoconf temporary\n\tmedia: autoselect (1000baseT <full-duplex,flow-control,energy-efficient-ethernet>)\n\tstatus: active",
    "en1": "en1: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\tether a4:5e:60:00:00:02\n\tmedia: autoselect\n\tstatus: inactive",
    "awdl0": "awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1484\n\tether 3a:00:00:00:00:03\n\tstatus: active",
    "utun0": "utun0: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380",
}
NETSTAT = """Name       Mtu   Network       Address            Ipkts Ierrs     Ibytes    Opkts Oerrs     Obytes  Coll
lo0        16384 <Link#1>                         10000     0    1000000    10000     0    1000000     0
en0        1500  <Link#4>    a4:5e:60:00:00:01  3000000     2 4000000000  2000000     1  500000000     0
en0        1500  192.168.1     192.168.1.40     3000000     - 4000000000  2000000     -  500000000     -
en1        1500  <Link#5>    a4:5e:60:00:00:02        0     0          0        0     0          0     0
"""
DF = """Filesystem     1024-blocks      Used Available Capacity  Mounted on
/dev/disk1s5s1   488245288  15000000 300000000     5%    /
/dev/disk1s4     488245288   2097152 300000000     1%    /System/Volumes/VM
/dev/disk1s2     488245288    300000 300000000     1%    /System/Volumes/Preboot
/dev/disk1s1     488245288 170000000 300000000    37%    /System/Volumes/Data
/dev/disk2s1     976562500 500000000 476562500    52%    /Volumes/Backup Disk
"""
HISTORY = {"history": [{"date": "2026-11-02T09:00:00Z", "displayName": "Safari", "processName": "softwareupdated"},
                       {"date": "2026-12-10T21:15:00Z", "displayName": "macOS Monterey 12.7.6", "processName": "softwareupdated"},
                       {"date": "2026-12-20T10:00:00Z", "displayName": "Some App", "processName": "appstoreagent"}]}


def make_env(tmp_path, *, updates="No new software available.\n", security=None):
    b, root = tmp_path / "bin", tmp_path / "root"
    b.mkdir()
    (root / "System" / "Volumes" / "Data").mkdir(parents=True)
    (root / "Library" / "Receipts").mkdir(parents=True)
    (root / "Library" / "Receipts" / "InstallHistory.plist").write_text("plist")
    sec = {"fdesetup": "FileVault is On.", "socketfilterfw": "Firewall is enabled. (State = 1)", "spctl": "assessments enabled",
           "csrutil": "System Integrity Protection status: enabled.", **(security or {})}
    data = {"sysctl": SYSCTL, "ifconfig": IFCONFIG, "netstat": NETSTAT, "df": DF, "updates": updates, "sec": sec}
    (tmp_path / "data.json").write_text(json.dumps(data))
    d = f"json.load(open({str(tmp_path / 'data.json')!r}))"
    tools = {
        "sysctl": f"""import json, sys
s = {d}["sysctl"]; a = [x for x in sys.argv[1:] if x != "-n"]
if a and a[0] in s: print(s[a[0]]); sys.exit(0)
sys.exit(1)""",
        "ifconfig": f"""import json, sys
s = {d}["ifconfig"]; a = sys.argv[1:]
if a == ["-l"]: print(" ".join(s)); sys.exit(0)
if a in (["-a", "inet"], ["-a"]): print("\\n".join(s.values())); sys.exit(0)
if a and a[0] in s: print(s[a[0]]); sys.exit(0)
sys.exit(1)""",
        "netstat": f"import json; print({d}['netstat'], end='')",
        "df": f"import json; print({d}['df'], end='')",
        "sw_vers": 'import sys; print({"-productVersion": "12.7.6", "-buildVersion": "21H1320"}.get(sys.argv[1], "macOS"))',
        "scutil": 'print("iMac01")',
        "hostname": 'import sys; print("iMac01" if "-s" in sys.argv else "imac01.example.local")',
        "ioreg": 'print(\'    | |   "IOPlatformSerialNumber" = "C02XX0000000"\')',
        "vm_stat": 'print("Mach Virtual Memory Statistics: (page size of 4096 bytes)\\nPages free:                               100000.\\nPages active:                            900000.\\nPages inactive:                          400000.\\nPages speculative:                        12144.\\nPages wired down:                        500000.")',
        "top": 'print("Processes: 400 total\\nCPU usage: 10.0% user, 5.0% sys, 85.0% idle\\nProcesses: 400 total\\nCPU usage: 12.5% user, 7.5% sys, 80.0% idle")',
        "networksetup": 'print("Hardware Port: Ethernet\\nDevice: en0\\nEthernet Address: a4:5e:60:00:00:01\\n\\nHardware Port: Wi-Fi\\nDevice: en1\\nEthernet Address: a4:5e:60:00:00:02")',
        "softwareupdate": f"import json; print({d}['updates'], end='')",
        "plutil": f"import json; print(json.dumps({HISTORY!r}))",
        "fdesetup": f"import json; print({d}['sec']['fdesetup'])",
        "socketfilterfw": f"import json; print({d}['sec']['socketfilterfw'])",
        "spctl": f"import json; print({d}['sec']['spctl'])",
        "csrutil": f"import json; print({d}['sec']['csrutil'])",
        "date": """import subprocess, sys
a = sys.argv[1:]
if "-r" in a:   # BSD date -r SECONDS: GNU date wants -d @SECONDS
    i = a.index("-r"); a[i:i + 2] = ["-d", "@" + a[i + 1]]
sys.exit(subprocess.call(["/bin/date"] + a))""",
    }
    for name, body in tools.items():
        p = b / name
        p.write_text(f"#!{sys.executable}\n{body}\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    # socketfilterfw lives in /usr/libexec/ApplicationFirewall: the agent calls it by that path
    fw = root / "usr" / "libexec" / "ApplicationFirewall"
    fw.mkdir(parents=True)
    shutil.copy(b / "socketfilterfw", fw / "socketfilterfw")
    return {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "RC_ROOT": str(root), "RC_DIR": str(tmp_path / "rollcall"),
            "RC_LOG": str(tmp_path / "agent.log"), "RC_RUN": str(tmp_path), "RC_PLIST": str(tmp_path / "agent.plist"), "TMPDIR": str(tmp_path)}


def report(tmp_path, **kw):
    env = make_env(tmp_path, **kw)
    p = subprocess.run(["sh", str(AGENT), "--report"], capture_output=True, text=True, env=env, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_report_from_a_mac(tmp_path):
    r = report(tmp_path)
    assert r["agent_kind"] == "sh" and r["platform"] == "macos" and r["os_family"] == "linux" and r["roles"] == ["Mac"]
    assert r["os"] == "macOS 12.7.6 (21H1320)" and r["os_id"] == "macos" and r["os_version_id"] == "12.7.6"
    assert r["hostname"] == "iMac01" and r["hw_model"] == "iMac16,2" and r["hw_vendor"] == "Apple" and r["serial"] == "C02XX0000000"
    assert r["virtual"] is False and r["workstation"] is True
    assert r["cpu_pct"] == 20.0 and r["cpu_cores"] == 4 and r["load"] == [1.5, 1.2, 1.0]           # top's second sample
    assert r["mem_total_mb"] == 16384 and r["mem_free_mb"] == 2000      # (100000 + 400000 + 12144) pages of 4 KB
    assert r["boot_time"] == "2025-11-24T16:00:00Z" and r["ips"] == ["192.168.1.40", "2001:db8:10::40"]
    assert [d["name"] for d in r["disks"]] == ["Macintosh HD", "Backup Disk"]                  # not / or the system volumes
    assert r["disks"][0]["free_gb"] == 286.102
    assert r["updates_pending"] == 0 and r["security_updates"] == 0 and r["last_patch"] == "2026-12-10T21:15:00Z"
    nics = {n["name"]: n for n in r["checks"]["nics"]["adapters"]}
    assert set(nics) == {"en0", "en1"}                                   # not loopback, AirDrop or VPN tunnels
    assert nics["en0"]["ips"] == ["192.168.1.40", "2001:db8:10::40"]   # IPv6 too, not link-local or temporary
    assert nics["en0"]["desc"] == "Ethernet" and nics["en0"]["speed_mbps"] == 1000 and nics["en0"]["rx_errors"] == 2
    assert nics["en0"]["rx_bytes"] == 4000000000 and nics["en0"]["tx_errors"] == 1 and nics["en1"]["status"] == "down"
    assert r["checks"]["macsec"] == {"filevault": True, "firewall": True, "gatekeeper": True, "sip": True}
    out = A.evaluate(A.normalize_report(r), {}, 1798160000.0, {})
    c = {x["key"]: x for x in out["checks"]}
    assert c["macsec"]["level"] == A.OK and "FileVault" in c["macsec"]["detail"]
    assert c["updates"]["level"] == A.OK and "up to date" in c["updates"]["detail"]


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_updates_waiting_and_security_off(tmp_path):
    upd = ("Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n"
           "* Label: macOS Monterey 12.7.7-21H1400\n\tTitle: macOS Monterey 12.7.7, Version: 12.7.7, Size: 1000000K, Recommended: YES, Action: restart,\n"
           "* Label: Safari18.6MontereyAuto-18.6\n\tTitle: Safari, Version: 18.6, Size: 100000K, Recommended: YES,\n")
    r = report(tmp_path, updates=upd, security={"fdesetup": "FileVault is Off.", "socketfilterfw": "Firewall is disabled. (State = 0)"})
    assert r["updates_pending"] == 2 and r["security_updates"] == 2
    assert r["checks"]["macsec"] == {"filevault": False, "firewall": False, "gatekeeper": True, "sip": True}
    out = A.evaluate(A.normalize_report(r), {}, 1798160000.0, {})
    c = {x["key"]: x for x in out["checks"]}
    assert c["macsec"]["level"] == A.WARN and c["macsec"]["detail"] == "FileVault, Firewall are off"
    assert c["updates"]["level"] == A.WARN and "2 security update(s) waiting" in c["updates"]["detail"]   # nothing for 14 days


def test_server_knows_the_mac_agent():
    import main
    assert main.agent_os_key({"agent_kind": "sh", "os": "macOS 12.7.6 (21H1320)"}) == "macos"
    assert main.agent_os_key({"agent_kind": "sh", "os": "pfSense 2.9.2-RELEASE"}) == "freebsd"
    assert main._sh_script_version(main.MAC_AGENT_SCRIPT) == "1.2.0"
    body = main.build_agent_script("macos", "http://192.168.1.10:8101", "k" * 32, False).decode()
    assert 'SERVER="http://192.168.1.10:8101"' in body and "__PM_RC_KEY__" not in body or "RC_KEY='__PM_RC_KEY__'" in body
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert 'osTab("macos", "macOS")' in page and 'btn: "agDownloadMac"' in page and '"&os=macos"' in page


def test_agent_is_plain_sh_and_reads_like_the_others():
    s = AGENT.read_text()
    assert s.startswith("#!/bin/sh\n") and 'AGENT_VERSION="1.2.0"' in s
    assert "<key>StartInterval</key><integer>300</integer>" in s and "launchctl load -w" in s
    assert "openssl dgst -sha256 -verify" in s                # updates only when Rollcall signed them
    assert subprocess.run(["sh", "-n", str(AGENT)]).returncode == 0


def test_nothing_that_breaks_macos_bash_3_2():
    """A real Mac (CI, 25 Dec): macOS's /bin/sh is bash 3.2, which can't parse a case inside $( ), and misreads
    escaped quotes in nested $( ) (the disk sizes came out as awk errors)."""
    s = AGENT.read_text()
    assert "$(case" not in s and 'awk "BEGIN' not in s


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_no_update_in_the_install_history_is_not_a_failed_check(tmp_path):
    """(owner, 25 Dec, macOS 10.15.8: "update check failed") A history with no update from macOS's updater in it."""
    env = make_env(tmp_path)
    (Path(env["PATH"].split(":")[0]) / "plutil").write_text("#!" + sys.executable + "\nprint('{\"history\": []}')\n")
    p = subprocess.run(["sh", str(AGENT), "--report"], capture_output=True, text=True, env=env, timeout=60)
    r = json.loads(p.stdout)
    assert "update check failed" not in r["errors"] and "last_patch" not in r and r["updates_pending"] == 0
