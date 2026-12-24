"""The pfSense / OPNsense / FreeBSD agent (owner's request, 23 Nov), run under sh with FreeBSD's and pfSense's
commands stood in, shaped like the owner's test output (a Hyper-V VM, one gateway, IPsec mobile clients).
Names and addresses are made up.

Run from the repository root:  python3 -m pytest tests/test_freebsd_agent.py
"""
import json
import os
import shutil
import stat
import subprocess
import sys
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as A  # noqa: E402

AGENT = ROOT / "rollcall" / "app" / "agent" / "rollcall-agent-freebsd.sh"

SYSCTL = {
    "hw.model": "Intel(R) Xeon(R) CPU E5-2650 v2 @ 2.60GHz", "kern.vm_guest": "hv",
    "kern.boottime": "{ sec = 1764000000, usec = 123 } Mon Nov 24 16:00:00 2025", "hw.pagesize": "4096",
    "hw.physmem": str(4 * 1024 ** 3), "vm.stats.vm.v_free_count": "500000", "vm.stats.vm.v_inactive_count": "100000",
    "vm.stats.vm.v_cache_count": "0", "vm.loadavg": "{ 0.12 0.20 0.25 }", "hw.ncpu": "2",
}
IFCONFIG = {
    "hn0": "hn0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tether 00:15:5d:00:00:01\n\tinet 203.0.113.2 netmask 0xffffff00 broadcast 203.0.113.255\n\tmedia: Ethernet autoselect (10Gbase-T <full-duplex>)\n\tstatus: active",
    "hn1": "hn1: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500\n\tether 00:15:5d:00:00:02\n\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255\n\tinet 192.168.1.254 netmask 0xffffffff vhid 1\n\tcarp: MASTER vhid 1 advbase 1 advskew 0\n\tmedia: Ethernet autoselect (1000baseT <full-duplex>)\n\tstatus: active",
    "hn2": "hn2: flags=8802<BROADCAST,SIMPLEX,MULTICAST> metric 0 mtu 1500\n\tether 00:15:5d:00:00:03\n\tmedia: Ethernet autoselect\n\tstatus: no carrier",
    "lo0": "lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> metric 0 mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000",
}
NETSTAT = """Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll
hn0    1500 <Link#1>      00:15:5d:00:00:01  1000000     3     1 1500000000   900000     0  800000000     0
hn0       - 203.0.113.0/2 203.0.113.2         500000     -     -  700000000   400000     -  300000000     -
hn1    1500 <Link#2>      00:15:5d:00:00:02  2000000     0     0 2500000000  2100000     2 2600000000     0
hn2    1500 <Link#3>      00:15:5d:00:00:03        0     0     0          0        0     0          0     0
lo0   16384 <Link#4>      lo0                    10     0     0       1000       10     0       1000     0
"""


def make_env(tmp_path, *, gw_status="online", sas=""):
    b, root = tmp_path / "bin", tmp_path / "root"
    b.mkdir()
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "platform").write_text("pfSense\n")
    (root / "etc" / "version").write_text("2.9.0-RELEASE\n")
    data = {"sysctl": SYSCTL, "ifconfig": IFCONFIG, "netstat": NETSTAT, "gw": gw_status, "sas": sas}
    (tmp_path / "data.json").write_text(json.dumps(data))
    py = sys.executable
    tools = {
        # kern.cp_time goes up between the two reads: 50 busy of 200 ticks = 25%
        "sysctl": f"""import json, sys, os
d = json.load(open({str(tmp_path / 'data.json')!r}))["sysctl"]
args = [a for a in sys.argv[1:] if a != "-n"]
if args == ["-a"]:
    print("dev.cpu.0.freq: 2600"); sys.exit(0)   # a VM: no temperature sensors
if args == ["kern.cp_time"]:
    f = {str(tmp_path / 'cp')!r}; n = int(open(f).read()) if os.path.exists(f) else 0; open(f, "w").write(str(n + 1))
    print("100 0 50 0 850" if n % 2 == 0 else "130 0 70 0 1000"); sys.exit(0)
if args[0] in d: print(d[args[0]]); sys.exit(0)
sys.exit(1)""",
        "ifconfig": f"""import json, sys
d = json.load(open({str(tmp_path / 'data.json')!r}))["ifconfig"]
a = sys.argv[1:]
if a == ["-l"]: print(" ".join(d)); sys.exit(0)
if a == ["-a", "inet"] or not a:
    print("\\n".join(d.values())); sys.exit(0)
if a[0] in d: print(d[a[0]]); sys.exit(0)
sys.exit(1)""",
        "netstat": f"import json; print(json.load(open({str(tmp_path / 'data.json')!r}))['netstat'], end='')",
        "hostname": 'import sys; print("fw01" if "-s" in sys.argv else "fw01.example.local")',
        "freebsd-version": 'print("16.0-RELEASE")',
        "df": 'print("Filesystem 1024-blocks Used Avail Capacity Mounted on\\n/dev/da0p3 20000000 4000000 16000000 20% /")',
        "pfctl": 'import sys; print("State Table                          Total             Rate\\n  current entries                     1234" if sys.argv[1] == "-si" else "states        hard limit   400000\\nsrc-nodes     hard limit   400000")',
        # pfSense's PHP: interface descriptions, and gateway status
        "php": f"""import json, sys
code = sys.argv[-1]
if "get_configured_interface_with_descr" in code: print("hn0|WAN\\nhn1|LAN")
elif "return_gateways_status" in code:
    s = json.load(open({str(tmp_path / 'data.json')!r}))["gw"]
    print("GW_ONE|198.51.100.1|4.2ms|0.3ms|" + ("100.0%" if s == "down" else "0.0%") + "|" + s + "|none")""",
        "swanctl": f"""import json, sys
if "--list-conns" in sys.argv: print("con-mobile: IKEv2, no reauthentication, rekeying every 14400s\\n  local:  %any\\n  remote: %any\\ncon1: IKEv2, reauthentication every 10800s\\n  local:  203.0.113.2\\n  remote: 198.51.100.9")
else: print(json.load(open({str(tmp_path / 'data.json')!r}))["sas"], end="")""",
        "pfSense-upgrade": 'print(">>> Updating repositories metadata...\\nYour system is up to date")',
        "date": """import subprocess, sys
a = sys.argv[1:]
if "-r" in a:   # BSD date -r SECONDS: GNU date wants -d @SECONDS
    i = a.index("-r"); a[i:i + 2] = ["-d", "@" + a[i + 1]]
sys.exit(subprocess.call(["/bin/date"] + a))""",
    }
    for name, body in tools.items():
        p = b / name
        p.write_text(f"#!{py}\n{body}\n")
        p.chmod(p.stat().st_mode | stat.S_IEXEC)
    env = {**os.environ, "PATH": f"{b}:{os.environ['PATH']}", "RC_ROOT": str(root), "RC_DIR": str(tmp_path / "etc-rollcall"),
           "RC_LOG": str(tmp_path / "agent.log"), "RC_RUN": str(tmp_path), "RC_CROND": str(tmp_path / "cron.d"), "TMPDIR": str(tmp_path)}
    return env


def report(tmp_path, **kw):
    env = make_env(tmp_path, **kw)
    p = subprocess.run(["sh", str(AGENT), "--report"], capture_output=True, text=True, env=env, timeout=60)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_report_from_pfsense(tmp_path):
    r = report(tmp_path)
    assert r["agent_kind"] == "sh" and r["platform"] == "freebsd" and r["roles"] == ["Firewall (pfSense)"]
    assert r["os"] == "pfSense 2.9.0-RELEASE (FreeBSD 16.0-RELEASE)" and r["os_id"] == "pfsense" and r["virtual"] is True
    assert r["hostname"] == "fw01" and r["cpu_pct"] == 25.0 and r["cpu_cores"] == 2 and r["load"] == [0.12, 0.2, 0.25]
    assert r["mem_total_mb"] == 4096 and r["mem_free_mb"] == 2343      # (500000 + 100000) pages of 4 KB
    assert r["boot_time"] == "2025-11-24T16:00:00Z" and r["uptime_s"] > 0
    assert set(r["ips"]) == {"203.0.113.2", "192.168.1.1", "192.168.1.254"}
    assert r["disks"] == [{"name": "/", "label": "/dev/da0p3", "size_gb": 19.073, "free_gb": 15.259}]
    nics = {n["name"]: n for n in r["checks"]["nics"]["adapters"]}
    assert set(nics) == {"hn0", "hn1", "hn2"}                            # not the loopback
    assert nics["hn0"]["desc"] == "WAN" and nics["hn0"]["speed_mbps"] == 10000 and nics["hn0"]["rx_errors"] == 3 and nics["hn0"]["rx_bytes"] == 1500000000
    assert nics["hn1"]["speed_mbps"] == 1000 and nics["hn1"]["tx_errors"] == 2 and nics["hn2"]["status"] == "disabled"
    fw = r["checks"]["firewall"]
    assert fw["product"] == "pfSense" and fw["version"] == "2.9.0-RELEASE"
    assert fw["gateways"] == [{"name": "GW_ONE", "monitor": "198.51.100.1", "delay_ms": 4.2, "stddev_ms": 0.3, "loss_pct": 0.0, "status": "online", "substatus": "none"}]
    assert fw["carp"] == [{"interface": "hn1", "state": "MASTER", "vhid": 1}]
    assert fw["ipsec"] == {"configured": 2, "mobile": 1, "up": 0, "down": ["con1"]}   # mobile clients aren't expected up
    assert fw["states"] == {"current": 1234, "limit": 400000}
    assert fw["update"]["available"] is False and fw["update"]["checked"].endswith("Z")
    assert r["checks"]["temps"] == {"sensors": [], "virtual": True}

    out = A.evaluate(A.normalize_report(r), {}, 1764200000.0, {})
    c = {x["key"]: x for x in out["checks"]}
    assert c["firewall"]["level"] == A.WARN and c["firewall"]["detail"] == "IPsec down: con1"


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_gateway_down_is_red_and_tunnel_up_counts(tmp_path):
    r = report(tmp_path, gw_status="down", sas="con1: #3, ESTABLISHED, IKEv2, 1234abcd_i 5678ef01_r*\n  local  '203.0.113.2' @ 203.0.113.2[500]\n")
    fw = r["checks"]["firewall"]
    assert fw["ipsec"]["up"] == 1 and fw["ipsec"]["down"] == []
    c = A.firewall_check(A.clean_firewall(fw))
    assert c["level"] == A.CRIT and c["confirm"] and "gateway GW_ONE down (100% loss)" in c["detail"]
    ok = A.firewall_check(A.clean_firewall({**fw, "gateways": [dict(fw["gateways"][0], status="online", loss_pct=0)]}))
    assert ok["level"] == A.OK and ok["detail"] == "1 gateway online; 1 IPsec up; CARP master"


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_install_adds_a_cron_d_job_and_uninstall_removes_it(tmp_path):
    env = make_env(tmp_path)
    env["RC_DIR"] = str(tmp_path / "rc")
    p = subprocess.run(["sh", str(AGENT), "--install"], capture_output=True, text=True, env={**env, "PATH": env["PATH"]}, timeout=60)
    cron = (tmp_path / "cron.d" / "rollcall").read_text()
    assert "*/5\t*\t*\t*\t*\troot\t/bin/sh " + str(tmp_path / "rc") + "/agent.sh" in cron
    assert oct((tmp_path / "rc").stat().st_mode & 0o777) == "0o700" and (tmp_path / "rc" / "agent.sh").exists()
    subprocess.run(["sh", str(tmp_path / "rc" / "agent.sh"), "--uninstall"], capture_output=True, text=True, env=env, timeout=60)
    assert not (tmp_path / "cron.d" / "rollcall").exists() and not (tmp_path / "rc").exists()


def test_download_builds_in_the_address_and_key(tmp_path, monkeypatch):
    import main
    body = main.build_agent_script("freebsd", "http://192.168.1.5:8099", "k" * 40, False).decode()
    assert 'SERVER="http://192.168.1.5:8099"' in body and 'ENROL_KEY="' + "k" * 40 + '"' in body
    assert body.startswith("#!/bin/sh") and "AGENT_VERSION=" in body and "\r" not in body


def _addon(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_update_signing_e2e import HAVE_ADDON_DEPS, Addon
    if not HAVE_ADDON_DEPS:
        pytest.skip("needs the add-on's packages (aiohttp, cryptography)")
    return Addon(tmp_path / "addon", https=True)


def _downloaded(tmp_path, addon, change=lambda t: t):
    from test_update_signing_e2e import UI, call
    st, body = call(f"{addon.ui}/api/agents/script?os=freebsd&server={addon.agent_url}", headers=UI)
    assert st == 200
    d = tmp_path / "etc-rollcall"
    d.mkdir(exist_ok=True)
    (d / "agent.sh").write_text(change(body.decode()))
    return d / "agent.sh"


@pytest.mark.skipif(not (shutil.which("sh") and shutil.which("openssl") and shutil.which("curl")), reason="needs sh, openssl and curl")
def test_firewall_agent_updates_itself_and_stays_on_https(tmp_path):
    """1.133: firewall agent 1.0.2 checks Rollcall's own signature with openssl. It takes an update only when Rollcall
    signed it, moves to Rollcall's HTTPS and stays there, and goes back to plain HTTP only on a signed answer."""
    env = make_env(tmp_path)
    addon = _addon(tmp_path).start()
    run = lambda s: subprocess.run(["sh", str(s)], capture_output=True, text=True, env=env, timeout=60)   # noqa: E731
    log = lambda: (tmp_path / "agent.log").read_text() if (tmp_path / "agent.log").exists() else ""      # noqa: E731
    try:
        ver = re.search(r'^AGENT_VERSION="([^"]+)"', AGENT.read_text(), re.M).group(1)
        script = _downloaded(tmp_path, addon, lambda t: t.replace(f'AGENT_VERSION="{ver}"', 'AGENT_VERSION="1.0.1"', 1))
        assert "RC_KEY='-----BEGIN PUBLIC KEY-----" in script.read_text()
        run(script)
        addon.approve_all()
        addon.api("/api/agents/auto-update", {"os": "freebsd", "enabled": True}, "POST")
        run(script)
        assert f"Updated to agent {ver} (signed by Rollcall)" in log(), log()[-2000:]
        assert f'AGENT_VERSION="{ver}"' in script.read_text()
        for _ in range(2):
            run(script)
        assert addon.agent()["version"] == ver
        assert addon.agent()["sent_to"] == f"https://127.0.0.1:{addon.https_port}", log()[-2000:]   # moved to HTTPS
        assert (tmp_path / "etc-rollcall" / "tls_used").exists()

        # An update someone changed on the way: openssl refuses it, nothing is replaced
        bad = tmp_path / "etc-rollcall" / "fake.sh"
        bad.write_text("#!/bin/sh\necho changed\n")
        assert subprocess.run(["sh", "-c", f'. /dev/null; RC_KEY="$(sed -n "/^RC_KEY=/,/END PUBLIC KEY/p" {script} | sed "1s/^RC_KEY=.//;\\$s/.$//")"; '
                               f'printf "%s\\n" "$RC_KEY" > {tmp_path}/k.pem; printf AAAA | openssl base64 -d -A > {tmp_path}/s.bin; '
                               f'openssl dgst -sha256 -verify {tmp_path}/k.pem -signature {tmp_path}/s.bin {bad}'], capture_output=True).returncode != 0

        # Rollcall's HTTPS turned off: back to plain HTTP on Rollcall's signed word, not before
        addon.api("/api/agents/tls", {"https": False}, "POST")
        before = addon.agent()["last_report"]
        run(script)
        assert "says, signed, that its HTTPS is off" in log(), log()[-2000:]
        assert addon.agent()["last_report"] > before and addon.agent()["sent_to"] == addon.agent_url
    finally:
        addon.stop()


@pytest.mark.parametrize("said,want", [
    ("2.9.2 version of pfSense is available", '"available":true,"version":"2.9.2"'),
    (">>> Updating repositories metadata... done.\nVersion 2.9.2 is available", '"available":true,"version":"2.9.2"'),
    ("Your system is up to date", '"available":false'),
    ("Something new", '"available":null'),
])
def test_pfsense_update_check_wordings(tmp_path, said, want):
    """Owner, 24 Dec: pfSense 2.9.0 showed no update on Rollcall while its own page said 2.9.2 was available:
    pfSense-upgrade -c words it "2.9.2 version of pfSense is available", which the agent didn't read."""
    src = AGENT.read_text()
    fn = src[src.index("updates() {"):src.index("build_report() {")]
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    (bin_ / "pfSense-upgrade").write_text("#!/bin/sh\nprintf '%s\\n' \"$SAID\"\n")
    (bin_ / "pfSense-upgrade").chmod(0o755)
    script = ('PRODUCT=pfSense; DIR="%s"; UPDCHECK="$DIR/update_check"\n'
              'have() { command -v "$1" >/dev/null 2>&1; }\nlog() { :; }\nproduct_version() { echo 2.9.0-RELEASE; }\n'
              'js() { printf \'"%%s"\' "$1"; }\n%s\nupdates\n') % (tmp_path / "d", fn)
    p = subprocess.run(["sh", "-c", script], env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "SAID": said},
                       capture_output=True, text=True, timeout=30)
    assert want in p.stdout, p.stdout + p.stderr


def test_a_waiting_firewall_update_is_amber_and_can_be_ignored():
    """Owner, 24 Dec: pfSense showed 2.9.2 available but the device stayed green, unlike Windows and Linux updates."""
    import sys
    sys.path.insert(0, str(ROOT / "rollcall" / "app"))
    import agents as A
    fw = {"product": "pfSense", "version": "2.9.0-RELEASE", "update": {"available": True, "version": "2.9.2"}}
    c = A.firewall_update_check(fw)
    assert c["key"] == "updates" and c["level"] == A.WARN and c["detail"] == "pfSense 2.9.2 is available (this firewall has 2.9.0-RELEASE)"
    assert A.firewall_update_check(fw, A.Ignore(["update:pfSense"]))["level"] == A.OK
    assert A.firewall_update_check({**fw, "update": {"available": False}})["level"] == A.OK
    assert A.firewall_update_check({**fw, "update": {"available": None}}) is None
    assert 'ignBtn("update", fw.product || "Firewall"' in (ROOT / "rollcall" / "app" / "web" / "index.html").read_text()


def _run_updates(tmp_path, said, installed):
    src = AGENT.read_text()
    fn = src[src.index("updates() {"):src.index("build_report() {")]
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    (bin_ / "pfSense-upgrade").write_text("#!/bin/sh\nprintf '%s\\n' \"$SAID\"\n")
    (bin_ / "pfSense-upgrade").chmod(0o755)
    script = ('PRODUCT=pfSense; DIR="%s"; UPDCHECK="$DIR/update_check"\n'
              'have() { command -v "$1" >/dev/null 2>&1; }\nlog() { :; }\nproduct_version() { echo "$INSTALLED"; }\n'
              'js() { printf \'"%%s"\' "$1"; }\n%s\nupdates\n') % (tmp_path / "d", fn)
    return subprocess.run(["sh", "-c", script], env={**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "SAID": said,
                          "INSTALLED": installed}, capture_output=True, text=True, timeout=30).stdout


def test_an_upgrade_rechecks_straight_away(tmp_path):
    """Owner, 24 Dec: upgraded pfSense to 2.9.2, Rollcall still said "2.9.2 available" (the day's check was older)."""
    assert '"available":true' in _run_updates(tmp_path, "2.9.2 version of pfSense is available", "2.9.0-RELEASE")
    # same version, an hour later: the saved answer stands (no new check)
    assert '"available":true' in _run_updates(tmp_path, "Your system is up to date", "2.9.0-RELEASE")
    # upgraded: checked again at once
    assert '"available":false' in _run_updates(tmp_path, "Your system is up to date", "2.9.2-RELEASE")


def test_rollcall_ignores_an_update_to_the_version_already_installed():
    up = {"available": True, "version": "2.9.2"}
    assert A.clean_firewall({"product": "pfSense", "version": "2.9.2-RELEASE", "update": up})["update"]["available"] is False
    assert A.clean_firewall({"product": "pfSense", "version": "2.9.0-RELEASE", "update": up})["update"]["available"] is True
    assert A.clean_firewall({"product": "OPNsense", "version": "25.7.1", "update": {"available": True, "version": "25.7"}})["update"]["available"] is False
