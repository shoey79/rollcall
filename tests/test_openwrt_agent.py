"""The OpenWrt agent (rollcall-agent.sh): a shell script for routers too small for Python.

Local: runs it with BusyBox's shell and tools (as on OpenWrt) in a fake OpenWrt made under a temporary
folder, with stand-ins for ubus, jsonfilter, uci and logread, against a stand-in Rollcall. Checks the
report, and the whole ask-to-join / approved / report exchange. Needs busybox; skipped without it.

Real OpenWrt: with Docker and OPENWRT_IMAGE set (e.g. openwrt/rootfs:x86-64-23.05.5, as GitHub's tests
do), also runs it inside that image: its report must be valid JSON from OpenWrt's own BusyBox, it must
reach a stand-in Rollcall with uclient-fetch, and every jsonfilter expression it uses must give the same
answers from OpenWrt's real jsonfilter as from the stand-in.

Run from the repository root:  python3 -m pytest tests/test_openwrt_agent.py
"""
import base64
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

AGENT = Path(__file__).resolve().parents[1] / "rollcall" / "app" / "agent" / "rollcall-agent.sh"
SH_VER = __import__("re").search(r'^AGENT_VERSION="([0-9.]+)"', (__import__("pathlib").Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "rollcall-agent.sh").read_text(), __import__("re").M).group(1)
BUSYBOX = shutil.which("busybox")
IMAGE = os.environ.get("OPENWRT_IMAGE")
DOCKER = shutil.which("docker")

# What OpenWrt's ubus says about its interfaces and services (shapes from a real 23.05 router)
UBUS = {
    "wan": {"up": True, "pending": False, "available": True, "autostart": True, "uptime": 273600, "l3_device": "eth1", "proto": "dhcp",
            "device": "eth1", "ipv4-address": [{"address": "203.0.113.25", "mask": 24}], "ipv6-address": [],
            "route": [{"target": "0.0.0.0", "mask": 0, "nexthop": "203.0.113.1", "source": "203.0.113.25/32"}],
            "dns-server": ["203.0.113.53", "192.0.2.53"], "data": {}},
    "wan6": {"up": False, "pending": False, "available": True, "autostart": True, "proto": "dhcpv6", "device": "eth1",
             "ipv4-address": [], "ipv6-address": [], "route": [], "dns-server": [],
             "errors": [{"subsystem": "dhcpv6", "code": "NO_ADDRESS"}], "inactive": {"route": [{"target": "::", "mask": 0}]}},
    "lan": {"up": True, "autostart": True, "proto": "static", "l3_device": "br-lan",
            "ipv4-address": [{"address": "192.168.1.1", "mask": 24}], "route": []},
}
SERVICES = {"dnsmasq": True, "dropbear": True, "uhttpd": True, "rpcd": False}
# The jsonfilter expressions the agent uses, with the documents they're used on
EXPRESSIONS = [(i, e) for i in ("wan", "wan6") for e in (
    "@.proto", "@.autostart", "@.up", "@.uptime", "@.l3_device", '@["ipv4-address"][0].address', '@["ipv6-address"][0].address',
    "@.route[*].target", "@.inactive.route[*].target", '@.route[@.target="0.0.0.0"].nexthop', '@["dns-server"][*]', "@.errors[0].code")]

JSONFILTER = r'''#!/usr/bin/env python3
# Stand-in for OpenWrt's jsonfilter: the expressions the Rollcall agent uses
import json, re, sys
args = sys.argv[1:]; expr = args[args.index("-e") + 1]
data = json.load(open(args[args.index("-i") + 1]) if "-i" in args else sys.stdin)
toks = re.findall(r'\.\*|\.[A-Za-z_][\w-]*|\["[^"]+"\]|\[\d+\]|\[\*\]|\[@\.[\w-]+="[^"]*"\]', expr[1:])
cur = [data]
for t in toks:
    nxt = []
    for v in cur:
        if t in (".*", "[*]"):
            nxt += list(v.values()) if isinstance(v, dict) else list(v) if isinstance(v, list) else []
        elif t.startswith("[@"):
            k, want = re.match(r'\[@\.([\w-]+)="([^"]*)"\]', t).groups()
            nxt += [x for x in (v if isinstance(v, list) else []) if isinstance(x, dict) and x.get(k) == want]
        elif t.startswith('["'):
            if isinstance(v, dict) and t[2:-2] in v: nxt.append(v[t[2:-2]])
        elif t.startswith("["):
            i = int(t[1:-1])
            if isinstance(v, list) and i < len(v): nxt.append(v[i])
        elif isinstance(v, dict) and t[1:] in v:
            nxt.append(v[t[1:]])
    cur = nxt
if not cur: sys.exit(1)
for v in cur:
    print("true" if v is True else "false" if v is False else json.dumps(v) if isinstance(v, (dict, list)) else v)
'''

LOGREAD = '''#!/bin/sh
now=$(date +%s)
echo "Mon Nov 17 06:50:01 2026 [$((now-600)).101] authpriv.warn dropbear[2101]: Bad password attempt for 'root' from 192.168.1.66:51234"
echo "Mon Nov 17 06:50:05 2026 [$((now-596)).220] authpriv.warn dropbear[2101]: Bad password attempt for 'root' from 192.168.1.66:51240"
echo "Mon Nov 17 06:51:00 2026 [$((now-540)).010] authpriv.warn dropbear[2110]: Login attempt for nonexistent user from 10.0.1.9:40022"
echo "Mon Nov 17 06:52:00 2026 [$((now-480)).500] daemon.info luci: failed login on / for admin from 192.168.1.70"
echo "Mon Nov 17 06:53:00 2026 [$((now-420)).000] daemon.info dnsmasq[1]: read /etc/hosts - 4 names"
'''


@pytest.fixture
def openwrt(tmp_path):
    """A fake OpenWrt: its files under root/, BusyBox for every command, stand-ins for OpenWrt's own."""
    if not BUSYBOX:
        pytest.skip("needs busybox")
    root, bb, shims, ub = tmp_path / "root", tmp_path / "bb", tmp_path / "shims", tmp_path / "ubus"
    for d in (root / "etc" / "rc.d", root / "tmp" / "sysinfo", root / "sbin", bb, shims, ub):
        d.mkdir(parents=True)
    (root / "etc" / "openwrt_release").write_text("DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='23.05.5'\n"
                                                  "DISTRIB_DESCRIPTION='OpenWrt 23.05.5 r24106-10cc5fcd00'\n")
    (root / "tmp" / "sysinfo" / "model").write_text("Test Router Model X\n")
    for n in ("S00sysfixtime", "S10boot", "S19dnsmasq", "S19dropbear", "S50uhttpd", "S12rpcd"):
        (root / "etc" / "rc.d" / n).symlink_to("/bin/true")
    (root / "sbin" / "logread").write_text(LOGREAD)
    applets = subprocess.run([BUSYBOX, "--list"], capture_output=True, text=True).stdout.split()
    for a in applets:
        (bb / a).symlink_to(BUSYBOX)
    for name, data in UBUS.items():
        (ub / f"{name}.json").write_text(json.dumps(data))
    for name, running in SERVICES.items():
        (ub / f"svc_{name}.json").write_text(json.dumps({name: {"instances": {"instance1": {"running": running}}}}))
    (shims / "jsonfilter").write_text(JSONFILTER.replace("/usr/bin/env python3", sys.executable + " -I"))
    (shims / "uci").write_text("#!/bin/sh\necho Lab-Router\n")
    (shims / "ubus").write_text(f'''#!/bin/sh
[ "$1" = -t ] && shift 2
[ "$1" = list ] && {{ for i in lan loopback wan wan6; do echo network.interface.$i; done; exit 0; }}
if [ "$1" = call ] && [ "$2" = service ]; then n=$(echo "$4" | sed 's/.*"name":"\\([^"]*\\)".*/\\1/'); cat "{ub}/svc_$n.json" 2>/dev/null || echo '{{}}'; exit 0; fi
[ "$1" = call ] && {{ f="{ub}/${{2#network.interface.}}.json"; [ -f "$f" ] && cat "$f" && exit 0; exit 4; }}
''')
    for f in shims.iterdir():
        f.chmod(0o755)
    (root / "sbin" / "logread").chmod(0o755)
    env = {"PATH": f"{shims}:{bb}", "RC_ROOT": str(root), "RC_DIR": str(tmp_path / "rollcall"),
           "RC_LOG": str(tmp_path / "agent.log"), "RC_RUN": str(tmp_path), "TMPDIR": str(tmp_path), "HOME": str(tmp_path)}
    return env, tmp_path


def run(env, *args, script=AGENT):
    return subprocess.run([BUSYBOX, "sh", str(script), *args], env=env, capture_output=True, text=True, timeout=60)


def test_report(openwrt):
    env, _ = openwrt
    p = run(env, "--report")
    assert p.returncode == 0, p.stderr
    r = json.loads(p.stdout)
    assert "agent_token" not in r                                     # --report never shows the token
    assert r["agent_kind"] == "sh" and r["os_family"] == "linux" and r["agent_version"] == SH_VER and r["tls_capable"] is False and r["usign"] is False
    assert r["hostname"] == "Lab-Router" and r["os"].startswith("OpenWrt 23.05.5 r24106") and r["os_id"] == "openwrt"
    assert r["hw_model"] == "Test Router Model X" and r["roles"] == ["Router (OpenWrt)"] and r["errors"] == []
    assert isinstance(r["cpu_pct"], float) and r["mem_total_mb"] > 0 and len(r["load"]) == 3 and r["uptime_s"] > 0
    assert isinstance(r["cpu_cores"], int) and r["cpu_cores"] >= 1   # 1.0.2: for the Resources check's load
    assert r["checks"]["nics"]["adapters"] and all("rx_bytes" in a or a["status"] != "up" for a in r["checks"]["nics"]["adapters"])
    assert r["checks"]["wan"]["interfaces"] == [
        {"name": "wan", "proto": "dhcp", "up": True, "autostart": True, "uptime_s": 273600, "device": "eth1", "ipv4": "203.0.113.25",
         "ipv6": "", "gateway": "203.0.113.1", "dns": ["203.0.113.53", "192.0.2.53"], "error": ""},
        {"name": "wan6", "proto": "dhcpv6", "up": False, "autostart": True, "uptime_s": None, "device": "", "ipv4": "",
         "ipv6": "", "gateway": "", "dns": [], "error": "NO_ADDRESS"}]
    assert {s["name"]: s["state"] for s in r["services"]["watched"]} == {"dnsmasq": "Running", "dropbear": "Running",
                                                                        "uhttpd": "Running", "rpcd": "Stopped"}
    fl = r["security"]["failed_logons"]
    assert fl["count"] == 4 and sorted((t["account"], t["source"], t["count"], t["via"]) for t in fl["top"]) == [
        ("(no such user)", "10.0.1.9", 1, "SSH"), ("admin", "192.168.1.70", 1, "LuCI"), ("root", "192.168.1.66", 2, "SSH")]


def test_awkward_names_stay_valid_json(openwrt):
    env, tmp = openwrt
    (tmp / "shims" / "uci").write_text('#!/bin/sh\nprintf \'%s\\n\' \'Lab "Router" \\ 2\'\n')
    r = json.loads(run(env, "--report").stdout)
    assert r["hostname"] == 'Lab "Router" \\ 2'


class Rollcall(http.server.BaseHTTPRequestHandler):
    """A stand-in Rollcall agent API: unknown token -> 401; enrol -> 202 pending; once approved -> 200."""
    approved, seen, headers_seen = set(), [], []

    def body(self) -> bytes:
        if self.headers.get("Content-Length"):
            return self.rfile.read(int(self.headers["Content-Length"]))
        out = b""  # chunked, as uclient-fetch may send it
        while (n := int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)):
            out += self.rfile.read(n)
            self.rfile.readline()
        self.rfile.readline()
        return out

    def do_POST(self):  # noqa: N802
        type(self).headers_seen.append(dict(self.headers))
        body = json.loads(self.body())
        tok = (self.headers.get("Authorization") or "").removeprefix("Bearer ") or body.get("agent_token", "")
        type(self).seen.append((self.path, tok, body))
        if self.path == "/agent/enrol":
            code, out = (403, {"error": "wrong enrolment key"}) if body["enrol_key"] != "key-123" else (202, {"status": "pending"})
        elif tok in type(self).approved:
            code, out = 200, {"ok": True, "agent_update": {"version": "9.9.9"}}
        else:
            code, out = (202, {"status": "pending"}) if any(p == "/agent/enrol" and b["token"] == tok for p, _, b in type(self).seen) else (401, {"error": "unknown agent"})
        data = json.dumps(out).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def test_join_then_report(openwrt):
    env, tmp = openwrt
    Rollcall.approved, Rollcall.seen = set(), []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rollcall)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    script = tmp / "rollcall-agent.sh"
    script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="http://127.0.0.1:9,http://127.0.0.1:{srv.server_port}"', 1)
                      .replace('ENROL_KEY="__PM_ENROL_KEY__"', 'ENROL_KEY="key-123"', 1))
    try:
        run(env, script=script)                                       # asks to join (after the first address fails)
        token = (tmp / "rollcall" / "token").read_text()
        assert re.fullmatch(r"[0-9a-f]{64}", token)
        assert [s[0] for s in Rollcall.seen] == ["/agent/report", "/agent/enrol"]
        enrol = Rollcall.seen[1][2]
        assert enrol["token"] == token and enrol["hostname"] == "Lab-Router" and enrol["agent_kind"] == "sh"
        run(env, script=script)                                       # still waiting
        Rollcall.approved.add(token)
        run(env, script=script)                                       # approved: report accepted
        path, tok, body = Rollcall.seen[-1]
        assert path == "/agent/report" and tok == token and body["security"]["failed_logons"]["count"] == 4
        run(env, script=script)                                       # the same failed sign-ins aren't counted twice
        assert Rollcall.seen[-1][2]["security"]["failed_logons"]["count"] == 0
        log = (tmp / "agent.log").read_text()
        assert "Not enrolled yet: asking to join" in log and "Waiting for approval" in log and "Report sent to http://127.0.0.1:" in log
        assert "WARN http://127.0.0.1:9 didn't answer" in log
        assert not (tmp / "rollcall" / "agent.sh").exists()           # an offered update is ignored: it updates by download only
    finally:
        srv.shutdown()


def test_install_and_uninstall(openwrt):
    env, tmp = openwrt
    cron = tmp / "crontab"
    env = {**env, "RC_CRONTAB": str(cron)}
    script = tmp / "rollcall-agent.sh"
    script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', 'SERVER="http://127.0.0.1:9"', 1))
    run(env, "--install", script=script)
    assert (tmp / "rollcall" / "agent.sh").exists() and "rollcall/agent.sh" in cron.read_text()
    run(env, "--install", script=script)                              # again: no second cron line
    assert cron.read_text().count("rollcall/agent.sh") == 1
    run(env, "--uninstall", script=script)
    assert not (tmp / "rollcall").exists() and "rollcall" not in cron.read_text()


# --- real OpenWrt (GitHub's tests run this with Docker) ----------------------------------------------
needs_openwrt = pytest.mark.skipif(not (IMAGE and DOCKER), reason="needs Docker and OPENWRT_IMAGE")


def owrt(*cmd, stdin=None, extra=()):
    """Runs OpenWrt's own shell in the image (not its init), with these arguments."""
    return subprocess.run([DOCKER, "run", "--rm", "-i", "--entrypoint", "/bin/sh", *extra, IMAGE, *cmd], input=stdin,
                          capture_output=True, text=True, timeout=120)


@needs_openwrt
def test_real_jsonfilter_matches_the_stand_in(tmp_path):
    shim = tmp_path / "jsonfilter"
    shim.write_text(JSONFILTER.replace("/usr/bin/env python3", sys.executable + " -I"))
    shim.chmod(0o755)
    script = "".join(f"echo '=={n}'; echo '{json.dumps(UBUS[i])}' | jsonfilter -e '{e}'; echo \"rc=$?\"\n" for n, (i, e) in enumerate(EXPRESSIONS))
    real = owrt("-s", stdin=script).stdout
    mine = ""
    for n, (i, e) in enumerate(EXPRESSIONS):
        p = subprocess.run([str(shim), "-e", e], input=json.dumps(UBUS[i]), capture_output=True, text=True)
        mine += f"=={n}\n{p.stdout}rc={0 if p.returncode == 0 else 1}\n"
    assert real == mine, "\n".join(f"{i} {e}" for i, e in EXPRESSIONS)


@needs_openwrt
def test_real_openwrt_reports(tmp_path):
    Rollcall.approved, Rollcall.seen = set(), []
    srv = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Rollcall)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        script = AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="http://host.docker.internal:{srv.server_port}"', 1) \
            .replace('ENROL_KEY="__PM_ENROL_KEY__"', 'ENROL_KEY="key-123"', 1)
        p = owrt("-c", "cat > /tmp/a.sh; sh /tmp/a.sh --report; echo '<<SEP>>'; sh /tmp/a.sh; cat /tmp/rollcall-agent.log",
                 stdin=script, extra=("--add-host", "host.docker.internal:host-gateway"))
        report, _, rest = p.stdout.partition("<<SEP>>")
        r = json.loads(report)
        assert r["os"].startswith("OpenWrt") and r["ps_version"].startswith("BusyBox") and r["errors"] == [], r
        assert r["checks"]["nics"]["adapters"] and isinstance(r["cpu_pct"], float)
        assert "asking to join" in rest and [s[0] for s in Rollcall.seen] == ["/agent/report", "/agent/enrol"], (rest, p.stderr, Rollcall.headers_seen)
        assert Rollcall.seen[1][2]["hostname"] and Rollcall.seen[1][2]["agent_kind"] == "sh"
    finally:
        srv.shutdown()


def test_nothing_written_to_flash_after_joining_and_runs_dont_pile_up(openwrt):
    """1.0.1: the log-read marker lives in RAM (/tmp), not the router's flash, where writing it every 5 minutes
    could wear a small router down; the log is kept short; and a second run while one is going is skipped."""
    env, tmp = openwrt
    Rollcall.approved, Rollcall.seen = set(), []
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Rollcall)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    script = tmp / "rollcall-agent.sh"
    script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="http://127.0.0.1:{srv.server_port}"', 1)
                      .replace('ENROL_KEY="__PM_ENROL_KEY__"', 'ENROL_KEY="key-123"', 1))
    flash = tmp / "rollcall"
    try:
        run(env, script=script)                                       # joins: the token is saved (once)
        Rollcall.approved.add((flash / "token").read_text())
        (flash / "since").write_text("123")                          # left by 1.0.0
        before = {p.name: p.stat().st_mtime_ns for p in flash.iterdir() if p.name != "since"}
        for _ in range(3):
            run(env, script=script)
        assert sorted(p.name for p in flash.iterdir()) == ["token"]   # 1.0.0's marker removed, nothing new
        assert {p.name: p.stat().st_mtime_ns for p in flash.iterdir()} == before
        assert (tmp / "rollcall-since").exists()                      # in RAM instead
        # a run already going: the next is skipped
        (tmp / "rollcall.lock").mkdir()
        (tmp / "rollcall-hold.sh").write_text("sleep 30\n")                 # looks like a run: "sh .../rollcall..."
        holder = subprocess.Popen([BUSYBOX, "sh", str(tmp / "rollcall-hold.sh")])
        (tmp / "rollcall.lock" / "pid").write_text(str(holder.pid))
        try:
            n = len(Rollcall.seen)
            run(env, script=script)
            assert len(Rollcall.seen) == n and "Another run is still going" in (tmp / "agent.log").read_text()
        finally:
            holder.kill()
        run(env, script=script)                                       # it's gone: this one runs
        assert len(Rollcall.seen) == n + 1 and not (tmp / "rollcall.lock").exists()
        # the log in /tmp is trimmed
        (tmp / "agent.log").write_text("x" * 40000 + "\n")
        run(env, script=script)
        assert (tmp / "agent.log").stat().st_size < 32768
    finally:
        srv.shutdown()


# --- Rollcall's own HTTPS (router agent 1.0.3) ------------------------------------------------------------------
def _addon(tmp_path):
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_update_signing_e2e import HAVE_ADDON_DEPS, Addon
    if not HAVE_ADDON_DEPS:
        pytest.skip("needs the add-on's packages (aiohttp, cryptography)")
    return Addon(tmp_path / "addon", https=True)


def test_router_moves_to_rollcalls_own_https(openwrt):
    """Against the real add-on with HTTPS on: a copy without the authority built in stays on plain HTTP (1.132, security
    review F-04: it used to trust the first certificate a reply sent). With it built in, the next report goes over
    HTTPS trusting only that (curl here; uclient-fetch on OpenWrt)."""
    env, tmp = openwrt
    curl = shutil.which("curl")
    if not curl:
        pytest.skip("needs curl")
    (tmp / "shims" / "curl").symlink_to(curl)
    addon = _addon(tmp).start()
    try:
        script = tmp / "agent.sh"
        script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="{addon.agent_url}"', 1)
                          .replace('ENROL_KEY="__PM_ENROL_KEY__"', f'ENROL_KEY="{addon.enrol_key("windows", addon.agent_url)}"', 1))
        run(env, script=script)                       # asks to join
        addon.approve_all()
        run(env, script=script)                       # reports over HTTP; no certificate comes with the reply
        pem = tmp / "rollcall" / "rollcall.pem"
        assert not pem.exists() and "hasn't got its certificate built in" in (tmp / "agent.log").read_text()
        run(env, script=script)
        assert addon.agent()["sent_to"] == addon.agent_url  # still plain HTTP
        ca = (tmp / "addon" / "agent_tls" / "ca2.pem").read_text().strip()
        script.write_text(script.read_text().replace("TLS_CA='__PM_TLS_CA__'", f"TLS_CA='{ca}'", 1))   # downloaded again
        run(env, script=script)
        assert pem.exists() and (tmp / "rollcall" / "tls_port").read_text().strip() == str(addon.https_port), (tmp / "agent.log").read_text()
        stamp = pem.stat().st_mtime_ns
        run(env, script=script)
        log = (tmp / "agent.log").read_text()
        assert f"Report sent to https://127.0.0.1:{addon.https_port}" in log, log
        assert addon.agent()["sent_to"] == f"https://127.0.0.1:{addon.https_port}"
        assert pem.stat().st_mtime_ns == stamp        # not written again: unchanged
        addon.api("/api/agents/tls", {"https": False}, "POST")
        run(env, script=script)                       # HTTPS doesn't answer now
        run(env, script=script)
        # Review F1: nothing in a reply turns HTTPS off or replaces the certificate; it just isn't answering.
        # 1.140 review R2: and without usign it no longer falls back to plain HTTP: it waits, and says what to do
        assert pem.exists() and pem.stat().st_mtime_ns == stamp
        assert addon.agent()["sent_to"] == f"https://127.0.0.1:{addon.https_port}"
        log = (tmp / "agent.log").read_text()
        assert "won't send its token over plain HTTP" in log and "download the agent again" in log, log[-1500:]
        # downloaded again and installed by hand: what it learnt about HTTPS starts again (as --install does)
        (tmp / "rollcall" / "tls_used").unlink()
        (tmp / "rollcall" / "tls_port").unlink()
        run(env, script=script)
        assert addon.agent()["sent_to"] == addon.agent_url
    finally:
        addon.stop()


def test_router_trusts_only_the_built_in_authority(openwrt):
    """Review F1: downloaded with HTTPS on, the script has Rollcall's certificate authority built in. A certificate in
    a reply (unsigned: someone on the network could put their own there) never replaces it."""
    env, tmp = openwrt
    curl = shutil.which("curl")
    if not curl:
        pytest.skip("needs curl")
    (tmp / "shims" / "curl").symlink_to(curl)
    addon = _addon(tmp).start()
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_update_signing_e2e import UI, call
    try:
        st, body = call(f"{addon.ui}/api/agents/script?os=openwrt&server={addon.agent_url}", headers=UI)
        assert st == 200 and b"TLS_CA='-----BEGIN CERTIFICATE-----" in body, body[:400]
        ca = (tmp / "addon" / "agent_tls" / "ca2.pem").read_text().strip()
        assert ca.encode() in body
        script = tmp / "agent.sh"
        script.write_bytes(body)
        run(env, script=script)
        addon.approve_all()
        run(env, script=script)                       # learns the port
        run(env, script=script)                       # over HTTPS, trusting the built-in authority
        assert addon.agent()["sent_to"] == f"https://127.0.0.1:{addon.https_port}", (tmp / "agent.log").read_text()
        pem = tmp / "rollcall" / "rollcall.pem"
        assert pem.read_text().strip() == ca
    finally:
        addon.stop()
    # Now a "Rollcall" that hands out someone else's certificate and a port, and no HTTPS: nothing changes
    class Evil(Rollcall):
        def do_POST(self):  # noqa: N802
            self.body()
            data = json.dumps({"ok": True, "tls": {"port": 4443}, "tls_cert": "-----BEGIN CERTIFICATE-----\nEVIL\n-----END CERTIFICATE-----\n",
                               "config_sig": "x"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Evil)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        script.write_text(script.read_text().replace(addon.agent_url, f"http://127.0.0.1:{srv.server_port}"))
        run(env, script=script)
        assert pem.read_text().strip() == ca and "EVIL" not in pem.read_text()
    finally:
        srv.shutdown()


def test_router_without_the_authority_never_takes_one_from_a_reply(openwrt):
    """Security review F-04 (1.132): a copy without Rollcall's authority built in used to keep the first certificate a
    reply sent, over plain HTTP, where someone on the way could send their own. It now takes none: plain HTTP it stays."""
    env, tmp = openwrt
    if not shutil.which("curl"):
        pytest.skip("needs curl")
    (tmp / "shims" / "curl").symlink_to(shutil.which("curl"))

    class Evil(Rollcall):
        def do_POST(self):  # noqa: N802
            self.body()
            data = json.dumps({"ok": True, "tls": {"port": 4443}, "tls_cert": "-----BEGIN CERTIFICATE-----\nEVIL\n-----END CERTIFICATE-----\n"}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Evil)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        script = tmp / "agent.sh"
        script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="http://127.0.0.1:{srv.server_port}"', 1)
                          .replace('ENROL_KEY="__PM_ENROL_KEY__"', 'ENROL_KEY="made-up-key"', 1))
        run(env, script=script)
        run(env, script=script)
        assert not (tmp / "rollcall" / "rollcall.pem").exists(), (tmp / "agent.log").read_text()
        assert (tmp / "agent.log").read_text().count("hasn't got its certificate built in") == 1   # said once, not every run
    finally:
        srv.shutdown()


@needs_openwrt
def test_real_openwrt_moves_to_https_when_it_can(tmp_path):
    """In the real OpenWrt image, against the real add-on: with uclient-fetch's TLS library present it moves to HTTPS
    (the certificate lists host.docker.internal once the router has reported from it); without one it carries on over
    HTTP. Either way every report gets through."""
    addon = _addon(tmp_path).start()
    try:
        url = f"http://host.docker.internal:{addon.agent_port}"
        ca = (tmp_path / "addon" / "agent_tls" / "ca2.pem").read_text().strip()   # built in, as a download with HTTPS on has (1.132)
        script = AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="{url}"', 1) \
            .replace('ENROL_KEY="__PM_ENROL_KEY__"', f'ENROL_KEY="{addon.enrol_key("windows", url)}"', 1) \
            .replace("TLS_CA='__PM_TLS_CA__'", f"TLS_CA='{ca}'", 1)
        (tmp_path / "a.sh").write_text(script)
        shell = ("cp /w/a.sh /tmp/a.sh; sh /tmp/a.sh; touch /w/go; i=0; while [ ! -f /w/approved ] && [ $i -lt 60 ]; do sleep 1; i=$((i+1)); done; "
                 "for n in 1 2 3 4; do sh /tmp/a.sh; sleep 2; done; ls /lib/libustream* /usr/lib/libustream* 2>/dev/null | head -1; echo '<<LOG>>'; cat /tmp/rollcall-agent.log")
        proc = subprocess.Popen([DOCKER, "run", "--rm", "-i", "--entrypoint", "/bin/sh", "--add-host", "host.docker.internal:host-gateway",
                                 "-v", f"{tmp_path}:/w", IMAGE, "-c", shell], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        for _ in range(120):
            if (tmp_path / "go").exists():
                break
            __import__("time").sleep(1)
        addon.approve_all()
        (tmp_path / "approved").write_text("1")
        out, err = proc.communicate(timeout=300)
        tls_lib, _, log = out.partition("<<LOG>>")
        sent = addon.agent()["sent_to"]
        print("TLS library:", tls_lib.strip() or "none", "| last report via", sent)
        assert "ERROR" not in log, log
        if tls_lib.strip():
            assert sent == f"https://host.docker.internal:{addon.https_port}", log
        else:
            assert sent == url, log
    finally:
        addon.stop()


def test_router_without_tls_stays_on_http_and_holds_plain_http_on(openwrt):
    """Issue #17: most routers have uclient-fetch without its TLS library (and no curl), so they can't use HTTPS at
    all. Router agent 1.0.4 doesn't try, says so in its report, and Rollcall lists it before plain HTTP can go off."""
    env, tmp = openwrt                                # BusyBox wget only: no curl, no TLS library
    addon = _addon(tmp).start()
    from test_update_signing_e2e import UI, call
    try:
        script = tmp / "agent.sh"
        script.write_text(AGENT.read_text().replace('SERVER="__PM_SERVER__"', f'SERVER="{addon.agent_url}"', 1)
                          .replace('ENROL_KEY="__PM_ENROL_KEY__"', f'ENROL_KEY="{addon.enrol_key("windows", addon.agent_url)}"', 1))
        run(env, script=script)
        addon.approve_all()
        run(env, script=script)
        run(env, script=script)                       # has the certificate, but can't use it
        log = (tmp / "agent.log").read_text()
        assert "didn't answer" not in log and f"Report sent to {addon.agent_url}" in log, log   # no HTTPS attempt
        rd = addon.api("/api/agents")["tls"]["readiness"]
        assert rd["no_tls"] == [addon.agent()["hostname"]] and rd["ready"] is False, rd
        assert addon.api("/api/status")["tls_plain_prompt"] is False
        st, body = call(addon.ui + "/api/agents/tls", {"plain_http": False}, UI, "POST")
        assert st == 409 and json.loads(body)["readiness"]["no_tls"], body[:300]
    finally:
        addon.stop()


USIGN_SHIM = '''#!/usr/bin/env python3
# Stands in for OpenWrt's usign -V: the same file formats and the same Ed25519 check (routersign.verify)
import sys
sys.path.insert(0, "%s")
import routersign
a = sys.argv[1:]
if "-V" not in a:
    sys.exit(2)
m, x, p = (a[a.index(f) + 1] for f in ("-m", "-x", "-p"))
pub = open(p).read().strip().splitlines()[-1]
sys.exit(0 if routersign.verify(pub, open(m, "rb").read(), open(x).read()) else 1)
''' % (Path(__file__).resolve().parents[1] / "rollcall" / "app")


def _with_usign(env, tmp):
    shim = tmp / "shims" / "usign"
    shim.write_text(USIGN_SHIM.replace("/usr/bin/env python3", sys.executable + " -I"))
    shim.chmod(0o755)


def _installed(tmp, addon, script_text=None):
    """The router agent as downloaded from this add-on, installed in /etc/rollcall."""
    st, body = __import__("test_update_signing_e2e").call(
        f"{addon.ui}/api/agents/script?os=openwrt&server={addon.agent_url}", headers=__import__("test_update_signing_e2e").UI)
    assert st == 200
    d = tmp / "rollcall"
    d.mkdir(exist_ok=True)
    (d / "agent.sh").write_bytes(script_text(body.decode()).encode() if script_text else body)
    return d / "agent.sh"


def test_router_updates_itself_only_with_rollcalls_signature(openwrt):
    """1.133: a router agent with usign takes an update when Rollcall offers one, and only if Rollcall's router key
    signed it; without usign it isn't offered one and stays as it is."""
    env, tmp = openwrt
    pytest.importorskip("cryptography")
    _with_usign(env, tmp)
    addon = _addon(tmp).start()
    try:
        older = lambda t: t.replace(f'AGENT_VERSION="{SH_VER}"', 'AGENT_VERSION="1.0.6"', 1)   # noqa: E731
        script = _installed(tmp, addon, older)
        assert "USIGN_KEY='RW" in script.read_text()                  # the router key, built in
        run(env, script=script)
        addon.approve_all()
        addon.api("/api/agents/auto-update", {"os": "openwrt", "enabled": True}, "POST")
        run(env, script=script)                                        # reports 1.0.6 with usign: offered the current one
        log = (tmp / "agent.log").read_text()
        assert f"Updated to agent {SH_VER} (signed by Rollcall)" in log, log[-2000:]
        assert f'AGENT_VERSION="{SH_VER}"' in script.read_text() and "USIGN_KEY='RW" in script.read_text()
        run(env, script=script)
        assert addon.agent()["version"] == SH_VER

        # Someone on the way swapping the update: usign refuses it and the agent stays as it is
        script.write_text(older(script.read_text()))
        (tmp / "rollcall" / "agent.sh.bak").write_text(script.read_text())
        shim = tmp / "shims" / "usign"
        shim.write_text("#!/bin/sh\nexit 1\n")                         # what usign says to a bad signature
        run(env, script=script)
        assert "didn't have Rollcall's signature; not installed" in (tmp / "agent.log").read_text()
        assert 'AGENT_VERSION="1.0.6"' in script.read_text()

        # No usign at all: not offered, and the version check says how to fix it
        shim.unlink()
        run(env, script=script)
        assert addon.agent().get("usign") is False
        h = next(x for x in addon.api("/api/status")["hosts"] if x.get("agent"))
        svc = next(s for s in h["services"] if s.get("key") == "agent_version")
        assert svc["status"] == "amber" and "install the usign package" in svc["detail"], svc
    finally:
        addon.stop()


def test_router_with_usign_stays_on_https_until_rollcall_says_otherwise(openwrt):
    """1.133: once it has reported over HTTPS, a router agent with usign doesn't fall back to plain HTTP; when HTTPS
    is turned off it asks Rollcall, and goes back to plain HTTP on a signed answer for its own number."""
    env, tmp = openwrt
    pytest.importorskip("cryptography")
    curl = shutil.which("curl")
    if not curl:
        pytest.skip("needs curl")
    (tmp / "shims" / "curl").symlink_to(curl)
    _with_usign(env, tmp)
    addon = _addon(tmp).start()
    try:
        script = _installed(tmp, addon)
        run(env, script=script)
        addon.approve_all()
        run(env, script=script)
        run(env, script=script)
        assert addon.agent()["sent_to"] == f"https://127.0.0.1:{addon.https_port}", (tmp / "agent.log").read_text()[-2000:]
        assert (tmp / "rollcall" / "tls_used").exists()
        addon.api("/api/agents/tls", {"https": False}, "POST")
        before = addon.agent()["last_report"]
        run(env, script=script)
        log = (tmp / "agent.log").read_text()
        assert "says, signed, that its HTTPS is off" in log, log[-2000:]
        assert addon.agent()["last_report"] > before and addon.agent()["sent_to"] == addon.agent_url
        assert not (tmp / "rollcall" / "tls_used").exists()
    finally:
        addon.stop()


@needs_openwrt
def test_real_usign_checks_rollcalls_signatures(tmp_path):
    """1.133: OpenWrt's own usign accepts what Rollcall's router key signs (the stand-in above does the same check),
    rejects it changed, and the stand-in agrees with it on both."""
    pytest.importorskip("cryptography")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
    import routersign
    key = routersign.RouterKey(tmp_path / "k.json")
    msg = b"#!/bin/sh\necho made-up update\n"
    sig = key.sign(msg)
    script = (f"command -v usign || {{ echo NO-USIGN; exit 0; }}; cd /tmp; printf 'untrusted comment: Rollcall\\n%s\\n' '{key.public()}' > p; "
              f"printf '%s' '{base64.b64encode(msg).decode()}' | base64 -d > m 2>/dev/null || printf '#!/bin/sh\\necho made-up update\\n' > m; "
              f"printf '%s' '{sig}' > x; usign -V -q -m m -x x -p p; echo \"good=$?\"; echo changed >> m; usign -V -q -m m -x x -p p; echo \"bad=$?\"")
    out = owrt("-s", stdin=script).stdout
    if "NO-USIGN" in out:
        pytest.skip("this OpenWrt image has no usign")
    assert "good=0" in out and "bad=1" in out, out
    assert routersign.verify(key.public(), msg, sig) and not routersign.verify(key.public(), msg + b"changed\n", sig)


def test_no_writes_through_links_in_tmp(tmp_path):
    """Review S6 (23 Dec): the log, the trimmed log, where the system log was read up to and the lock's pid were
    written at fixed names in /tmp as root. A link left at one of those names is never written through."""
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "agent" / "rollcall-agent.sh").read_text()
    assert 'put() { cat > "$TMPD/put" && mv -f "$TMPD/put" "$1"; }' in src
    assert '> "$LOG.new"' not in src and 'echo "$last" > "$SINCE"' not in src and 'echo "$last" | put "$SINCE"' in src
    lock = src[src.index("take_lock() {"):src.index("trap '")]
    assert lock.count('mkdir "$LOCK"') == 2 and 'rm -rf "$LOCK"' in lock
    import subprocess
    target = tmp_path / "victim"; target.write_text("keep\n")
    log = tmp_path / "rollcall-agent.log"; log.symlink_to(target)
    script = 'TMPD=$(mktemp -d); LOG="%s"; %s; %s; log hello; rm -rf "$TMPD"' % (
        log, src[src.index("put() {"):src.index("put() {") + len('put() { cat > "$TMPD/put" && mv -f "$TMPD/put" "$1"; }')],
        src[src.index("log() {"):src.index("err() {")].strip())
    subprocess.run(["sh", "-c", script], check=True, timeout=20)
    assert target.read_text() == "keep\n" and not log.is_symlink() and "hello" in log.read_text()
