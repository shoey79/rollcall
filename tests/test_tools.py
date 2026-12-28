"""Tools (owner, 12 Dec): ping, traceroute, port, web page, SNMP, Wake-on-LAN, subnet, reverse DNS, whois, MAC makers,
from Rollcall or from a device's agent service (1.6.0 / Linux 1.0.33 add trace and wol). Made-up names only."""
import asyncio
import importlib.util
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import tools as T  # noqa: E402

TRACEPATH = """ 1?: [LOCALHOST]                      pmtu 1500
 1:  10.0.1.1                                              0.512ms
 1:  10.0.1.1                                              0.401ms
 2:  no reply
 3:  192.0.2.9                                            12.110ms reached
     Resume: pmtu 1500 hops 3 back 3
"""
TRACEROUTE = """traceroute to 192.0.2.9 (192.0.2.9), 30 hops max, 46 byte packets
 1  10.0.1.1  0.402 ms
 2  *
 3  192.0.2.9  11.980 ms
"""


def test_the_small_parts():
    assert T.clean_mac("aa-bb-cc-dd-ee-0f") == T.clean_mac("AABB.CCDD.EE0F") == "AA:BB:CC:DD:EE:0F"
    for bad in ("", "aa:bb:cc", "zz:bb:cc:dd:ee:ff", "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        with pytest.raises(ValueError):
            T.clean_mac(bad)
    p = T.magic_packet("00:11:22:33:44:55")
    assert len(p) == 102 and p[:6] == b"\xff" * 6 and p[6:12] == bytes.fromhex("001122334455") and p[-6:] == p[6:12]
    for out in (TRACEPATH, TRACEROUTE):
        hops = T.parse_trace(out)
        assert [h["n"] for h in hops] == [1, 2, 3] and hops[0]["ip"] == "10.0.1.1" and "ip" not in hops[1] and hops[2]["ip"] == "192.0.2.9", hops
    for bad in ("-oProxyCommand=x", "a b", "", "x" * 300):
        with pytest.raises(ValueError):
            T.clean_host(bad)
    assert T.mac_kind("02:00:00:00:00:01").startswith("set locally") and T.mac_kind("00:11:22:33:44:55") == ""


def test_subnet_calculator():
    s = T.subnet("10.0.1.77 255.255.254.0", [{"key": "a", "name": "SRV01", "ip": "10.0.0.5"}, {"key": "b", "name": "PC01", "ip": "10.0.2.5"},
                                             {"key": "c", "name": "PRN01", "ip": "printer.example.local"}])
    assert s["network"] == "10.0.0.0/23" and s["netmask"] == "255.255.254.0" and s["wildcard"] == "0.0.1.255"
    assert s["first"] == "10.0.0.1" and s["last"] == "10.0.1.254" and s["broadcast"] == "10.0.1.255" and s["hosts"] == 510
    assert [d["name"] for d in s["devices"]] == ["SRV01"]
    assert T.subnet("192.168.1.10/32")["hosts"] == 1 and T.subnet("192.168.1.10")["network"] == "192.168.1.0/24"
    with pytest.raises(ValueError):
        T.subnet("not a network")


def test_whois_and_oui_are_summed_up():
    j = {"handle": "NET-192-0-2-0-1", "name": "TEST-NET-1", "startAddress": "192.0.2.0", "endAddress": "192.0.2.255", "country": "US",
         "cidr0_cidrs": [{"v4prefix": "192.0.2.0", "length": 24}], "events": [{"eventAction": "registration", "eventDate": "2010-01-01T00:00:00Z"}],
         "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Org"]]]}]}
    r = T.rdap_summary(j, "ip")
    assert r["cidr"] == ["192.0.2.0/24"] and r["registered"] == "2010-01-01" and r["contacts"] == [{"role": "registrant", "name": "Example Org"}]
    tab = T.parse_oui('Registry,Assignment,Organization Name,Organization Address\nMA-L,001122,"Example Networks, Inc.",somewhere\n')
    assert tab == {"001122": "Example Networks, Inc."}


def test_port_and_wake_from_rollcall():
    async def go():
        async def hello(r, w):
            w.write(b"220 mail.example.local ESMTP ready\r\n")
            await w.drain()
            w.close()
        srv = await asyncio.start_server(hello, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        open_ = await T.port("127.0.0.1", port)
        assert open_["ok"] and "ESMTP" in open_["banner"]
        srv.close()
        await srv.wait_closed()
        closed = await T.port("127.0.0.1", port)
        assert not closed["ok"] and "refused" in closed["detail"]
    asyncio.run(go())
    # Wake: the magic packet arrives on UDP 9
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("127.0.0.1", 9))
    except OSError:
        pytest.skip("can't listen on UDP 9 here")
    u.settimeout(3)
    try:
        r = asyncio.run(T.wake("00:11:22:33:44:55", "127.0.0.1"))
        assert r["ok"], r
        assert u.recv(200) == T.magic_packet("00:11:22:33:44:55")
    finally:
        u.close()


def test_who_may_run_what(ui):
    """Editors may use the tools that send nothing (subnet, MAC); the rest, and choosing where they run from, are
    admins'. A host that looks like an option is refused. Too many in a minute: told to wait."""
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/tools/run", json={"tool": "subnet", "target": "10.0.1.0/24"}, headers=AS["editor"])
            assert r.status == 200 and (await r.json())["hosts"] == 254
            assert (await c.post("/api/tools/run", json={"tool": "ping", "target": "127.0.0.1"}, headers=AS["editor"])).status == 403
            assert (await c.post("/api/tools/run", json={"tool": "subnet", "target": "10.0.1.0/24"}, headers=AS["user"])).status in (401, 403)
            assert (await c.post("/api/tools/allow", json={"key": "x", "on": True}, headers=AS["editor"])).status == 403
            r = await c.post("/api/tools/run", json={"tool": "ping", "target": "-oProxy=1"}, headers=AS["admin"])
            assert r.status == 400
            assert (await c.post("/api/tools/run", json={"tool": "rm", "target": "x"}, headers=AS["admin"])).status == 400
            codes = [(await c.post("/api/tools/run", json={"tool": "subnet", "target": "10.0.1.0/24"}, headers=AS["editor"])).status for _ in range(35)]
            assert 429 in codes
    asyncio.run(go())


from test_logsearch import ui  # noqa: E402,F401  (the fixture)


def _linux_live():
    spec = importlib.util.spec_from_file_location("live_agent_tools", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    class Fake:
        conf = {"relay": {"on": True}}
        sent = []

        def send(self, r):
            self.sent.append(r)
    f = Fake()
    return mod, f


def test_the_linux_agent_wakes_and_traces(monkeypatch):
    mod, f = _linux_live()
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("127.0.0.1", 9))
    except OSError:
        pytest.skip("can't listen on UDP 9 here")
    u.settimeout(3)
    try:
        mod.Live.probe(f, {"id": 1, "kind": "wol", "mac": "00-11-22-33-44-55", "to": "127.0.0.1"})
        assert f.sent[-1]["ok"] and u.recv(200) == T.magic_packet("00:11:22:33:44:55")
    finally:
        u.close()
    mod.Live.probe(f, {"id": 2, "kind": "wol", "mac": "nope", "to": "127.0.0.1"})
    assert not f.sent[-1]["ok"] and "MAC" in f.sent[-1]["detail"]
    # Trace: tracepath's answer read hop by hop
    monkeypatch.setattr(mod, "run", lambda cmd, timeout=30: (0, TRACEPATH, "") if cmd[0] == "tracepath" else (127, "", ""))
    mod.Live.probe(f, {"id": 3, "kind": "trace", "host": "192.0.2.9"})
    r = f.sent[-1]
    assert r["ok"] and [h.get("ip") for h in r["hops"]] == ["10.0.1.1", None, "192.0.2.9"], r


def test_the_windows_service_wakes_and_traces(tmp_path):
    """The agent service's own code (1.6.0 on), driven over its live connection: wol sends the magic packet to UDP 9,
    trace answers with hops; an older kind it doesn't know is said plainly."""
    if not (subprocess.run(["which", "mcs"], capture_output=True).returncode == 0):
        pytest.skip("no mono compiler here")
    from test_agent_service import _host, _setup, service_source, signing_key
    (tmp_path / "svc").mkdir()
    (tmp_path / "RollcallService.cs").write_text(service_source())
    exe = tmp_path / "svc" / "RollcallService.exe"
    b = subprocess.run(["mcs", "-langversion:5", "-target:exe", "-r:System.ServiceProcess.dll", "-r:System.Web.Extensions.dll", "-r:System.Drawing.dll", "-r:System.Windows.Forms.dll",
                        "-r:System.Core.dll", "-r:System.Numerics.dll", "-r:Microsoft.CSharp.dll", "-out:" + str(exe), str(tmp_path / "RollcallService.cs"),
                        str(ROOT / "tests" / "stubs" / "EventingStub.cs")], capture_output=True, text=True)
    assert b.returncode == 0, b.stdout + b.stderr
    addon, tok, base, auth, reply, UI, call = _setup(tmp_path)
    srv = _host(addon)["key"]
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        u.bind(("127.0.0.1", 9))
    except OSError:
        addon.stop()
        pytest.skip("can't listen on UDP 9 here")
    u.settimeout(5)
    proc = None
    try:
        assert call(addon.ui + f"/api/hosts/{srv}/agent/service", {"mode": "on"}, UI)[0] == 200
        st, raw = call(addon.ui + "/api/tools/allow", {"key": srv, "on": True}, UI)
        assert st == 200, raw
        st, raw = call(addon.agent_url + "/agent/report", {**base, "agent_version": "1.0.93", "checks": {}}, auth)
        relay = json.loads(raw)["service"]["relay"]
        assert relay["on"] and relay["udp_ports"] == [161] and 443 in relay["tcp_ports"], relay   # Tools allowed: a relay for them
        (tmp_path / "svc" / "service.json").write_text(json.dumps({
            "token": tok, "servers": [addon.agent_url], "pin": "", "pin_port": 0, "ignore_cert": False, "task": "Rollcall Agent",
            "agent": "1.0.93", "relay": relay, "key": signing_key(addon)}))
        proc = subprocess.Popen(["mono", str(exe), "--console", str(tmp_path / "svc")], stdin=subprocess.PIPE,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        end = time.time() + 40
        src = {}
        while time.time() < end:
            src = next((x for x in json.loads(call(addon.ui + "/api/tools", None, UI)[1])["sources"] if x["key"] == srv), {})
            if src.get("live"):
                break
            time.sleep(1)
        assert src.get("live") and src.get("allowed"), src
        st, raw = call(addon.ui + "/api/tools/run", {"tool": "wake", "from": srv, "mac": "00:11:22:33:44:55", "broadcast": "127.0.0.1"}, UI)
        r = json.loads(raw)
        assert st == 200 and r["ok"] and r["from"] != "Rollcall", r
        assert u.recv(200) == T.magic_packet("00:11:22:33:44:55")
        # A port, from the service
        lsn = socket.socket()
        lsn.bind(("127.0.0.1", 0))
        lsn.listen(1)
        st, raw = call(addon.ui + "/api/tools/run", {"tool": "port", "from": srv, "target": "127.0.0.1", "port": lsn.getsockname()[1]}, UI)
        assert json.loads(raw)["ok"], raw
        lsn.close()
        # Trace: mono's ping may not do time-to-live without privileges, but the answer comes back as hops or a reason
        st, raw = call(addon.ui + "/api/tools/run", {"tool": "trace", "from": srv, "target": "127.0.0.1"}, UI)
        r = json.loads(raw)
        assert st == 200 and ("hops" in r or r["detail"]) and "too old" not in r["detail"], r
        print("trace from the service:", r)
        # Stopping Tools there: it's refused
        call(addon.ui + "/api/tools/allow", {"key": srv, "on": False}, UI)
        st, raw = call(addon.ui + "/api/tools/run", {"tool": "ping", "from": srv, "target": "127.0.0.1"}, UI)
        assert st == 400 and b"allow them first" in raw
        proc.stdin.write("stop\n")
        proc.stdin.flush()
        proc.wait(20)
    finally:
        u.close()
        if proc and proc.poll() is None:
            proc.kill()
        addon.stop()


def test_wake_a_device_from_its_page(tmp_path):
    """Wake: the MAC from its agent's wired adapter (not Wi-Fi or virtual), the route from Home Assistant's own
    networks or an agent service there; one set by hand wins."""
    from test_exceptions_report import monitor
    m, _ = monitor(tmp_path, pytest.MonkeyPatch(), [{"id": "pc01", "name": "PC01", "host": "10.0.1.20", "checks": []},
                                                    {"id": "srv01", "name": "SRV01", "host": "10.0.5.10", "checks": []}])
    pc, srv = m.hosts["pc01"], m.hosts["srv01"]
    # As the report is kept: checks.nics = {"adapters": [...]} (owner, 12 Dec: "no MAC known" for every device).
    # A Hyper-V host's physical adapter has no address of its own (its vEthernet has it) but is the one that wakes.
    pc.agent_report = {"checks": {"nics": {"adapters": [{"name": "Wi-Fi", "mac": "00:11:22:33:44:01", "ips": ["10.0.1.21/24"]},
                                           {"name": "Ethernet", "mac": "00:11:22:33:44:02", "ips": ["10.0.1.20/24"]},
                                           {"name": "vEthernet (External)", "desc": "Hyper-V Virtual Ethernet Adapter", "mac": "00:15:5D:00:00:01", "virtual": True, "ips": ["10.0.1.22/24"]},
                                           {"name": "Ethernet 2", "desc": "Example Gigabit Network Connection", "mac": "00:11:22:33:44:04", "ips": []}]}}}
    assert m.wake_macs(pc) == ["00:11:22:33:44:02", "00:11:22:33:44:04"]
    m.agent_settings["hosts"].setdefault("pc01", {})["wol_mac"] = "00:11:22:33:44:99"
    assert m.wake_macs(pc) == ["00:11:22:33:44:99"]

    async def ifs():
        return [{"name": "eth0", "addresses": ["10.0.5.2/24"]}]
    m.interfaces = ifs
    r = asyncio.run(m.wake_route("10.0.5.10"))
    assert r["via"] == "rollcall" and r["broadcast"] == "10.0.5.255"
    # Not on Home Assistant's network: a live agent service there that runs Tools
    srv.agent_id, srv.agent_report = "a-srv", {"checks": {"nics": {"adapters": [{"name": "Ethernet", "mac": "00:11:22:33:44:03", "ips": ["10.0.1.5/24"]}]}}}
    m.live["a-srv"] = {"via": "ws"}
    m.live_ws_for = lambda h: object() if h is srv else None
    assert asyncio.run(m.wake_route("10.0.1.20")).get("error")        # it isn't running Tools
    m.agent_settings["hosts"].setdefault("srv01", {})["tools"] = True
    r = asyncio.run(m.wake_route("10.0.1.20"))
    assert r["via"] == "srv01" and r["broadcast"] == "10.0.1.255", r



def test_wake_goes_from_rollcall_and_computers_on_the_same_network(tmp_path):
    """Owner, 14 Dec: a wake from Rollcall didn't wake one computer, but sent from another computer on the same LAN it
    did. So it goes from Rollcall and from up to two computers there running Tools, never the one being woken."""
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_exceptions_report import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": k, "name": k.upper(), "host": f"10.0.1.{n}", "checks": []}
                                  for k, n in (("pc01", 20), ("pc02", 21), ("pc03", 22), ("srv01", 5))])
    for k, n in (("pc01", 20), ("pc02", 21), ("pc03", 22), ("srv01", 5)):
        h = m.hosts[k]
        h.agent_id = "a-" + k
        h.agent_report = {"checks": {"nics": {"adapters": [{"name": "Ethernet", "mac": f"00:11:22:33:44:{n:02d}",
                                                            "ips": [f"10.0.1.{n}/{16 if k == 'pc03' else 24}"]}]}}}
        m.agent_settings["hosts"].setdefault(k, {})["tools"] = True
    m.live_ws_for = lambda h: object()

    async def ifs():
        return [{"name": "eth0", "addresses": ["10.0.1.2/24"]}]
    m.interfaces = ifs
    r = asyncio.run(m.wake_routes("10.0.1.20", skip="pc01"))
    assert [x["via"] for x in r] == ["rollcall", "pc02", "srv01"]              # closest networks first, not PC01 itself
    assert {x["broadcast"] for x in r} == {"10.0.1.255"}
    assert asyncio.run(m.wake_route("10.0.1.20"))["via"] == "rollcall"

    sent = []

    async def wake(mac, route):
        sent.append((route["name"], mac))
        return {"ok": route["via"] != "srv01", "detail": "sent" if route["via"] != "srv01" else "SRV01 didn't answer"}
    m.wake = wake
    mp.setattr(main, "SUPERVISOR_TOKEN", "")                                  # outside Home Assistant: allowed
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            r = await c.post("/api/hosts/pc01/wake", json={})
            return r.status, await r.json()
    code, body = asyncio.run(go())
    assert code == 200, body
    assert sorted(n for n, _m in sent) == ["PC02", "Rollcall", "SRV01"]
    assert body["via"] == "Rollcall and PC02" and body["failed"] == ["SRV01"]
    # Kept on the device, and in its status, so its details say what woke it after a reload too (owner, 14 Dec)
    last = m.agent_settings["hosts"]["pc01"]["last_wake"]
    assert last["sent"] == ["Rollcall", "PC02"] and last["failed"] == ["SRV01"] and last["ok"] and body["last_wake"] == last
    assert m.snapshot()["hosts"][[x["key"] for x in m.snapshot()["hosts"]].index("pc01")]["last_wake"] == last
    mp.undo()

def test_whois_goes_to_the_registry():
    """Owner, 12 Dec: rdap.org answered 403. IANA's list says which registry holds a domain or range; Rollcall asks it
    directly (rdap.org only if that list can't be had), with a proper User-Agent."""
    dns = [[["com", "net"], ["https://rdap.registry.example/com/v1/"]], [["uk"], ["https://rdap.registry.example/uk/"]]]
    assert T.rdap_base(dns, "domain", "bing.com") == "https://rdap.registry.example/com/v1/"
    assert T.rdap_base(dns, "domain", "example.co.uk") == "https://rdap.registry.example/uk/"
    assert T.rdap_base(dns, "domain", "example.org") is None
    ip = [[["192.0.0.0/8"], ["https://rdap.rir.example/a/"]], [["192.0.2.0/24"], ["https://rdap.rir.example/b/"]]]
    assert T.rdap_base(ip, "ip", "192.0.2.5") == "https://rdap.rir.example/b/"     # the narrowest range wins
    assert "Rollcall" in T.UA["User-Agent"]
    r = asyncio.run(T.whois(None, "10.0.1.5"))
    assert not r["ok"] and "private" in r["detail"]                                # never sent anywhere


def test_mac_makers_from_wireshark_when_the_ieee_says_no():
    """Owner, 12 Dec: the IEEE answered 418 (it turns away programs it doesn't know). Wireshark's copy of the same
    list is read into the same shape."""
    manuf = "# Wireshark manuf\n00:00:0C\tCisco\tCisco Systems, Inc\n00:11:22\tExampleNet\n00:55:DA:00/28\tLonger\tA longer block\n"
    tab = T.parse_oui(T.manuf_to_csv(manuf))
    assert tab == {"00000C": "Cisco Systems, Inc", "001122": "ExampleNet"}
    assert "Rollcall" in T.OUI_UA["User-Agent"]


def test_virtual_machines_arent_offered_for_wake(tmp_path):
    """Owner, 12 Dec: a VM is started by its host, not by a magic packet, so it isn't listed or given a Wake button."""
    from test_exceptions_report import monitor
    m, _ = monitor(tmp_path, pytest.MonkeyPatch(), [{"id": "vm01", "name": "VM01", "host": "10.0.1.30", "checks": []}])
    vm = m.hosts["vm01"]
    vm.agent_report = {"virtual": "Hyper-V", "checks": {"nics": {"adapters": [{"name": "Ethernet", "mac": "00:15:5D:01:02:03", "ips": ["10.0.1.30/24"]}]}}}
    assert m.is_vm(vm)
