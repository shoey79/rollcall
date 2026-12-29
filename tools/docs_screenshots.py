#!/usr/bin/env python3
"""Make the screenshots in docs/images from a demo Rollcall (owner, 19 Dec: keep them up to date with the GUI).

    python tools/docs_screenshots.py [--keep] [--only NAME[,NAME...]] [--serve]

Builds Rollcall's own parts in one process with made-up devices, agents and history (CONTOSO stand-ins only: never
real names or addresses), serves the dashboard on 127.0.0.1, and photographs each page with headless Chrome
(Playwright). Nothing is pinged and nothing leaves this computer. --serve keeps it running to look at by hand.

Needs: pip install playwright aiohttp cryptography pyyaml regex; Chrome or Chromium (or `playwright install chromium`).
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import random
import secrets
import shutil
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "rollcall" / "app"
OUT = ROOT / "docs" / "images"
DEMO = Path(__file__).resolve().parent / "demo"
PORT = int(os.environ.get("SHOTS_PORT", "8199"))

TMP = Path(tempfile.mkdtemp(prefix="rollcall-shots-"))
os.environ.update({"PM_DB": str(TMP / "ping_monitor.db"), "PM_PORT": str(PORT), "PM_VERSION": "demo",
                   "PM_HA_API": "http://127.0.0.1:9/api", "PM_SUPERVISOR_API": "http://127.0.0.1:9", "PM_HA_WS": "ws://127.0.0.1:9/ws",
                   "TZ": "Europe/London"})
sys.path.insert(0, str(APP))
random.seed(7)

import main  # noqa: E402
import agents as agentslib  # noqa: E402

main.SUPERVISOR_TOKEN = ""      # everyone's an admin in the demo


class DemoHA(main.HomeAssistant):
    """Rollcall's own Home Assistant client, pointed at nothing (every call fails as it would without Home Assistant),
    with a few answers the demo needs: a network, a Pi-hole and a phone."""

    def __init__(self, session):
        super().__init__(session)
        self.devices, self.entities, self.states = {}, {}, {}

    async def registry(self):
        return {"devices": self.devices, "entities": self.entities}

    async def states_map(self):
        return self.states

    async def host_interfaces(self):
        return [{"name": "eth0", "addresses": ["192.168.1.250/24"], "primary": True}]

    async def get_json(self, path, *a, **k):
        return {"time_zone": "Europe/London"} if path == "/config" else None


def now_iso(ago: float = 0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime(time.time() - ago))


class Demo:
    def __init__(self, session):
        self.ha = DemoHA(session)
        opts = dict(main.DEFAULTS)
        opts.update({"admin_only_changes": False, "interval": 60, "ui_style": "new", "agent_actions": True,
                     "overview_cards": ["disks", "backups", "outages", "restarts", "replication", "agents", "signins", "vulns", "email",
                                        "firewall", "defender", "certs", "software", "patches", "support", "power", "printers", "dhcp", "vpn"]})
        self.opts = opts
        (TMP / "hosts.json").write_text(json.dumps(json.loads((DEMO / "hosts.json").read_text())))
        views = [{"id": "servers", "name": "Servers", "rules": [{"field": "name", "op": "regex", "value": "^(DC|FS|WEB|VBR|NAS)"}]},
                 {"id": "network", "name": "Network", "rules": [{"field": "name", "op": "regex", "value": "^(FW|SW|AP|UPS)"}]},
                 {"id": "office", "name": "Office", "rules": [{"field": "ip", "op": "in", "value": "192.168.1.60-192.168.1.130"}]}]
        main.VIEWS_PATH.write_text(json.dumps(main.clean_views(views)))
        self.store = main.Store(main.DB_PATH)
        self.m = main.Monitor(opts, self.store, self.ha)

        async def nothing(*a, **k):
            return None
        self.m.persist = self.m.dismiss = nothing
        self.agent = {}

    async def setup(self):
        m = self.m
        await m.attach_agents(main.AgentStore(main.AGENTS_PATH, main.AGENT_REPORTS))
        m.agent_settings["servers"] = {"inside": "http://192.168.1.250:8100", "outside": "https://rollcall.contoso.com:8100"}
        sys.path.insert(0, str(DEMO))
        import devices
        import reports as R
        self.ha.devices, self.ha.entities, self.ha.states = devices.home_assistant(now_iso)
        for name, ip, rep in (("DC01", "192.168.1.10", gpo_changes(R.dc("DC01", "192.168.1.10"))),
                              ("DC02", "192.168.1.11", R.dc("DC02", "192.168.1.11", scope_used=41)),
                              ("FS01", "192.168.1.20", R.fileserver("FS01", "192.168.1.20")),
                              ("WEB01", "192.168.1.30", {**R.windows("WEB01", "192.168.1.30", wordpress=R.wordpress_sites()), "pending_reboot": True}),
                              ("NAS01", "192.168.1.50", R.linux("NAS01", "192.168.1.50")),
                              ("VBR01", "192.168.1.40", R.veeam("VBR01", "192.168.1.40"))):
            await self.enrol(name, ip, rep)
        # Vulnerability data isn't downloaded in the demo: WEB01's come from reports.VULNS, the rest have none
        m.wpdata.core, m.wpdata.info = dict(R.WP_CORE, at=time.time()), {k: dict(v, at=time.time()) for k, v in R.WP_INFO.items()}
        m.vulnfeeds.info = {**m.vulnfeeds.info, "msrc_months": 24, "msrc_at": time.time() - 3600, "kev": 1484,
                            "kev_at": time.time() - 3600}    # as a Rollcall that has downloaded them shows
        m.vuln_findings = lambda h: [] if h.agent_id else None
        m.extra_findings = lambda h: [f for f in R.VULNS.get(h.name, [])]
        m.wp_findings = lambda h: [f for f in R.VULNS.get(h.name, []) if f.get("source") == "wordfence"]
        self.new_in_1144()
        await self.new_in_1146(R)
        for h in list(m.hosts.values()):
            if h.agent_id and h.agent_report:
                await m.reevaluate(h)
        self.statuses()
        await self.live_checks()
        self.history()
        try:
            main.AGENT_TLS.set(https=True, plain_http=True)   # no "turn on HTTPS" banner
        except Exception:  # noqa: BLE001
            pass
        await asyncio.to_thread(m.uptime_all)

    def new_in_1144(self):
        """1.144's parts: shared blips (three IR receivers on one access point), UniFi, a phone's newest patch, and
        the winget catalogue's matches for the demo's programs."""
        m, now = self.m, time.time()
        irs = ["ir-lounge", "ir-kitchen", "ir-bedroom"]
        m.blips.path = None   # nothing written
        for n, ago in enumerate((5.2, 3.9, 2.6, 1.4, 0.7)):        # days ago, a few seconds apart each time
            t = now - ago * 86400
            for i, k in enumerate(irs):
                m.blips.note_miss(k, t + i * 20, now)
                if n >= 2:
                    m.blips.mark_blip(k, t + i * 20)
        u = m.hosts["unifi"]
        ap1, ap2, sw = "f4:e2:c6:00:00:01", "f4:e2:c6:00:00:02", "f4:e2:c6:00:00:10"
        u.un_data = {"via": "both", "site": "default", "ms": 41, "read_at": int(now - 40), "events": [],
                     "devices": [{"mac": ap1, "name": "AP-LOUNGE", "model": "U6-Lite", "type": "uap", "ip": "192.168.1.6", "online": True, "uptime": 2 * 3600 + 410, "channels": [6, 44], "version": "6.6.77"},
                                 {"mac": ap2, "name": "AP-OFFICE", "model": "U6-Pro", "type": "uap", "ip": "192.168.1.3", "online": True, "uptime": 23 * 86400, "channels": [11, 36], "version": "6.6.77"},
                                 {"mac": sw, "name": "SW01", "model": "USW-24-PoE", "type": "usw", "ip": "192.168.1.2", "online": True, "uptime": 41 * 86400, "channels": [], "version": "7.1.26"}],
                     "clients": [{"mac": f"a4:cf:12:00:00:0{i}", "ip": f"192.168.1.9{i + 1}", "name": f"ir-{n}", "wired": False, "ap_mac": ap1, "sw_mac": "",
                                  "essid": "IoT", "channel": 6, "signal": -67 - i * 3, "since": now - 2 * 3600} for i, n in enumerate(("lounge", "kitchen", "bedroom"))]
                     + [{"mac": "3c:22:fb:00:00:01", "ip": "192.168.1.120", "name": "LAPTOP01", "wired": False, "ap_mac": ap2, "sw_mac": "", "essid": "Office", "channel": 36, "signal": -52, "since": now - 5 * 3600},
                        {"mac": "00:15:5d:00:00:10", "ip": "192.168.1.10", "name": "DC01", "wired": True, "ap_mac": "", "sw_mac": sw, "essid": "", "channel": None, "signal": None, "since": now - 9 * 86400},
                        {"mac": "b8:27:eb:00:00:01", "ip": "192.168.1.140", "name": "Living room TV", "wired": False, "ap_mac": ap1, "sw_mac": "", "essid": "IoT", "channel": 44, "signal": -58, "since": now - 3600},
                        {"mac": "da:a1:19:00:00:02", "ip": "192.168.1.141", "name": "Guest phone", "wired": False, "ap_mac": ap2, "sw_mac": "", "essid": "Guest", "channel": 36, "signal": -71, "since": now - 600}]}
        u.un_hist = [{"at": now - 0.7 * 86400 - 15, "what": "restarted", "dev": ap1, "dev_name": "AP-LOUNGE", "msg": "AP-LOUNGE restarted"},
                     {"at": now - 2 * 3600 - 400, "what": "channel", "dev": ap1, "dev_name": "AP-LOUNGE", "msg": "AP-LOUNGE changed channel (1, 44 to 6, 44)"}]
        for k in irs:
            m.hosts[k].blip_note = time.strftime("%H:%M", time.localtime(now - 0.7 * 86400)) + " with the other two: AP-LOUNGE restarted"
        # A phone's newest patch: Google's bulletin, as read in the background
        m.patches.cache[("android",)] = (now, {"patch": "2026-12-05", "build": "", "date": "", "android": "", "source": "Android security bulletin",
                                               "url": "https://source.android.com/docs/security/bulletin"}, "")
        # The winget catalogue (not downloaded in the demo): matches for the programs on the demo's Windows servers
        import types
        cat = {"google chrome": ("Google.Chrome", "Google Chrome", "143.0.7499.170", "", "143.0.7499.170"),
               "microsoft edge": ("Microsoft.Edge", "Microsoft Edge", "143.0.3650.96", "", "143.0.3650.96"),
               "7-zip": ("7zip.7zip", "7-Zip", "25.01", "", "25.01"), "notepad++": ("Notepad++.Notepad++", "Notepad++", "8.8.8", "", "8.8.8"),
               "microsoft visual c++ 2015": ("Microsoft.VCRedist.2015+.x64", "Visual C++ Redistributable (x64)", "14.50.35719.0", "", "14.50.35719.0"),
               "adobe acrobat reader": ("Adobe.Acrobat.Reader.64-bit", "Adobe Acrobat Reader (64-bit)", "25.001.20937", "", "25.001.20937"),
               "putty": ("PuTTY.PuTTY", "PuTTY", "0.83.0.0", "", "0.83.0.0")}
        m.winget = types.SimpleNamespace(match=lambda a: next((v for k, v in cat.items() if str(a.get("name") or "").lower().startswith(k)), None))

    async def new_in_1146(self, R):
        """Deployment groups: two workstations with agents, and two groups an admin made (nothing is built in)."""
        m, now = self.m, time.time()
        apps = lambda chrome, extra=(): [{"name": "Google Chrome", "version": chrome, "publisher": "Google LLC", "arch": "x64", "scope": "machine", "code": "{8A69D345}"},
                                         {"name": "Microsoft Edge", "version": "143.0.3650.96", "publisher": "Microsoft Corporation", "arch": "x64", "scope": "machine"},
                                         {"name": "Rollcall agent", "version": "2.1.14", "publisher": "Rollcall", "arch": "x64", "scope": "machine"}, *extra]
        for name, ip, sw in (("PC01", "192.168.1.101", apps("142.0.7444.176")),
                             ("LAPTOP01", "192.168.1.120", apps("143.0.7499.170", [{"name": "7-Zip 25.01 (x64)", "version": "25.01", "publisher": "Igor Pavlov", "arch": "x64", "scope": "machine"},
                                                                                     {"name": "LibreOffice 25.8.4.2", "version": "25.8.4.2", "publisher": "The Document Foundation", "arch": "x64", "scope": "machine"}]))):
            rep = R.windows(name, ip)
            rep.update(os="Microsoft Windows 11 Pro", workstation=True, apps=sw)
            await self.enrol(name, ip, rep)
        import types
        old = m.winget
        cat = {"Google.Chrome": ("Google.Chrome", "Google Chrome", "143.0.7499.170", "", "143.0.7499.170"),
               "7zip.7zip": ("7zip.7zip", "7-Zip", "25.01", "", "25.01"), "Notepad++.Notepad++": ("Notepad++.Notepad++", "Notepad++", "8.8.8", "", "8.8.8"),
               "TheDocumentFoundation.LibreOffice": ("TheDocumentFoundation.LibreOffice", "LibreOffice", "25.8.4", "", "25.8.4.2"),
               "PuTTY.PuTTY": ("PuTTY.PuTTY", "PuTTY", "0.83.0.0", "", "0.83.0.0"), "Mozilla.Firefox": ("Mozilla.Firefox", "Mozilla Firefox", "146.0.1", "", "146.0.1")}
        m.winget = types.SimpleNamespace(match=old.match, latest=lambda pid: (cat.get(pid) or (0, 0, None))[2],
                                         packages={i: v for i, v in enumerate(cat.values())})

        async def installer(pid, ver, arch, install, *_more):
            return {"app": pid, "version": ver, "arch": arch or "x64", "url": f"https://example.invalid/{pid}.msi", "sha256": "A" * 64, "itype": "msi", "args": "", "proc": ""}
        m._deploy_installer = installer

        async def nothing(keys):
            return 0
        m.messages_now = nothing
        keys = {h.name: k for k, h in m.hosts.items()}
        m.deploy.groups, m.deploy.packages = [], []
        vpn = m.deploy.put_package({"name": "Contoso VPN client", "version": "3.2.0.118", "kind": "msi", "detect": "Contoso VPN client"}, "admin")
        vpn["files"] = {"installer": {"name": "ContosoVPN-3.2.msi", "size": 24 * 1048576, "sha256": "8B17" + "0" * 56 + "04DD"},
                        "transform": {"name": "ContosoVPN.mst", "size": 12 * 1024, "sha256": "C" * 64}}
        drv = m.deploy.put_package({"name": "Label printer driver", "version": "7.4", "kind": "exe", "args": "/S /norestart", "detect": "Label printer driver"}, "admin")
        drv["files"] = {"installer": {"name": "LabelDrv_7.4.exe", "size": 61 * 1048576, "sha256": "C0DE" + "1" * 56 + "77A1"}}
        m.deploy.put({"name": "Baseline", "devices": [keys["PC01"], keys["LAPTOP01"]], "when": "window", "window": {"from": "19:00", "to": "07:00"},
                      "open": "idle", "pilot": True, "alert": True,
                      "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "keep"}, {"id": "7zip.7zip", "name": "7-Zip", "want": "keep"},
                               {"id": "TheDocumentFoundation.LibreOffice", "name": "LibreOffice", "want": "keep"},
                               {"id": f"pkg:{vpn['id']}", "name": "Contoso VPN client", "want": "keep"}]}, "admin", catalogue=m.deploy_package)
        srv = m.deploy.put({"name": "Server tools", "devices": [keys[n] for n in ("DC01", "FS01", "WEB01", "VBR01")], "when": "now", "open": "warn",
                            "apps": [{"id": "Notepad++.Notepad++", "name": "Notepad++", "want": "update"}, {"id": "PuTTY.PuTTY", "name": "PuTTY", "want": "uninstall"}]}, "admin")
        for n in ("DC01", "FS01", "WEB01", "VBR01"):   # their Uninstall keys, as the agent lists them
            for a in m.software(self.agent[n]["id"]).get("apps") or []:
                a.setdefault("code", "{" + a["name"].split()[0].upper() + "}")
        for g in m.deploy.groups:
            g["run_until"] = now + 600
        await m.deploy_tick(now)
        for a in m.actions.items:   # how far each has got, as their agents said
            if not a.get("deploy"):
                continue
            h = m.hosts.get(a["key"])
            if a["deploy"] == srv["id"] and h.name == "FS01":
                a.update(state="waiting", detail="Waiting for Notepad++ to be closed", updated=now - 3000)
            elif a["deploy"] == srv["id"] and h.name == "DC01":
                a.update(state="failed", detail="The installer ended with code 1603 (another installation was in progress)", updated=now - 1200)
            elif h.name == "PC01":
                a.update(state="running", detail="Installing Google Chrome 143.0.7499.170", updated=now - 30)
        for g in m.deploy.groups:
            g["run_until"] = 0
        m.deploy.save()

    async def live_checks(self):
        """Rollcall's own checks against made-up devices on this computer: SNMP (a UPS, a printer, a firewall) and
        SIP (an ATA's two lines). Each is pointed at 127.0.0.1 while it's checked, then given its address back."""
        import devices
        import snmpd
        for n, (key, oids) in enumerate((("ups01", devices.ups()), ("printer01", devices.printer()), ("fw01", devices.firewall()))):
            port = 16161 + n
            t = await snmpd.serve(oids, port)
            os.environ["PM_SNMP_PORT"] = str(port)
            await self.check_here(key, 2)
            t.close()
        for key in ("pihole", "phone-sam"):
            h = self.m.hosts[key]
            for sv in h.services:
                if sv.kind == "hadev":
                    sv.status, sv.last_check = "green", time.time()
                    res = await self.m.hadev_check(h, time.time())
                    sv.detail = res[2]
        await self.m.check(self.m.hosts["phone-sam"])    # never pinged: goes by its app's last report
        self.syslog("192.168.1.51", devices.terastation_syslog())
        self.syslog("192.168.1.1", devices.sophos_syslog())
        sips = [await snmpd.serve_sip(5060), await snmpd.serve_sip(5061)]
        await self.check_here("ata01", 1)
        for t in sips:
            t.close()

    def syslog(self, ip, lines):
        """Messages through Rollcall's own syslog receiver, each at its own time in the last day."""
        rx = main.sysloglib.Receiver(self.m.on_syslog)
        real = time.time
        now = real()
        try:
            for ago, msg in sorted(lines, key=lambda x: -x[0]):
                time.time = lambda t=now - ago: t
                rx.datagram_received(msg.encode(), (ip, 514))
        finally:
            time.time = real
        for store in (self.m.logs, self.m.fw, self.m.elogs, self.m.agentlog):
            store.flush()

    async def check_here(self, key, times):
        h = self.m.hosts[key]
        real = h.ip
        h.ip = "127.0.0.1"
        for _ in range(times):
            await self.m.check_services(h, time.time())
        h.ip = real

    def history(self):
        # DC health checks on DC01: one run from yesterday, all fine, and one this morning with DC02 unreachable
        import dchealth
        sys.path.insert(0, str(ROOT / "tests"))
        import test_dc_health as T
        good = [{"key": "dcdiag", "out": T.DCDIAG_OK}, {"key": "replsummary", "out": T.REPLSUM_OK},
                {"key": "showrepl", "out": "Repadmin: running command /showrepl against full DC localhost\n"},
                {"key": "queue", "out": T.QUEUE}, {"key": "fsmo", "out": T.FSMO}, {"key": "time", "out": T.W32TM},
                {"key": "dsgetdc", "out": T.NLTEST}]
        self.m.dch.add("dc01", "1111111111111111", time.time() - 26 * 3600, good, by="admin")
        bad = [dict(x) for x in good]
        bad[0]["out"], bad[1]["out"], bad[2]["out"] = T.DCDIAG_BAD, T.REPLSUM_BAD, T.SHOWREPL_BAD
        self.m.dch.add("dc01", "2222222222222222", time.time() - 2 * 3600, bad, by="admin")
        """A week of checks, every 10 minutes: up, with a few short drops, and CAM-DOOR down for the last 10 minutes."""
        now = time.time()
        for h in self.m.hosts.values():
            for i in range(7 * 144, 0, -1):
                ts = now - i * 600
                ok = not (h.name == "CAM-DOOR" and i <= 1) and not (h.name == "AP-OFFICE" and 300 < i < 303) \
                    and not (h.name == "PC01" and (i // 6) % 24 in (2, 3, 4) and i > 144)
                self.store.add(h.key, ts, ok, None if not ok else round(random.uniform(1.5, 6.0), 1))
        self.store.flush()
        import devices
        found = devices.discovery_scan(self.m.known_addresses())
        self.m.discovery.update(results=found, ranges="192.168.1.0/24", summary={
            "total": 254, "done": 254, "found": len(found), "started": now - 3 * 3600 - 52, "finished": now - 3 * 3600,
            "cancelled": False, "by": "admin", "running": False})
        # Failed sign-ins on DC01 over the last day: a few an hour, and a burst against "admin" from outside at 03:00
        dc = self.m.hosts.get("dc01")
        if dc:
            fl = []
            for i in range(24 * 12, 0, -1):
                ts = now - i * 300
                hr = time.localtime(ts).tm_hour
                burst = hr == 3
                n = random.choice([0, 0, 0, 1, 1, 2]) + (random.randint(6, 9) if burst else 0)
                if not n:
                    continue
                top = [{"account": "admin", "source": "203.0.113.14", "count": n - 1, "reason": "bad password", "type": "network",
                        "via": "NTLM", "machine": ""}] if burst else []
                top.append({"account": random.choice(["CONTOSO\\jsmith", "CONTOSO\\akhan", "CONTOSO\\svc_scan"]), "source": random.choice(["PC07", "PC14", "SRV01"]),
                            "count": 1 if burst else n, "reason": "bad password", "type": "network", "via": "Kerberos", "machine": ""})
                fl.append({"count": n, "filtered": 0, "alert": False, "top": top, "_rx": ts})
            dc.agent_history["failed_logons"] = fl
        # Graphs: a year of FS01's disks (D: growing towards full), and a day of CPU and memory for each agent device
        mt = self.m.metrics
        for i in range(365 * 4, 0, -1):
            ts = now - i * 6 * 3600
            grow = (365 * 4 - i) / (365 * 4)
            mt.record("fs01", ts, {"disk|D:|used": round(1380 + 330 * grow + 25 * math.sin(i / 9) + random.uniform(-4, 4), 1),
                                   "disk|D:|size": 2048.0, "disk|C:|used": round(64 + 4 * grow, 1), "disk|C:|size": 127.0})
        # ...and a few more drives growing at their own rates (key, volume, size, used 90 days ago, GB a day)
        for key, vol, size, start, rate in (("web01", "C:", 149.9, 92.6, 0.32), ("nas01", "volume1", 7450.0, 4800.0, 7.5),
                                            ("vbr01", "R:", 15360.0, 12100.0, 21.0), ("dc01", "C:", 127.0, 70.0, 0.04)):
            for i in range(90, -1, -1):
                mt.record(key, now - i * 86400, {f"disk|{vol}|used": round(start + rate * (90 - i) + random.uniform(-0.3, 0.3) * rate, 1),
                                               f"disk|{vol}|size": size})
        for key in ("dc01", "dc02", "fs01", "web01", "nas01"):
            for i in range(288, 0, -1):
                ts = now - i * 300
                busy = 1 if 9 <= time.localtime(ts).tm_hour < 18 else 0
                mt.record(key, ts, {"cpu": round(random.uniform(3, 9) + busy * random.uniform(4, 14), 1),
                                    "mem": round(52 + busy * 6 + random.uniform(-2, 2), 1)})
        if hasattr(mt, "flush"):
            mt.flush()
        self.m.agent_settings["red_log"] = [
            {"t": round(now - 17 * 3600), "tag": "ping_monitor_ap-office", "cleared": round(now - 16.9 * 3600)},
            {"t": round(now - 9 * 3600), "tag": "ping_monitor_fs01__disk", "cleared": round(now - 8 * 3600)},
            {"t": round(now - 600), "tag": "ping_monitor_cam-door"}]

    async def enrol(self, name: str, ip: str, report: dict):
        m = self.m
        # The agents in the pictures are up to date: their versions come from the agent scripts themselves
        report = {**report, "agent_version": agent_version(report.get("os_family", "windows"))}
        token = secrets.token_urlsafe(32)
        info = {"hostname": name, "fqdn": report.get("fqdn"), "ips": [ip], "os": report["os"],
                "agent_version": report["agent_version"], "os_family": report.get("os_family", "windows"), "agent_kind": ""}
        _, rec = m.agents.request(info, token, ip)
        agent = await m.approve_agent(rec["id"])
        await m.receive_report(agent, report, ip, None, "http")
        self.agent[name] = agent

    def statuses(self):
        for h in self.m.hosts.values():
            down = h.name in ("CAM-DOOR",)
            h.status = "red" if down else "green"
            h.ip = h.host if h.host[0].isdigit() else None
            h.latency = None if down else round(random.uniform(1.5, 6.0), 1)
            h.last_check = time.time() - random.randint(5, 50)
            h.failures = 2 if down else 0
            h.fail_since = time.time() - 600 if down else None
        u = self.m.hosts.get("unifi")
        if u and u.un_data:   # its check as a read of it gives
            import unifi
            for sv in u.services:
                ok, ms, detail = unifi.evaluate(u.un_data)
                sv.status, sv.detail, sv.latency, sv.last_check = "green", detail, ms, time.time() - 30


async def serve(demo: Demo):
    access = main.Access(demo.opts, demo.ha)
    app = main.build_app(demo.m, access, None)
    runner = main.web.AppRunner(app, access_log=None)
    await runner.setup()
    await main.web.TCPSite(runner, "127.0.0.1", PORT).start()
    return runner


def gpo_changes(rep: dict) -> dict:
    """DC01 saw a few Group Policy changes (1.144): from its Security log, as the agent reports them."""
    t = lambda h: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - h * 3600))  # noqa: E731
    rep["checks"]["gpo_changes"] = {"audit": True, "items": [
        {"time": t(2.2), "id": 5136, "what": "edited", "gpo": "Default Domain Policy", "guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "target": "", "by": "CONTOSO\\admin"},
        {"time": t(2.1), "id": 5136, "what": "links changed", "gpo": "Workstation Baseline", "guid": "", "target": "OU=Laptops,OU=Computers,DC=contoso,DC=local", "by": "CONTOSO\\admin"},
        {"time": t(30), "id": 5137, "what": "created", "gpo": "Workstation Baseline", "guid": "{6AC1786C-016F-11D2-945F-00C04FB984F9}", "target": "", "by": "CONTOSO\\admin"},
        {"time": t(170), "id": 5136, "what": "edited", "gpo": "Default Domain Controllers Policy", "guid": "{6AC1786C-016F-11D2-945F-00C04FB984F8}", "target": "", "by": "CONTOSO\\admin"}]}
    return rep


def agent_version(os_family: str) -> str:
    import re
    f, rx = (("rollcall-agent.py", r'AGENT_VERSION = "([^"]+)"') if os_family == "linux" else
             ("RollcallAgent.ps1", r"\$AgentVersion = '([^']+)'"))
    return re.search(rx, (APP / "agent" / f).read_text(encoding="utf-8")).group(1)


SHOTS = {}


def shot(name):
    def reg(fn):
        SHOTS[name] = fn
        return fn
    return reg


@shot("dashboard")
async def _dashboard(page):
    await page.goto(f"http://127.0.0.1:{PORT}/")
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(2500)
    await page.screenshot(path=str(OUT / "dashboard.png"), full_page=False)


async def home(page):
    if not page.url.startswith(f"http://127.0.0.1:{PORT}/"):
        await page.goto(f"http://127.0.0.1:{PORT}/")
    else:
        await page.reload()
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(1500)


async def menu(page, item):
    await page.click("#menuBtn")
    await page.wait_for_timeout(300)
    await page.click(f"#{item}")
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(1200)


async def device(page, key, tab=None, side=None):
    """Open a device's page as a click on it would; tab: an agent tab's key; side: a side-menu tab by its name."""
    await home(page)
    await page.evaluate(f"openDevice({json.dumps(key)})")
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(1500)
    if tab:
        await page.evaluate(f"showDetTab({json.dumps(tab)})")
        await page.wait_for_timeout(800)
    if side:
        # by the tab itself, not where it is on screen (the page's header can sit over it mid-scroll)
        await page.evaluate("""t => { const b = [...document.querySelectorAll('#detTabs button')].find(x => x.textContent.trim().startsWith(t));
            if (!b) throw new Error('no tab ' + t); b.click(); }""", side)
        await page.wait_for_load_state("networkidle")
        await page.wait_for_timeout(1200)


async def save(page, name, selector=None, clip=None):
    target = OUT / f"{name}.png"
    if selector:
        await page.locator(selector).first.screenshot(path=str(target))
    else:
        await page.screenshot(path=str(target), clip=clip)


@shot("overview-cards")
async def _overview_cards(page):
    await home(page)
    sec = page.locator("section.ov-sec:has(h2:text-is('Keep an eye on'))")
    await sec.scroll_into_view_if_needed()
    await page.wait_for_timeout(500)
    await save(page, "overview-cards", selector="section.ov-sec:has(h2:text-is('Keep an eye on'))")


@shot("overview-more")
async def _overview_more(page):
    await home(page)
    await page.wait_for_timeout(1500)
    await page.mouse.move(2, 2)
    await save(page, "overview-more", selector="section.ov-sec:has(h2:text-is('Keep an eye on'))")


@shot("settings-overview")
async def _settings_overview(page):
    await home(page)
    await menu(page, "settingsBtn")
    await page.locator("#stTabs >> text=Dashboard and access").first.click()
    await page.wait_for_timeout(1500)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await page.set_viewport_size({"width": 1400, "height": 1700})
    await page.wait_for_timeout(600)
    await save(page, "settings-overview", "dialog[open] .st-sec:has(h4:text-is('Overview: Keep an eye on'))")


@shot("overview-more-window")
async def _overview_more_window(page):
    await home(page)
    await page.locator("[data-ovopen='patches'][data-ovstate='ok']").first.click()
    await page.wait_for_timeout(1200)
    await page.mouse.move(5, 5)
    await save(page, "overview-more-window", "#ovDlg")


@shot("deploy-group")
async def _deploy_group(page):
    await home(page)
    await page.evaluate("dpOpen()")
    await page.wait_for_timeout(900)
    await save(page, "deploy-groups", "#dpDlg")
    await page.locator("[data-dpg]").first.click()
    await page.wait_for_timeout(600)
    await save(page, "deploy-group", "#dpDlg")
    await page.locator("[data-dpedit]").click()
    await page.wait_for_timeout(1200)
    await page.set_viewport_size({"width": 1400, "height": 1300})
    await page.wait_for_timeout(500)
    await save(page, "deploy-edit", "#dpDlg")
    await page.locator("[data-dpcancel]").click()
    await page.wait_for_timeout(300)
    await page.locator("[data-dpback]").click()
    await page.locator("[data-dptab='pkgs']").click()
    await page.wait_for_timeout(500)
    await page.set_viewport_size({"width": 1400, "height": 900})
    await save(page, "deploy-installers", "#dpDlg")
    await page.locator("[data-pkgedit]").first.click()
    await page.wait_for_timeout(500)
    await page.set_viewport_size({"width": 1400, "height": 1300})
    await save(page, "deploy-installer", "#dpDlg")


@shot("vulns-program")
async def _vulns_program(page):
    await home(page)
    await page.locator("[data-ovopen='vulns'][data-ovprog]").first.click()
    await page.wait_for_timeout(1200)
    await page.mouse.move(5, 5)
    await save(page, "vulns-program", "#ovDlg")


@shot("overview-window")
async def _overview_window(page):
    await home(page)
    await page.locator("[data-ovopen='backups'][data-ovstate]").first.click()
    await page.wait_for_timeout(1200)
    await page.mouse.move(5, 5)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "overview-window", selector="#ovDlg")


@shot("rdweb")
async def _rdweb(page):
    await device(page, "web01", side="Software")
    sec = page.locator(".sect:has(> h3:text-is('RD web client')):visible").first
    await sec.scroll_into_view_if_needed()
    await page.wait_for_timeout(500)
    await save(page, "rdweb", selector=".sect:has(> h3:text-is('RD web client')):visible")


@shot("selfservice")
async def _selfservice(page):
    """Manage > Self Service. The demo has no workstations, so its computers are shown as workstations here."""
    await home(page)
    hosts = await page.evaluate("data.hosts.map(h => ({key: h.key, name: h.name}))")
    comps = [{"key": h["key"], "name": h["name"], "group": "Office 2" if i % 2 else "", "workstation": True, "chosen": False,
              "why": "", "tray": "1.0.0"} for i, h in enumerate(hosts[:8])]
    info = {"cfg": {"on": True, "groups": [], "hosts": [comps[0]["key"]], "allow": ["restart", "updates", "chrome", "edge", "defender_update",
                                                                                     "defender_scan", "updates_check", "gp_refresh", "net_fix", "sfc_scan", "software"],
                    "limit": 5, "apps": {}},
            "allow": [{"key": k, "label": v} for k, v in main.sslib.ALLOW], "groups": ["Office 2"], "computers": comps, "on_count": 1,
            "fixed_week": 41, "failed_week": 6, "min_agent": "2.1.0",
            "gap": [{"name": "Google Chrome", "to": "158.0", "below": 24, "in_sc": 0, "how": "sc"},
                    {"name": "Adobe Acrobat Reader", "to": "25.3", "below": 11, "in_sc": 11, "how": "detect"}],
            "presses": [{"key": comps[0]["key"], "name": comps[0]["name"], "user": "jsmith", "at": time.time() - 600, "kind": "updates",
                         "words": "installed Windows updates", "state": "done", "detail": ""}]}
    await page.route("**/api/selfservice", lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(info)))
    await menu(page, "ssBtn")
    await page.wait_for_selector("#ssBody #ssOn")
    if os.environ.get("SS_CLICK"):   # (a check of the selection buttons, not part of the picture)
        n = "() => document.querySelectorAll('#ssBody [data-sshost]:checked').length"
        got = {"start": await page.evaluate(n)}
        await page.uncheck("[data-ssallow=defender_scan]")
        opts = await page.evaluate("[...document.querySelectorAll('#ssTab option')].map(o => o.value).filter(Boolean)")
        await page.select_option("#ssTab", opts[0])
        await page.click("[data-sstab=add]"); got["added"] = await page.evaluate(n)
        got["note"] = await page.inner_text("#ssNote")
        await page.click("[data-sstab=remove]"); got["removed"] = await page.evaluate(n)
        got["scan_still_off"] = not await page.is_checked("[data-ssallow=defender_scan]")
        await page.click("[data-sstab=add]")
        await page.click("#ssClear"); got["cleared"] = await page.evaluate(n)
        await page.click("#ssUndo"); got["undone"] = await page.evaluate(n)
        await page.fill("#ssFind", "DC0"); got["found"] = await page.evaluate("document.querySelectorAll('#ssBody [data-sshost]').length")
        got["focus_kept"] = await page.evaluate("document.activeElement.id")
        await page.fill("#ssFind", ""); await page.check("#ssOnly"); got["only"] = await page.evaluate("document.querySelectorAll('#ssBody [data-sshost]').length")
        print("SS_CLICK", json.dumps(got))
        return
    await save(page, "selfservice", selector="#ssDlg")


@shot("pause")
async def _pause(page):
    await device(page, "fs01")
    await page.locator("[data-dpause]:visible").first.click()
    await page.wait_for_timeout(500)
    await page.fill("#pauseWhy", "patching")
    await page.check("#pauseHold")   # the no-time-limit tick is left off, so the time limit shows
    await page.mouse.move(0, 0)
    await save(page, "pause", selector="#pauseDlg")
    await page.check("#pauseOpen")
    await page.wait_for_timeout(200)
    await save(page, "pause-open", selector="#pauseDlg")


@shot("dc-health")
async def _dc_health(page):
    await device(page, "dc01", tab="roles")
    await page.locator("[data-dch]:visible").first.click()
    await page.wait_for_timeout(1200)
    await page.mouse.move(0, 0)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "dc-health", selector="#dchDlg")
    await page.locator("#dchDlg [data-dchout$=':replsummary']").first.click()
    await page.wait_for_timeout(1200)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "dc-health-output", selector="#alogDlg")


@shot("details")
async def _details(page):
    await device(page, "dc01")
    await save(page, "details")


@shot("add")
async def _add(page):
    await home(page)
    await menu(page, "addHost")
    await page.fill("#fName", "SRV02")
    await page.fill("#fHost", "192.168.1.25")
    await page.wait_for_timeout(400)
    await page.click("#dlg .dtabs button:has-text('Checks')")
    await page.fill("#presetFilter", "windows")
    await page.wait_for_timeout(500)
    for label in ("Remote Desktop", "SQL Server"):
        loc = page.locator(f"#dlg label:visible:has-text('{label}')").first
        if await loc.count():
            await loc.click()
    await page.wait_for_timeout(600)
    await save(page, "add", "#dlg")


@shot("agents")
async def _agents(page):
    await home(page)
    await menu(page, "agentsBtn")
    await save(page, "agents", "dialog[open]")


@shot("settings")
async def _settings(page):
    await home(page)
    await menu(page, "settingsBtn")
    await page.wait_for_timeout(600)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "settings", "dialog[open]")


@shot("search")
async def _search(page):
    await home(page)
    await page.evaluate("document.querySelector('[data-sdtab=\"all\"]') && document.querySelector('[data-sdtab=\"all\"]').click()")
    await page.wait_for_timeout(600)
    await page.fill("#filter", "7-zip")
    await page.dispatch_event("#filter", "input")
    await page.wait_for_timeout(1800)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "search", clip={"x": 230, "y": 0, "width": 1170, "height": 560})


@shot("blips")
async def _blips(page):
    await home(page)
    sec = page.locator(".panel:has(h2:has-text('Missing checks together'))").first
    await sec.scroll_into_view_if_needed()
    await page.wait_for_timeout(400)
    await save(page, "blips", selector=".panel:has(h2:has-text('Missing checks together'))")


@shot("ir-device")
async def _ir_device(page):
    await device(page, "ir-lounge")
    await save(page, "ir-device")


@shot("unifi")
async def _unifi(page):
    await device(page, "unifi", side="UniFi")
    await save(page, "unifi")


@shot("gpo-changes")
async def _gpo(page):
    await device(page, "dc01", tab="domain")
    await page.wait_for_timeout(500)
    await save(page, "gpo-changes", selector=".sect:has(> h3:text-is('Group Policy changes')):visible")


@shot("privileged")
async def _privileged(page):
    await device(page, "dc01", tab="security")
    await page.wait_for_timeout(500)
    await save(page, "privileged", selector=".sect:has(> h3:text-is('Privileged access')):visible")


@shot("app-updates")
async def _app_updates(page):
    await home(page)
    await menu(page, "settingsBtn")
    await page.wait_for_timeout(600)
    await page.evaluate("""() => { const b = [...document.querySelectorAll('dialog[open] button, dialog[open] [role=tab]')].find(x => /Vulnerabilities and software/.test(x.textContent));
        if (!b) throw new Error('no software tab'); b.click(); }""")
    await page.wait_for_timeout(800)
    f = page.locator(".st-apppick").first
    await f.scroll_into_view_if_needed()
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "app-updates", selector=".st-f:has(.st-apppick)")


@shot("ha")
async def _ha(page):
    await device(page, "pihole", side="Home Assistant")
    await save(page, "ha")


@shot("phone")
async def _phone(page):
    await device(page, "phone-sam", side="Home Assistant")
    await save(page, "phone")


@shot("syslog")
async def _syslog(page):
    await device(page, "ts01", side="Logs")
    await save(page, "syslog")


@shot("firewall-email")
async def _fwmail(page):
    await page.set_viewport_size({"width": 1600, "height": 1000})
    await device(page, "fw01", side="Logs")
    await page.locator("button:has-text('Email')").first.click()
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(1000)
    await save(page, "firewall-email")
    await page.set_viewport_size({"width": 1400, "height": 1000})


@shot("events")
async def _events(page):
    await device(page, "fs01", tab="events")
    await page.get_by_text("System and application errors", exact=False).first.click()
    await page.wait_for_timeout(500)
    await page.locator("text=This computer was not able").first.click()
    await page.wait_for_timeout(700)
    await save(page, "events")


@shot("security-filter")
async def _secfilter(page):
    await device(page, "dc01", tab="security")
    row = page.locator("tr:has-text('User account created')").first
    await row.locator("button:has-text('Filter')").first.click()
    await page.wait_for_timeout(900)
    await save(page, "security-filter", "dialog[open] >> nth=-1")


@shot("search-logs")
async def _searchlogs(page):
    await home(page)
    await menu(page, "lgBtn")
    await page.wait_for_timeout(1500)
    await save(page, "search-logs", "dialog[open]")


@shot("vulnerabilities")
async def _vulns(page):
    await device(page, "web01", tab="vulns")
    await save(page, "vulnerabilities")


@shot("wordpress")
async def _wordpress(page):
    await device(page, "web01", tab="wordpress")
    await save(page, "wordpress")


@shot("graphs")
async def _graphs(page):
    await device(page, "fs01", tab="storage")
    fold = page.locator(".sect.fold:has(> h3:text-is('Disks')):visible > h3")   # folded in some versions
    if await fold.count():
        await fold.first.click()
        await page.wait_for_timeout(500)
    await page.evaluate("""() => { const b = document.querySelector('#detBody [data-mtoggle="disk:D:"]'); if (!b) throw new Error('no D: graph'); b.click(); }""")
    await page.wait_for_timeout(1200)
    yr = page.locator("button:has-text('1 year'), button:has-text('Year'), button:has-text('365')")
    if await yr.count():
        await yr.first.click()
        await page.wait_for_timeout(1500)
    await save(page, "graphs")


@shot("backup-window")
async def _backup_window(page):
    await device(page, "fs01")
    await save(page, "backup-window", selector=".sect:has(> h3:text-is('Backup window')):visible")


@shot("backup-dfsr")
async def _backup_dfsr(page):
    await device(page, "fs01", tab="roles")
    box = page.locator(".sect:has(> h3:text-is('DFS Replication')):visible").first
    if "fold" in (await box.get_attribute("class") or ""):
        await box.locator("> h3").click()
        await page.wait_for_timeout(500)
    await save(page, "backup-dfsr", selector=".sect:has(> h3:text-is('DFS Replication')):visible")


@shot("discovery")
async def _discovery(page):
    await home(page)
    await page.evaluate("openDiscovery()")
    await page.wait_for_load_state("networkidle")
    await page.wait_for_timeout(1200)
    await page.evaluate("document.activeElement && document.activeElement.blur()")
    await save(page, "discovery", selector="dialog[open] .dlg, dialog[open]")


@shot("snmp")
async def _snmp(page):
    await device(page, "ups01", side="SNMP")
    await save(page, "snmp")


@shot("printer")
async def _printer(page):
    await device(page, "printer01", side="SNMP")
    await save(page, "printer")


@shot("firewall")
async def _firewall(page):
    await device(page, "fw01", side="SNMP")
    await save(page, "firewall")


@shot("firewall-more")
async def _firewall_more(page):
    await device(page, "fw01", side="SNMP")
    sec = page.locator(".sect:has(> h3:text-is('Licences')):visible").first
    await sec.scroll_into_view_if_needed()
    await save(page, "firewall-more")


@shot("sip")
async def _sip(page):
    await device(page, "ata01")
    await save(page, "sip")


async def photograph(only):
    from playwright.async_api import async_playwright
    exe = next((p for p in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser") if Path(p).exists()), None)
    async with async_playwright() as p:
        browser = await p.chromium.launch(executable_path=exe) if exe else await p.chromium.launch()
        ctx = await browser.new_context(viewport={"width": 1400, "height": 1000}, device_scale_factor=1.25,
                                        color_scheme="light", timezone_id="Europe/London", locale="en-GB")
        page = await ctx.new_page()
        for name, fn in SHOTS.items():
            if only and name not in only:
                continue
            await fn(page)
            print("made", name)
        await browser.close()


async def run(args):
    session = main.ClientSession(timeout=main.ClientTimeout(total=2))
    demo = Demo(session)
    await demo.setup()
    runner = await serve(demo)
    try:
        if args.serve:
            print(f"Demo on http://127.0.0.1:{PORT}/ (Ctrl+C to stop)")
            while True:
                await asyncio.sleep(3600)
        await photograph(set(args.only.split(",")) if args.only else None)
    finally:
        await runner.cleanup()
        await session.close()
        if not args.keep:
            shutil.rmtree(TMP, ignore_errors=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--serve", action="store_true")
    asyncio.run(run(ap.parse_args()))
