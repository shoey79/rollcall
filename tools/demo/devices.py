"""Made-up SNMP devices for the docs' demo (served by snmpd.py, read by Rollcall's own snmp.poll)."""
from __future__ import annotations

import time

SYS = "1.3.6.1.2.1.1"
IF = "1.3.6.1.2.1.2.2.1"
IFX = "1.3.6.1.2.1.31.1.1.1"


def system(descr, oid, name, location="Comms room", uptime_days=63):
    return {f"{SYS}.1.0": descr, f"{SYS}.2.0": ("oid", oid), f"{SYS}.3.0": ("ticks", uptime_days * 86400 * 100),
            f"{SYS}.5.0": name, f"{SYS}.6.0": location, "1.3.6.1.2.1.25.1.1.0": ("ticks", uptime_days * 86400 * 100)}


def ports(rows):
    """rows: (index, name, alias, up, speed_mbps, mac)"""
    o = {}
    for i, name, alias, up, speed, mac in rows:
        o.update({f"{IF}.2.{i}": name, f"{IF}.3.{i}": 6, f"{IF}.6.{i}": bytes.fromhex(mac.replace(":", "")),
                  f"{IF}.7.{i}": 1, f"{IF}.8.{i}": 1 if up else 2, f"{IF}.10.{i}": ("counter", 1000000 + i),
                  f"{IF}.14.{i}": ("counter", 0), f"{IF}.20.{i}": ("counter", 0),
                  f"{IFX}.1.{i}": name, f"{IFX}.6.{i}": ("counter64", 5000000 + i), f"{IFX}.15.{i}": ("gauge", speed),
                  f"{IFX}.18.{i}": alias})
    return o


def ups():
    A = "1.3.6.1.4.1.318.1.1.1"
    o = system("APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6 PN:apc_hw05_aos_696.bin)", "1.3.6.1.4.1.318.1.3.27", "UPS01")
    o.update(ports([(1, "eth0", "", True, 100, "00:c0:b7:12:34:56")]))
    o.update({f"{A}.1.1.1.0": "Smart-UPS 1500", f"{A}.1.1.2.0": "UPS01", f"{A}.1.2.1.0": "UPS 09.8 (ID20)",
              f"{A}.1.2.2.0": "03/14/2021", f"{A}.1.2.3.0": "AS2111000001", f"{A}.2.1.1.0": 2, f"{A}.2.1.2.0": ("ticks", 0),
              f"{A}.2.1.3.0": "05/02/2024", f"{A}.2.2.1.0": ("gauge", 100), f"{A}.2.2.2.0": ("gauge", 24),
              f"{A}.2.2.3.0": ("ticks", 47 * 6000), f"{A}.2.2.4.0": 1, f"{A}.2.2.5.0": 0, f"{A}.2.2.6.0": 0,
              f"{A}.3.2.1.0": ("gauge", 238), f"{A}.3.2.4.0": ("gauge", 50), f"{A}.3.2.5.0": 1,
              f"{A}.4.1.1.0": 2, f"{A}.4.2.1.0": ("gauge", 230), f"{A}.4.2.2.0": ("gauge", 50), f"{A}.4.2.3.0": ("gauge", 31),
              f"{A}.4.2.4.0": ("gauge", 2), f"{A}.7.2.1.0": 3, f"{A}.7.2.3.0": 1, f"{A}.7.2.4.0": "12/05/2026",
              f"{A}.7.2.6.0": 1, f"{A}.7.2.7.0": "06/11/2026"})
    return o


def printer():
    P = "1.3.6.1.2.1.43"
    o = system("HP Color LaserJet Pro M454dw", "1.3.6.1.4.1.11.2.3.9.1", "PRINTER01", "First floor, by the kitchen")
    o.update(ports([(1, "eth0", "", True, 1000, "a0:8c:fd:11:22:33")]))
    sup = [(1, "Black Cartridge HP W2030A", 3, 21, 2400, 1, 1), (2, "Cyan Cartridge HP W2031A", 3, 21, 2100, 1, 2),
           (3, "Magenta Cartridge HP W2033A", 3, 21, 2100, 1, 3), (4, "Yellow Cartridge HP W2032A", 3, 21, 2100, 1, 4),
           (5, "Imaging Drum", 9, 3, 100, 1, 0), (6, "Toner Collection Unit", 20, 4, 100, 1, 0)]
    levels = {1: 1630, 2: 290, 3: 1480, 4: 1200, 5: 72, 6: -3}
    colours = {1: "black", 2: "cyan", 3: "magenta", 4: "yellow"}
    for idx, name, typ, unit, mx, _, col in sup:
        o.update({f"{P}.11.1.1.3.1.{idx}": col, f"{P}.11.1.1.4.1.{idx}": 4 if typ == 20 else 3,
                  f"{P}.11.1.1.5.1.{idx}": typ, f"{P}.11.1.1.6.1.{idx}": name, f"{P}.11.1.1.7.1.{idx}": unit,
                  f"{P}.11.1.1.8.1.{idx}": mx, f"{P}.11.1.1.9.1.{idx}": levels[idx]})
    for i, c in colours.items():
        o[f"{P}.12.1.1.4.1.{i}"] = c
    o.update({"1.3.6.1.2.1.25.3.5.1.1.1": 3, "1.3.6.1.2.1.25.3.5.1.2.1": b"\x00",
              f"{P}.10.2.1.4.1.1": ("counter", 48213)})
    for idx, name, media, mx, lv in ((1, "Tray 1", "Plain", 50, 0), (2, "Tray 2", "A4 Plain", 250, 180),
                                     (3, "Tray 3", "A4 Plain", 550, 410)):
        o.update({f"{P}.8.2.1.9.1.{idx}": mx, f"{P}.8.2.1.10.1.{idx}": lv, f"{P}.8.2.1.12.1.{idx}": media,
                  f"{P}.8.2.1.13.1.{idx}": name})
    o[f"{P}.16.5.1.2.1.1"] = "Ready"
    o[f"{P}.16.5.1.2.1.2"] = "Cyan cartridge low"
    o[f"{P}.18.1.1.8.1.1"] = "Cyan Cartridge Low"
    return o


def firewall():
    V = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1"
    o = system("Sophos Firewall XGS 2300 (SFOS 21.0.1 MR-1)", "1.3.6.1.4.1.2604.5", "FW01", "Comms room")
    o.update(ports([(1, "Port1", "LAN", True, 1000, "7c:5a:1c:00:00:01"), (2, "Port2", "WAN", True, 1000, "7c:5a:1c:00:00:02"),
                    (3, "Port3", "DMZ", True, 1000, "7c:5a:1c:00:00:03"), (4, "Port4", "", False, 0, "7c:5a:1c:00:00:04"),
                    (5, "Port5", "Starlink", True, 1000, "7c:5a:1c:00:00:05"),
                    (21, "reds1", "Branch office RED", True, 100, "7c:5a:1c:00:00:21")]))
    for idx, name, descr, status, active in ((1, "Site2_IPsec", "To the warehouse", 1, 1), (2, "Site3_IPsec", "To the shop", 0, 1),
                                             (3, "Partner_IPsec", "Supplier's EDI link", 2, 1), (4, "Old_VPN", "", 0, 0)):
        o.update({f"{V}.2.{idx}": name, f"{V}.3.{idx}": descr, f"{V}.6.{idx}": 1, f"{V}.9.{idx}": status,
                  f"{V}.10.{idx}": active})
    # The rest of SFOS-FIREWALL-MIB: model, resources, services, licences, health
    S = "1.3.6.1.4.1.2604.5.1"
    o.update({f"{S}.1.1.0": "FW01", f"{S}.1.2.0": "XGS2300", f"{S}.1.3.0": "SFOS 21.0.1 MR-1-Build237", f"{S}.1.5.0": "1.0.0.512",
              f"{S}.1.6.0": "9.18.35", f"{S}.2.4.1.0": 245760, f"{S}.2.4.2.0": 38, f"{S}.2.5.1.0": 16384, f"{S}.2.5.2.0": 57,
              f"{S}.2.5.3.0": 8192, f"{S}.2.5.4.0": 2, f"{S}.2.6.0": 4, f"{S}.4.1.0": 0, f"{S}.9.1.0": 512, f"{S}.9.2.0": 468,
              f"{S}.9.3.1.2.1": ("gauge", 4320), f"{S}.9.3.1.2.2": ("gauge", 4290), f"{S}.9.4.1.2.1": 1, f"{S}.9.4.1.2.2": 1})
    for i in range(1, 22):
        o[f"{S}.3.{i}.0"] = 1 if i in (1, 2, 4, 9, 13) else 3        # POP3, IMAP, FTP, HA and Tomcat not used here
    soon = time.strftime("%b %d %Y", time.gmtime(time.time() + 24 * 86400))
    later = time.strftime("%b %d %Y", time.gmtime(time.time() + 300 * 86400))
    for i, st, date in ((1, 3, "Unlimited"), (2, 3, later), (3, 3, later), (4, 2, ""), (5, 3, soon), (6, 3, later), (7, 3, later)):
        o[f"{S}.5.{i}.1.0"], o[f"{S}.5.{i}.2.0"] = st, date
    # Each interface's addresses (IP-MIB ipAddressTable): the WAN, Starlink (carrier-grade NAT and IPv6) and the LAN
    import ipaddress
    A = "1.3.6.1.2.1.4.34.1"
    for addr, ifi, plen, origin in (("192.168.1.1", 1, 24, 2), ("2001:db8:5:7::1", 1, 64, 2), ("203.0.113.10", 2, 24, 4),
                                    ("100.80.17.42", 5, 10, 4), ("2001:db8:5:6:7e5a:1cff:fe00:5", 5, 64, 5),
                                    ("fe80::7e5a:1cff:fe00:5", 5, 64, 5)):
        b = ipaddress.ip_address(addr).packed
        idx = f"{1 if len(b) == 4 else 2}.{len(b)}." + ".".join(str(x) for x in b)
        o.update({f"{A}.3.{idx}": ifi, f"{A}.4.{idx}": 1, f"{A}.5.{idx}": ("oid", f"1.3.6.1.2.1.4.32.1.5.{ifi}.{idx}.{plen}"),
                  f"{A}.6.{idx}": origin, f"{A}.7.{idx}": 1})
    return o


def home_assistant(now_iso):
    """Home Assistant's device registry and states for a Pi-hole and a phone's Companion app."""
    devices = {"pihole1": {"id": "pihole1", "name": "Pi-hole", "manufacturer": "Pi-hole", "model": "Pi-hole v6",
                           "sw_version": "v6.0.4"},
               "phone1": {"id": "phone1", "name": "Pixel 9", "manufacturer": "Google", "model": "Pixel 9", "sw_version": "2025.12.1"}}
    ents, states = {"pihole1": [], "phone1": []}, {}

    def add(dev, eid, platform, state, unit="", name=None, category=None, **attrs):
        ents[dev].append({"entity_id": eid, "platform": platform, "entity_category": category,
                          "unique_id": f"{dev}/{eid.split('.', 1)[1]}"})
        a = {"friendly_name": name or eid.split(".", 1)[1].replace("_", " ").title(), **attrs}
        if unit:
            a["unit_of_measurement"] = unit
        states[eid] = {"state": str(state), "attributes": a, "last_changed": now_iso(3600), "last_updated": now_iso(60),
                       "last_reported": now_iso(60)}

    for eid, st, unit, name in (("switch.pi_hole", "on", "", "Pi-hole"), ("binary_sensor.pi_hole_status", "on", "", "Pi-hole Status"),
                                ("sensor.pi_hole_dns_queries", 48213, "queries", "Pi-hole DNS queries"),
                                ("sensor.pi_hole_ads_blocked", 6127, "ads", "Pi-hole Ads blocked"),
                                ("sensor.pi_hole_ads_percentage_blocked", 12.7, "%", "Pi-hole Ads percentage blocked"),
                                ("sensor.pi_hole_seen_clients", 37, "clients", "Pi-hole Seen clients"),
                                ("sensor.pi_hole_domains_blocked", 182404, "domains", "Pi-hole Domains blocked"),
                                ("update.pi_hole_core_update_available", "off", "", "Pi-hole Core update available")):
        add("pihole1", eid, "pi_hole", st, unit, name, installed_version="v6.0.4" if eid.startswith("update.") else None,
            latest_version="v6.0.4" if eid.startswith("update.") else None)
    for eid, st, unit, name in (("sensor.pixel_9_battery_level", 64, "%", "Pixel 9 Battery level"),
                                ("sensor.pixel_9_battery_state", "discharging", "", "Pixel 9 Battery state"),
                                ("sensor.pixel_9_charger_type", "none", "", "Pixel 9 Charger type"),
                                ("sensor.pixel_9_android_os_version", "16", "", "Pixel 9 Android OS version"),
                                ("sensor.pixel_9_android_os_security_patch", "2026-11-05", "", "Pixel 9 Android OS security patch"),
                                ("sensor.pixel_9_internal_storage", 41.5, "%", "Pixel 9 Internal storage"),
                                ("sensor.pixel_9_wifi_connection", "HomeNet", "", "Pixel 9 Wi-Fi connection"),
                                ("sensor.pixel_9_network_type", "wifi", "", "Pixel 9 Network type")):
        add("phone1", eid, "mobile_app", st, unit, name)
    return devices, ents, states


def terastation_syslog():
    """(seconds ago, message) from a Buffalo TeraStation, for its Logs tab's readings."""
    out = []
    for i in range(48):
        ago = i * 1800 + 120
        t0 = 40 + (i % 5) - (2 if i > 30 else 0)
        out.append((ago, f"<30>Dec 19 10:00:00 TS01 fanctld.sh: temp0={t0} temp1={t0 - 3} temp2={t0 - 4}"))
        out.append((ago + 5, "<30>Dec 19 10:00:00 TS01 fanctld.sh: fan0=slow->" + str(1040 + (i % 4) * 10)))
    for i in range(4):
        out.append((i * 21600 + 600, "<30>Dec 19 10:00:00 TS01 linkstation: [Success] Sync to ntp server"))
    out.append((5 * 3600, "<30>Dec 19 10:00:00 TS01 S40B_update_notifications.sh: version_is_latest"))
    out.append((7 * 3600, "<27>Dec 19 10:00:00 TS01 smbd[2211]: disk1: SMART attribute 197 (Current_Pending_Sector) is 0"))
    return out


def sophos_syslog():
    """(seconds ago, message) from a Sophos firewall: mail it quarantined or rejected, and attacks it stopped."""
    senders = [("offers@deals.example", "203.0.113.25", "NL", "Your invoice is overdue", "Spam"),
               ("no-reply@parcel.example", "198.51.100.14", "US", "Delivery failed: reschedule now", "Spam"),
               ("hr@payroll.example", "203.0.113.77", "RU", "Salary update 2026", "Phishing"),
               ("news@shop.example", "192.0.2.40", "DE", "Christmas sale ends tonight", "Bulk"),
               ("support@account.example", "198.51.100.61", "CN", "Password expires today", "Phishing"),
               ("billing@deals.example", "203.0.113.25", "NL", "Final notice", "Spam")]
    to = ["accounts@contoso.com", "j.smith@contoso.com", "info@contoso.com", "sales@contoso.com"]
    out = []
    for i in range(40):
        f, ip, cc, subj, why = senders[i % len(senders)]
        act = "Reject" if why == "Phishing" and i % 3 == 0 else "Quarantine"
        out.append((i * 1900 + 300, f'<30>device="SFW" date=2026-12-19 time=10:00:00 timezone="GMT" device_name="XGS2300" '
                    f'log_id=041101618001 log_type="Anti-Spam" log_component="SMTP" log_subtype="{why}" status="" priority=Notice '
                    f'from_email_address="{f}" to_email_address="{to[i % len(to)]}" email_subject="{subj}" '
                    f'quarantine_reason="{why}" spamaction="{act}" mailsize={4200 + i * 37} src_ip={ip} src_country_code={cc}'))
    for i in range(12):
        out.append((i * 6500 + 900, f'<28>device="SFW" date=2026-12-19 time=10:00:00 timezone="GMT" device_name="XGS2300" '
                    f'log_id=020804409001 log_type="IDP" log_component="Signatures" log_subtype="Drop" priority=Warning '
                    f'signature_msg="SERVER-WEBAPP PHP remote file include attempt" classification="Web Application Attack" '
                    f'rule_priority=1 src_ip=198.51.100.{20 + i} src_country_code=US dst_ip=192.168.1.30 dst_port=443 fw_rule_name="Web in"'))
    return out


def discovery_scan(known: dict) -> list:
    """A network scan's finds, as the probes would return them; discovery.classify guesses each one."""
    import discovery
    raw = [
        {"ip": "192.168.1.12", "ping": True, "ports": [135, 445, 1433, 3389], "dns": "sql01.contoso.local",
         "netbios": {"name": "SQL01", "workgroup": "CONTOSO", "mac": "00:15:5D:00:00:12"}},
        {"ip": "192.168.1.31", "ping": False, "ports": [135, 445, 3389], "dns": "",
         "netbios": {"name": "PC07", "workgroup": "CONTOSO", "mac": "00:00:5E:00:53:07"}},
        {"ip": "192.168.1.25", "ping": True, "ports": [22], "dns": "linux01.contoso.local"},
        {"ip": "192.168.1.30", "ping": True, "ports": [80, 139, 445, 873], "netbios": {"name": "TS01", "workgroup": "WORKGROUP"},
         "web": {"80": {"status": 200, "server": "lighttpd", "title": "TeraStation TS3400 - Web Admin"}}},
        {"ip": "192.168.1.41", "ping": True, "ports": [80],
         "snmp": {"descr": "APC Web/SNMP Management Card (MB:v4.5.1 PF:v2.5.0.6 PN:apc_hw21_aos_2.5.0.6.bin MN:AP9641 HR:05)",
                  "object_id": "1.3.6.1.4.1.318.1.3.27", "name": "UPS02", "location": "Comms room"},
         "web": {"80": {"status": 200, "server": "", "title": "Network Management Card"}}},
        {"ip": "192.168.1.61", "ping": True, "ports": [80], "sip": {"code": 404, "reason": "Not Found", "agent": "Cisco/SPA112-1.4.1(SR5)"},
         "web": {"80": {"status": 200, "server": "", "title": "Cisco SPA112 Configuration Utility"}}},
        {"ip": "192.168.1.71", "ping": True, "ports": [80, 443, 515, 631, 9100], "dns": "printer02.contoso.local",
         "web": {"80": {"status": 200, "server": "", "title": "HP Color LaserJet Pro M454dw"}}},
        {"ip": "192.168.1.90", "ping": True, "ports": [443], "web": {"443": {"status": 200, "server": "", "title": "UniFi Network"}}},
    ]
    out = []
    for d in raw:
        d = {"dns": "", "netbios": {}, "snmp": {}, "sip": {}, "web": {}, **d}
        d.update(discovery.classify(d))
        d["name"] = discovery.best_name(d)
        d["known"] = known.get(d["ip"])
        out.append(d)
    return sorted(out, key=lambda d: tuple(int(x) for x in d["ip"].split(".")))
