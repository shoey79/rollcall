"""Made-up agent reports for the docs' demo (tools/docs_screenshots.py). windows.json is a real Windows Server 2025
report with every name, address and serial replaced by stand-ins; each device below changes what it needs."""
from __future__ import annotations

import copy
import json
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
WIN = json.loads((HERE / "windows.json").read_text())


def iso(ago: float = 0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - ago))


def windows(name: str, ip: str, **over) -> dict:
    r = copy.deepcopy(WIN)
    r.update(hostname=name, fqdn=f"{name.lower()}.contoso.local", ips=[ip], collected=iso(30))
    r["boot_time"] = iso(12 * 86400 + 3600)
    r["uptime_s"] = 12 * 86400 + 3600
    r["last_patch"] = iso(6 * 86400)[:10]
    r["pending_reboot"] = False
    r["reboot_reasons"] = []
    r["cpu_pct"] = 7
    r["mem_total_mb"] = 16384
    r["mem_free_mb"] = 7400
    r["events"] = events(name)
    r["security"] = security(name)
    for c in r["checks"].get("certs", {}).get("certs", []):
        c["subject"] = f"CN={name}.contoso.local"
        c["names"] = [f"{name}.contoso.local"]
    if name == "WEB01":   # the RD web client: users on an older one, the newest on the test page (1.139)
        r["checks"]["rdweb"] = {"packages": [{"version": "2.1.0.0", "published": ["Test"]},
                                             {"version": "1.0.24.0", "published": ["Production"]}],
                                "module": "1.0.4", "production_set": True, "test_set": True}
    if name == "WEB01":
        z = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
        base = r["checks"]["certs"]["certs"][0]
        r["checks"]["certs"]["certs"] += [
            {**base, "thumbprint": "a1" * 20, "subject": "CN=intranet.contoso.local", "names": ["intranet.contoso.local"],
             "issuer": "CN=R11, O=Let's Encrypt", "template": "", "not_before": z(time.time() - 78 * 86400),
             "not_after": z(time.time() + 12 * 86400 + 3600), "used_by": ["IIS: Intranet"]},
            {**base, "thumbprint": "b2" * 20, "subject": "CN=remote.contoso.com", "names": ["remote.contoso.com"],
             "issuer": "CN=Sectigo RSA Domain Validation Secure Server CA", "template": "", "not_before": z(time.time() - 330 * 86400),
             "not_after": z(time.time() + 36 * 86400 + 3600), "used_by": ["RD Gateway"]}]
    for k, v in over.items():
        if k == "checks":
            r["checks"].update(v)
        else:
            r[k] = v
    return r


def dc(name: str, ip: str, partners: int = 2, scope_used: int = 88) -> dict:
    r = windows(name, ip, roles=["Domain controller", "DNS server", "DHCP server"],
                os="Microsoft Windows Server 2022 Standard (10.0.20348.2849)", os_build="10.0.20348.2849",
                disks=[{"name": "C:", "label": "System", "size_gb": 127.0, "free_gb": 51.0}])
    r["checks"].pop("iis", None)
    r["checks"].pop("machine_keys", None)
    r["checks"].pop("hyperv", None)
    r["fixes"].update(ldap_signing=2, ldap_binding=1, netlogon=1)
    r["checks"]["ad"] = {"replication": [], "partners": partners, "sysvol_shared": True, "netlogon_shared": True}
    r["checks"]["time"] = {"role": "pdc" if name == "DC01" else "dc", "target": "", "offset_s": 0.003, "error": "",
                           "source": "time.windows.com,0x9" if name == "DC01" else "DC01.contoso.local", "type": "NTP"}
    free = 254 - round(254 * scope_used / 100)
    r["checks"]["dhcp"] = [{"scope": "192.168.1.0", "name": "Office", "active": True, "in_use_pct": float(scope_used),
                            "free": free}]
    r["services"]["watched"] = [
        {"name": n, "display": d, "state": "Running", "start_mode": "Auto", "role": ro, "delayed": False}
        for n, d, ro in (("NTDS", "Active Directory Domain Services", "Domain controller"),
                         ("DNS", "DNS Server", "DNS server"), ("DHCPServer", "DHCP Server", "DHCP server"),
                         ("Netlogon", "Netlogon", "Domain controller"), ("kdc", "Kerberos Key Distribution Center", "Domain controller"),
                         ("DFSR", "DFS Replication", "Domain controller"), ("W32Time", "Windows Time", "Domain controller"))]
    return r


def fileserver(name: str, ip: str) -> dict:
    r = windows(name, ip, roles=["File server", "DFS Replication"],
                os="Microsoft Windows Server 2022 Standard (10.0.20348.2849)", os_build="10.0.20348.2849",
                disks=[{"name": "C:", "label": "System", "size_gb": 127.0, "free_gb": 60.2},
                       {"name": "D:", "label": "Data", "size_gb": 2048.0, "free_gb": 312.4}])
    for k in ("iis", "machine_keys", "hyperv"):
        r["checks"].pop(k, None)
    # DFS-R: last night's backup froze the VM, and its partners dropped and came back a few seconds later
    t0 = last_backup_start()
    z = lambda s: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0 + 6300 + s))  # noqa: E731  (FS01 in "File servers" at 01:45)
    partners = ["FS02", "FS03", "BR01", "BR02", "BR03", "BR04", "BR05"]
    ev = [{"id": 5014, "time": z(190 + i), "partner": p} for i, p in enumerate(partners[:2])]
    ev += [{"id": 5004, "time": z(200 + i), "partner": p} for i, p in enumerate(partners)]
    r["checks"]["dfsr"] = {"folders": [{"name": "Shares", "group": "Branch shares", "state": 4},
                                       {"name": "Profiles", "group": "Profiles", "state": 4}],
                           "service": "Running", "events": list(reversed(ev)), "errors": []}
    return r


def last_backup_start() -> float:
    """Midnight last night, local time: when the demo's nightly backup job starts."""
    lt = time.localtime()
    return time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))


def backup_windows() -> dict:
    """What a Veeam server's agent reports: 7 nights of two jobs, each VM's part of them. Last night FS02 failed."""
    z = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    out = []
    for d in range(7):
        start = last_backup_start() - d * 86400
        for i, vm in enumerate(["DC01", "DC02", "WEB01", "SQL01", "FS02"]):
            state = "Failed" if (d == 0 and vm == "FS02") else "Warning" if (d == 4 and vm == "SQL01") else "Success"
            out.append({"vm": vm, "job": "Servers nightly", "state": state, "start": z(start + i * 900),
                        "end": z(start + i * 900 + 700 + (d % 3) * 40)})
        for i, vm in enumerate(["FS01", "FS03"]):
            out.append({"vm": vm, "job": "File servers", "state": "Success", "start": z(start + 6300 + i * 2400),
                        "end": z(start + 6300 + i * 2400 + 2200)})
    return {"windows": out, "running": []}


def veeam(name: str, ip: str) -> dict:
    """A Veeam Backup & Replication server, with its jobs and backup windows."""
    z = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    t0 = last_backup_start()
    runs = lambda off: [z(t0 - d * 86400 + off) for d in range(6, -1, -1)]  # noqa: E731
    jobs = [{"source": "Backup & Replication", "id": "j1", "name": "Servers nightly", "type": "Backup", "result": "Failed",
             "finished": z(t0 + 4300), "last_success": z(t0 - 86400 + 4300), "runs": runs(0), "retry": False, "fails": 1,
             "detail": "FS02: Error: Failed to create VM snapshot. Timed out waiting for the operation to complete"},
            {"source": "Backup & Replication", "id": "j2", "name": "File servers", "type": "Backup", "result": "Success",
             "finished": z(t0 + 10900), "last_success": z(t0 + 10900), "runs": runs(6300)},
            {"source": "Backup & Replication", "id": "j3", "name": "Offsite copy", "type": "Backup Copy", "result": "Success",
             "finished": z(t0 + 14400), "last_success": z(t0 + 14400), "runs": runs(11000)}]
    r = windows(name, ip, roles=["Veeam Backup & Replication"])
    for k in ("iis", "machine_keys", "hyperv"):
        r["checks"].pop(k, None)
    r["checks"]["backups"] = {"jobs": jobs, "windows": backup_windows()}
    return r


def linux(name: str, ip: str) -> dict:
    return {
        "agent_version": "1.0.37", "os_family": "linux", "ps_version": "Python 3.12.3", "hostname": name,
        "fqdn": f"{name.lower()}.contoso.local", "collected": iso(40), "os": "Ubuntu 24.04.1 LTS (kernel 6.8.0-49-generic)",
        "os_build": "6.8.0-49-generic", "os_id": "ubuntu", "os_version_id": "24.04", "ips": [ip], "domain": "",
        "part_of_domain": False, "workstation": False, "virtual": "", "hw_vendor": "Synology", "hw_model": "DS923+",
        "uptime_s": 41 * 86400, "boot_time": iso(41 * 86400), "cpu_pct": 4, "load": [0.21, 0.18, 0.12],
        "mem_total_mb": 8192, "mem_free_mb": 5120, "pending_reboot": False, "updates_pending": 0, "security_updates": 0,
        "roles": ["Docker"], "disks": [{"name": "/", "label": "/dev/md0 (ext4)", "size_gb": 49.0, "free_gb": 31.5},
                                       {"name": "/volume1", "label": "/dev/vg1/volume_1 (btrfs)", "size_gb": 10800.0, "free_gb": 4210.0}],
        "services": {"watched": [], "stopped_auto": []}, "events": {"counts": {"Journal": {"critical": 0, "error": 0}}, "recent": []},
        "security": {"failed_logons": {"count": 0, "top": []}, "items": [], "admins": []}, "sessions": [], "errors": [],
        "checks": {}, "apps": [], "secrets": {"on": False},
    }


NETLOGON = ("This computer was not able to set up a secure session with a domain controller in domain CONTOSO due to the "
            "following:\nThere are currently no logon servers available to service the logon request.\nThis may lead to "
            "authentication problems. Make sure that this computer is connected to the network. If the problem persists, "
            "please contact your domain administrator.\n\nADDITIONAL INFO\nIf this computer is a domain controller for the "
            "specified domain, it sets up the secure session to the primary domain controller emulator in the specified "
            "domain. Otherwise, this computer sets up the secure session to any domain controller in the specified domain.")


def events(name: str) -> dict:
    """A day of event log errors and warnings for a demo server."""
    ev = {
        "FS01": [(3, "System", "Error", 5719, "NETLOGON", NETLOGON),
                 (5, "DFS Replication", "Warning", 5014, "DFSR", "The DFS Replication service is stopping communication with "
                  "partner DC02 for replication group Domain System Volume due to an error. The service will retry the connection "
                  "periodically.\n\nAdditional Information:\nError: 1726 (The remote procedure call failed.)"),
                 (9, "Application", "Error", 1000, "Application Error", "Faulting application name: backupclient.exe, version: "
                  "4.2.1.0\nFaulting module name: ntdll.dll, version: 10.0.20348.2849\nException code: 0xc0000005")],
        "DC01": [(2, "System", "Warning", 36887, "Schannel", "A fatal alert was received from the remote endpoint. The TLS "
                  "protocol defined fatal alert code is 46."),
                 (7, "Directory Service", "Warning", 2886, "ActiveDirectory_DomainService", "The security of this directory "
                  "server can be significantly enhanced by configuring the server to reject SASL (Negotiate, Kerberos, NTLM, or "
                  "Digest) LDAP binds that do not request signing.")],
        "WEB01": [(1, "System", "Error", 7031, "Service Control Manager", "The World Wide Web Publishing Service service "
                   "terminated unexpectedly. It has done this 1 time(s). The following corrective action will be taken in 60000 "
                   "milliseconds: Restart the service."),
                  (4, "Application", "Warning", 5011, "WAS", "A process serving application pool 'Intranet' suffered a fatal "
                   "communication error with the Windows Process Activation Service.")],
    }.get(name, [])
    recent = [{"time": iso(h * 3600), "log": lg, "level": lv, "id": i, "source": src, "message": msg} for h, lg, lv, i, src, msg in ev]
    counts = {}
    for x in recent:
        c = counts.setdefault(x["log"], {"critical": 0, "error": 0})
        if x["level"] == "Error":
            c["error"] += 1
    return {"since": iso(86400), "counts": counts or {"System": {"critical": 0, "error": 0}}, "recent": recent}


def security(name: str) -> dict:
    items = []
    if name == "DC01":
        items = [{"time": iso(2400), "id": 4740, "what": "Account locked out", "account": "CONTOSO\\jsmith", "group": None,
                  "by": "DC01$", "source": "PC14"},
                 {"time": iso(5 * 3600), "id": 4728, "what": "Added to a security group", "account": "CONTOSO\\svc_backup",
                  "group": "CONTOSO\\Backup Operators", "by": "CONTOSO\\admin", "source": None},
                 {"time": iso(9 * 3600), "id": 4720, "what": "User account created", "account": "CONTOSO\\temp.contractor",
                  "group": None, "by": "CONTOSO\\admin", "source": None}]
    fl = {"count": 14, "top": [{"account": "CONTOSO\\jsmith", "source": "PC14", "count": 9, "reason": "bad password",
                                "type": "network", "via": "Kerberos", "machine": "PC14"},
                               {"account": "administrator", "source": "198.51.100.23", "count": 5, "reason": "unknown user",
                                "type": "network", "via": "NTLM", "machine": ""}]} if name == "DC01" else {"count": 0, "top": []}
    admins = [{"account": "CONTOSO\\Domain Admins", "name": "Domain Admins", "domain": "CONTOSO", "type": "group", "source": "Domain",
               "sid": "S-1-5-21-1000000000-1000000000-1000000000-512", "disabled": False, "builtin": False},
              {"account": f"{name}\\Administrator", "name": "Administrator", "domain": name, "type": "user", "source": "Local",
               "sid": "S-1-5-21-2000000000-2000000000-2000000000-500", "disabled": True, "builtin": True}]
    return {"since": iso(86400), "failed_logons": fl, "items": items, "admins": admins}


def wordpress_sites() -> list:
    """Two WordPress sites on WEB01 (IIS), as the agent reports them."""
    return [{"site": "www.contoso.com", "path": "/", "dir": "C:\\inetpub\\contoso", "version": "6.7.1",
             "plugins": [{"slug": "litespeed-cache", "name": "LiteSpeed Cache", "version": "6.3.0.1"},
                         {"slug": "contact-form-7", "name": "Contact Form 7", "version": "6.0.1"},
                         {"slug": "wordpress-seo", "name": "Yoast SEO", "version": "24.0"},
                         {"slug": "old-gallery", "name": "Old Gallery", "version": "1.4.2"}],
             "themes": [{"slug": "twentytwentyfive", "name": "Twenty Twenty-Five", "version": "1.0"}]},
            {"site": "intranet.contoso.local", "path": "/", "dir": "C:\\inetpub\\intranet", "version": "6.7.1",
             "plugins": [{"slug": "contact-form-7", "name": "Contact Form 7", "version": "6.0.1"}],
             "themes": [{"slug": "twentytwentyfour", "name": "Twenty Twenty-Four", "version": "1.3"}]}]


# What wordpress.org says (latest versions, closed plugins), as Rollcall keeps it
WP_CORE = {"latest": "6.7.1"}
WP_INFO = {"plugin:litespeed-cache": {"latest": "6.5.4"}, "plugin:contact-form-7": {"latest": "6.0.2"},
           "plugin:wordpress-seo": {"latest": "24.0"},
           "plugin:old-gallery": {"latest": "1.4.2", "closed": "2024-06-12", "reason": "Security issue"},
           "theme:twentytwentyfive": {"latest": "1.0"}, "theme:twentytwentyfour": {"latest": "1.3"}}

# Known vulnerabilities on WEB01: real, public ones (7-Zip's Mark-of-the-Web bypass, on CISA's exploited list, and
# LiteSpeed Cache's privilege escalation), shaped as Rollcall's own lookups return them
VULNS = {"WEB01": [
    {"cve": "CVE-2025-0411", "score": 7.0, "exploited": True, "what": "7-Zip", "installed": "24.08", "fixed": "24.09",
     "source": "nvd", "title": "7-Zip Mark-of-the-Web bypass", "app": 2},
    {"cve": "CVE-2024-28000", "score": 9.8, "exploited": False, "what": "LiteSpeed Cache (plugin) on www.contoso.com",
     "installed": "6.3.0.1", "fixed": "6.4", "source": "wordfence", "site": "www.contoso.com", "item": "LiteSpeed Cache (plugin)",
     "title": "LiteSpeed Cache <= 6.3.0.1 - Unauthenticated Privilege Escalation",
     "ref": "https://www.wordfence.com/threat-intel/vulnerabilities/"}]}
