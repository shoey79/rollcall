"""Known-bad addresses for the compromise check (1.130, stage 4): abuse.ch's Feodo Tracker list of botnet controllers
(free, no key) and, with a free abuse.ch Auth-Key, ThreatFox's addresses from the last week. Matched with the
addresses agents' devices are connected to, and with firewall syslog as it arrives.
"""
from __future__ import annotations

import ipaddress
import re

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
# The documentation ranges (RFC 5737) count as outside: they never turn up on a real list, and tests use them
DOCS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![\d.])")


def public(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global or any(a in n for n in DOCS)


def from_feodo(doc) -> dict:
    """[{"ip_address", "port", "malware", "status", ...}] -> {ip: {"what", "src"}}."""
    out = {}
    for r in doc if isinstance(doc, list) else []:
        if isinstance(r, dict) and public(str(r.get("ip_address") or "")):
            out[str(r["ip_address"])] = {"what": f"{str(r.get('malware') or 'botnet')[:40]} botnet controller", "src": "Feodo Tracker"}
    return out


def from_threatfox(doc) -> dict:
    """{"data": [{"ioc": "1.2.3.4:443", "ioc_type": "ip:port", "malware_printable", "threat_type"}]} -> {ip: ...}."""
    out = {}
    rows = doc.get("data") if isinstance(doc, dict) else None
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict) or r.get("ioc_type") != "ip:port":
            continue
        ip = str(r.get("ioc") or "").rsplit(":", 1)[0]
        if public(ip):
            out[ip] = {"what": f"{str(r.get('malware_printable') or 'malware')[:40]} ({str(r.get('threat_type') or '').replace('_', ' ')[:30]})".replace(" ()", ""),
                       "src": "ThreatFox"}
    return out


def in_line(msg: str, bad: dict) -> list:
    """Known-bad addresses mentioned in one log line."""
    if not bad or not msg:
        return []
    return [ip for ip in dict.fromkeys(IPV4.findall(msg)) if ip in bad]


def inside(msg: str) -> list:
    """The private addresses in a log line (the device on your side of a connection)."""
    out = []
    for ip in dict.fromkeys(IPV4.findall(msg or "")):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if a.is_private and not a.is_loopback and not any(a in n for n in DOCS):
            out.append(ip)
    return out
