"""Tools (owner, 12 Dec): the things IT people reach for while looking into a problem, run from Rollcall itself or
from a device's agent service on another network. Ping, traceroute, a port check, a web page and its certificate,
an SNMP test, Wake-on-LAN, a subnet calculator, reverse DNS and whois (RDAP), and a MAC address's maker.

Everything here only reads or asks; nothing is stored beyond the answer (the MAC makers' list aside, which is the
IEEE's public list, kept for a month). Who may run what, and how often, is decided in main.py.
"""
from __future__ import annotations

import asyncio
import csv
import gzip
import io
import ipaddress
import re
import socket
import ssl
import time
from pathlib import Path

HOST_RX = re.compile(r"^[A-Za-z0-9._:-]{1,253}$")
MAC_RX = re.compile(r"^[0-9A-Fa-f]{2}([:\-.]?[0-9A-Fa-f]{2}){5}$")


def clean_host(v) -> str:
    v = str(v or "").strip()
    if not HOST_RX.match(v) or v.startswith(("-", ".")):
        raise ValueError("not a host name or address")
    return v


def clean_mac(v) -> str:
    """'aa-bb-cc-dd-ee-ff', 'AABB.CCDD.EEFF', ... -> 'AA:BB:CC:DD:EE:FF'."""
    v = str(v or "").strip()
    if not MAC_RX.match(v):
        raise ValueError("not a MAC address (six pairs of hex digits)")
    h = re.sub(r"[^0-9A-Fa-f]", "", v).upper()
    if h in ("000000000000", "FFFFFFFFFFFF"):
        raise ValueError("not a device's MAC address")
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def magic_packet(mac: str) -> bytes:
    """Wake-on-LAN: six 0xFF, then the MAC sixteen times."""
    b = bytes.fromhex(clean_mac(mac).replace(":", ""))
    return b"\xff" * 6 + b * 16


async def _run(cmd: list[str], timeout: float) -> tuple[int, str]:
    try:
        p = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    except FileNotFoundError:
        return 127, ""
    try:
        out, _ = await asyncio.wait_for(p.communicate(), timeout)
    except asyncio.TimeoutError:
        p.kill()
        out = b""
    return p.returncode if p.returncode is not None else -1, out.decode("utf-8", "replace")


async def resolve(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(loop.getaddrinfo(host, None, type=socket.SOCK_STREAM), 5)
    except (OSError, asyncio.TimeoutError):
        raise ValueError(f"can't look up {host}")
    v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
    return (v4 or [i[4][0] for i in infos])[0]


# ---------------------------------------------------------------------------------------------- from Rollcall
async def ping(host: str, count: int = 4) -> dict:
    count = max(1, min(10, int(count)))
    ip = await resolve(host)
    rc, out = await _run(["ping", "-n", "-c", str(count), "-W", "2", ip], 4 * count + 5)
    if rc == 127:
        return {"ok": False, "ip": ip, "detail": "there's no ping command here"}
    times = [float(x) for x in re.findall(r"time[=<]([\d.]+)", out)]
    lost = count - len(times)
    res = {"ok": bool(times), "ip": ip, "sent": count, "received": len(times), "times": times,
           "detail": f"{len(times)} of {count} replied" + (f", {lost} lost" if lost else "")}
    if times:
        avg = sum(times) / len(times)
        res.update(min=min(times), avg=round(avg, 3 if avg < 1 else 1), max=max(times))
    ttl = re.search(r"ttl=(\d+)", out)
    if ttl:
        res["ttl"] = int(ttl.group(1))
    return res


def parse_trace(out: str) -> list[dict]:
    """tracepath -n or traceroute -n: one row per hop, {n, ip, ms} (ip/ms missing where it didn't answer)."""
    hops: dict[int, dict] = {}
    for line in out.splitlines():
        m = re.match(r"\s*(\d+)\??:?\s+(.*)$", line)
        if not m:
            continue
        n, rest = int(m.group(1)), m.group(2)
        if "no reply" in rest or rest.strip().startswith("*") or "[LOCALHOST]" in rest:
            hops.setdefault(n, {"n": n})
            continue
        ip = re.search(r"((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,}:[0-9a-f:]+)", rest)
        ms = re.search(r"([\d.]+)\s*ms", rest)
        hop = {"n": n}
        if ip:
            hop["ip"] = ip.group(1)
        if ms:
            hop["ms"] = float(ms.group(1))
        if n not in hops or "ip" not in hops[n]:
            hops[n] = hop
    return [hops[k] for k in sorted(hops)][:30]


async def trace(host: str, hops: int = 30) -> dict:
    hops = max(1, min(30, int(hops)))
    ip = await resolve(host)
    rc, out = await _run(["tracepath", "-n", "-m", str(hops), ip], 90)
    if rc == 127:
        rc, out = await _run(["traceroute", "-n", "-q", "1", "-w", "2", "-m", str(hops), ip], 90)
    if rc == 127:
        return {"ok": False, "ip": ip, "detail": "there's no traceroute command here"}
    rows = parse_trace(out)
    reached = any(r.get("ip") == ip for r in rows)
    return {"ok": reached, "ip": ip, "hops": rows,
            "detail": f"reached {ip} in {len(rows)} hop{'s' if len(rows) != 1 else ''}" if reached else f"didn't reach {ip}"}


async def port(host: str, port_no: int, timeout: float = 5) -> dict:
    port_no = int(port_no)
    if not 0 < port_no < 65536:
        raise ValueError("not a port")
    ip = await resolve(host)
    t = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port_no), timeout)
    except asyncio.TimeoutError:
        return {"ok": False, "ip": ip, "detail": "timed out: nothing answered (a firewall dropping it, or nothing there)"}
    except ConnectionRefusedError:
        return {"ok": False, "ip": ip, "detail": "refused: the device answered, but nothing is listening on that port"}
    except OSError as err:
        return {"ok": False, "ip": ip, "detail": str(err.strerror or err).lower()}
    ms = round((time.monotonic() - t) * 1000, 1)
    banner = ""
    try:
        got = await asyncio.wait_for(r.read(200), 1.5)
        banner = "".join(c if 32 <= ord(c) < 127 else " " for c in got.decode("latin-1")).strip()[:160]
    except (asyncio.TimeoutError, OSError):
        pass
    w.close()
    return {"ok": True, "ip": ip, "ms": ms, "banner": banner, "detail": f"port {port_no} is open ({ms} ms)"}


async def web(session, url: str, timeout: float = 10) -> dict:
    """A web page: status, where it ends up, the server's header, and for HTTPS the certificate and TLS version."""
    import aiohttp
    from urllib.parse import urlsplit
    url = str(url or "").strip()
    if not re.match(r"^https?://", url, re.I):
        url = "https://" + url
    if len(url) > 2000:
        raise ValueError("that address is too long")
    u = urlsplit(url)
    if not u.hostname:
        raise ValueError("not a web address")
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    out: dict = {"url": url}
    t = time.monotonic()
    try:
        async with session.get(url, ssl=ctx, timeout=aiohttp.ClientTimeout(total=timeout), allow_redirects=True,
                               headers={"User-Agent": "Rollcall"}) as resp:
            out.update(ok=resp.status < 400, status=resp.status, reason=resp.reason or "", ms=round((time.monotonic() - t) * 1000, 1),
                       final=str(resp.url), server=resp.headers.get("Server", "")[:120],
                       redirects=[str(h.url) for h in resp.history][:10])
            out["detail"] = f"HTTP {resp.status} {resp.reason or ''}".strip()
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
        out.update(ok=False, detail=str(err) or type(err).__name__)
    if u.scheme.lower() == "https":
        out["cert"] = await certificate(u.hostname, u.port or 443)
    return out


async def certificate(host: str, port_no: int = 443, timeout: float = 8) -> dict:
    import certcheck
    try:
        ip = await resolve(host)
        der = await certcheck.fetch(ip, int(port_no), host if not _is_ip(host) else None, timeout)
        d = certcheck.describe(der)
    except Exception as err:  # noqa: BLE001
        return {"error": str(err) or type(err).__name__}
    tls = ""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, int(port_no), ssl=ctx, server_hostname=None if _is_ip(host) else host), timeout)
        tls = w.get_extra_info("ssl_object").version() or ""
        w.close()
    except Exception:  # noqa: BLE001
        pass
    return {**d, "tls": tls}


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


SNMP_BASICS = {"1.3.6.1.2.1.1.1.0": "Description", "1.3.6.1.2.1.1.5.0": "Name", "1.3.6.1.2.1.1.6.0": "Location",
               "1.3.6.1.2.1.1.4.0": "Contact", "1.3.6.1.2.1.1.3.0": "Up time", "1.3.6.1.2.1.1.2.0": "Object ID"}


async def snmp(host: str, community: str, oid: str = "", version: int = 2, relay=None) -> dict:
    """The basics (name, description, up time...) or, given an OID, a walk under it (first 200)."""
    import snmp as snmplib
    oid = str(oid or "").strip().lstrip(".")
    if oid and not re.match(r"^\d+(\.\d+)*$", oid):
        raise ValueError("an OID is numbers with dots, e.g. 1.3.6.1.2.1.2.2")
    ip = await resolve(host) if relay is None else host
    try:
        async with snmplib.Session(ip, community, timeout=3, retries=1, version=version, relay=relay) as s:
            if oid:
                got = await s.walk(oid, limit=200)
                rows = [{"oid": k, "value": _snmp_text(v)} for k, v in list(got.items())[:200]]
                return {"ok": bool(rows), "rows": rows, "detail": f"{len(rows)} value{'s' if len(rows) != 1 else ''} under {oid}" if rows
                        else f"nothing under {oid}"}
            got = await s.get(list(SNMP_BASICS))
    except snmplib.SnmpError as err:
        return {"ok": False, "detail": str(err)}
    except asyncio.TimeoutError:
        return {"ok": False, "detail": "no answer: SNMP off, a different community, or a firewall"}
    rows = [{"oid": k, "name": SNMP_BASICS[k], "value": _snmp_text(got.get(k))} for k in SNMP_BASICS if got.get(k) is not None]
    return {"ok": bool(rows), "rows": rows, "detail": "it answered" if rows else "no answer"}


def _snmp_text(v) -> str:
    if isinstance(v, bytes):
        try:
            t = v.decode("utf-8")
            if all(c.isprintable() or c in "\r\n\t" for c in t):
                return t[:500]
        except UnicodeDecodeError:
            pass
        return v.hex(":")[:500]
    return str(v)[:500]


async def wake(mac: str, broadcast: str = "255.255.255.255") -> dict:
    pkt = magic_packet(mac)
    try:
        bc = str(ipaddress.IPv4Address(broadcast))
    except ValueError:
        raise ValueError("not a broadcast address")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(pkt, (bc, 9))
        if bc != "255.255.255.255":
            try:
                s.sendto(pkt, ("255.255.255.255", 9))
            except OSError:
                pass
    except OSError as err:
        return {"ok": False, "detail": str(err.strerror or err).lower()}
    finally:
        s.close()
    return {"ok": True, "detail": f"sent to {clean_mac(mac)} through {bc}"}


def subnet(text: str, devices: list[dict] | None = None) -> dict:
    """'10.0.1.0/24', '10.0.1.7 255.255.255.0', '10.0.1.7/23': the network, its range and size, and which of
    Rollcall's devices are in it."""
    t = re.sub(r"\s+", " ", str(text or "").strip())
    if " " in t:
        a, m = t.split(" ", 1)
        t = f"{a}/{m}"
    if "/" not in t:
        t += "/24" if ":" not in t else "/64"
    try:
        iface = ipaddress.ip_interface(t)
    except ValueError:
        raise ValueError("an address with a prefix or mask, e.g. 10.0.1.0/24 or 10.0.1.7 255.255.255.0")
    n = iface.network
    out = {"network": str(n), "address": str(iface.ip), "prefix": n.prefixlen, "version": n.version, "size": n.num_addresses}
    if n.version == 4:
        hosts = n.num_addresses - 2 if n.prefixlen < 31 else n.num_addresses
        first = n.network_address + (1 if n.prefixlen < 31 else 0)
        last = n.broadcast_address - (1 if n.prefixlen < 31 else 0)
        out.update(netmask=str(n.netmask), wildcard=str(n.hostmask), broadcast=str(n.broadcast_address) if n.prefixlen < 31 else "",
                   first=str(first), last=str(last), hosts=hosts, private=n.is_private)
    else:
        out.update(first=str(n.network_address), last=str(n[-1]), hosts=n.num_addresses)
    inside = []
    for d in devices or []:
        try:
            if ipaddress.ip_address(d.get("ip") or "") in n:
                inside.append({"key": d.get("key"), "name": d.get("name"), "ip": d.get("ip")})
        except ValueError:
            continue
    out["devices"] = sorted(inside, key=lambda x: ipaddress.ip_address(x["ip"]))[:500]
    return out


async def reverse_dns(ip: str) -> dict:
    try:
        a = str(ipaddress.ip_address(ip))
    except ValueError:
        raise ValueError("reverse DNS needs an address")
    loop = asyncio.get_running_loop()
    try:
        name, aliases, _ = await asyncio.wait_for(loop.run_in_executor(None, socket.gethostbyaddr, a), 6)
        return {"ok": True, "name": name, "aliases": aliases[:10], "detail": name}
    except (OSError, asyncio.TimeoutError):
        return {"ok": False, "detail": f"no name for {a} (no PTR record)"}


UA = {"User-Agent": "Rollcall (Home Assistant add-on; https://github.com/shoey79/rollcall)", "Accept": "application/rdap+json, application/json"}
BOOTSTRAP = {"domain": "https://data.iana.org/rdap/dns.json", "ip4": "https://data.iana.org/rdap/ipv4.json", "ip6": "https://data.iana.org/rdap/ipv6.json"}
_boot: dict = {}   # kind -> (fetched at, services)


async def _bootstrap(session, kind: str) -> list:
    """IANA's list of which registry answers for which domains and address ranges (kept a day)."""
    import aiohttp
    got = _boot.get(kind)
    if got and time.time() - got[0] < 86400:
        return got[1]
    async with session.get(BOOTSTRAP[kind], timeout=aiohttp.ClientTimeout(total=15), headers=UA) as resp:
        if resp.status >= 400:
            raise OSError(f"IANA answered {resp.status}")
        services = (await resp.json(content_type=None)).get("services") or []
    _boot[kind] = (time.time(), services)
    return services


def rdap_base(services: list, kind: str, q: str) -> str | None:
    """The registry's RDAP address for q, from IANA's bootstrap list: the longest matching domain suffix or prefix."""
    best, best_len = None, -1
    if kind == "domain":
        for entry in services:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            for tld in entry[0]:
                t = str(tld).lower()
                if (q == t or q.endswith("." + t)) and len(t) > best_len and entry[1]:
                    best, best_len = entry[1][0], len(t)
    else:
        a = ipaddress.ip_address(q)
        for entry in services:
            if not isinstance(entry, list) or len(entry) < 2:
                continue
            for cidr in entry[0]:
                try:
                    n = ipaddress.ip_network(str(cidr), strict=False)
                except ValueError:
                    continue
                if a.version == n.version and a in n and n.prefixlen > best_len and entry[1]:
                    best, best_len = entry[1][0], n.prefixlen
    return best


async def whois(session, q: str) -> dict:
    """RDAP (whois's replacement, as JSON), straight from the registry that holds it (IANA's list says which), as
    whois itself does; rdap.org, which passes it on, if that list can't be had. A proper User-Agent: some registries
    and rdap.org refuse an unnamed program (owner, 12 Dec: "the registry answered 403")."""
    import aiohttp
    q = str(q or "").strip().lower().rstrip(".")
    try:
        a = ipaddress.ip_address(q)
        kind = "ip"
        if not a.is_global:
            return {"ok": False, "detail": "a private or reserved address: no registry has a record of it"}
    except ValueError:
        if not re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", q):
            raise ValueError("whois needs a public address or a domain name")
        kind = "domain"
    urls = []
    try:
        base = rdap_base(await _bootstrap(session, "domain" if kind == "domain" else ("ip6" if ":" in q else "ip4")), kind, q)
        if base:
            urls.append(base.rstrip("/") + f"/{kind}/{q}")
    except (aiohttp.ClientError, asyncio.TimeoutError, OSError, ValueError):
        pass
    urls.append(f"https://rdap.org/{kind}/{q}")
    last = ""
    for url in urls:
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=15), headers=UA, allow_redirects=True) as resp:
                if resp.status == 404:
                    return {"ok": False, "detail": "the registry has no record of it (not registered)"}
                if resp.status >= 400:
                    last = f"{resp.url.host} answered {resp.status}"
                    continue
                j = await resp.json(content_type=None)
            return {"ok": True, **rdap_summary(j, kind), "registry": str(resp.url.host or "")}
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as err:
            last = f"couldn't reach {url.split('/')[2]} ({err or type(err).__name__})"
    return {"ok": False, "detail": last or "no registry answered"}


def rdap_summary(j: dict, kind: str) -> dict:
    out: dict = {"kind": kind, "handle": str(j.get("handle") or "")[:100], "name": str(j.get("name") or j.get("ldhName") or "")[:200]}
    if kind == "ip":
        out["range"] = f"{j.get('startAddress', '')} – {j.get('endAddress', '')}".strip(" –")
        out["country"] = str(j.get("country") or "")[:10]
        cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in j.get("cidr0_cidrs") or [] if isinstance(c, dict)]
        if cidrs:
            out["cidr"] = cidrs[:5]
    else:
        out["nameservers"] = [str(n.get("ldhName") or "").lower() for n in j.get("nameservers") or [] if isinstance(n, dict)][:10]
        out["status"] = [str(s) for s in j.get("status") or []][:10]
    ev = {str(e.get("eventAction")): str(e.get("eventDate") or "")[:10] for e in j.get("events") or [] if isinstance(e, dict)}
    for k, label in (("registration", "registered"), ("last changed", "changed"), ("expiration", "expires")):
        if ev.get(k):
            out[label] = ev[k]
    orgs = []
    for e in j.get("entities") or []:
        if not isinstance(e, dict):
            continue
        roles = e.get("roles") or []
        vc = e.get("vcardArray")
        fn = ""
        if isinstance(vc, list) and len(vc) > 1:
            fn = next((str(x[3]) for x in vc[1] if isinstance(x, list) and len(x) > 3 and x[0] == "fn"), "")
        if fn and any(r in roles for r in ("registrant", "registrar", "abuse", "administrative")):
            orgs.append({"role": ", ".join(roles)[:60], "name": fn[:120]})
    out["contacts"] = orgs[:6]
    out["detail"] = out["name"] or out["handle"]
    return out


# ---------------------------------------------------------------------------------------- MAC address makers
OUI_URL = "https://standards-oui.ieee.org/oui/oui.csv"
# The same list as Wireshark keeps it, for when the IEEE turns the download away (owner, 12 Dec: "the IEEE answered 418")
MANUF_URL = "https://www.wireshark.org/download/automated/data/manuf"
OUI_UA = {"User-Agent": "Mozilla/5.0 (compatible; Rollcall Home Assistant add-on; +https://github.com/shoey79/rollcall)", "Accept": "text/csv,text/plain,*/*"}
OUI_MAX_AGE = 30 * 86400


class Oui:
    """The IEEE's list of who each MAC address prefix belongs to, downloaded when first asked for and kept a month."""

    def __init__(self, path: Path):
        self.path = path
        self.table: dict[str, str] | None = None
        self.loaded_at = 0.0

    def _load(self) -> None:
        try:
            raw = gzip.decompress(self.path.read_bytes()).decode("utf-8", "replace")
        except (OSError, EOFError, ValueError):
            self.table = None
            return
        self.table = parse_oui(raw)
        self.loaded_at = self.path.stat().st_mtime

    def age(self) -> float | None:
        try:
            return time.time() - self.path.stat().st_mtime
        except OSError:
            return None

    async def ensure(self, session) -> str | None:
        """None if the list is here (fetched if missing or old), else why not."""
        import aiohttp
        a = self.age()
        if a is not None and a < OUI_MAX_AGE:
            if self.table is None:
                self._load()
            return None
        why = []
        body = b""
        for url, check, name in ((OUI_URL, lambda b: b"Registry" in b[:200], "the IEEE"), (MANUF_URL, lambda b: b"\t" in b[:20000], "Wireshark")):
            try:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=60), headers=OUI_UA) as resp:
                    if resp.status >= 400:
                        raise OSError(f"{name} answered {resp.status}")
                    got = await resp.read()
                if len(got) < 100000 or not check(got):
                    raise OSError(f"{name}'s download wasn't the list")
                body = got if name == "the IEEE" else manuf_to_csv(got.decode("utf-8", "replace")).encode()
                break
            except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
                why.append(str(err) or type(err).__name__)
        try:
            if not body:
                raise OSError("; ".join(why))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_bytes(gzip.compress(body))
            tmp.replace(self.path)
            self._load()
            return None
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError) as err:
            if a is not None:  # an old copy is better than none
                if self.table is None:
                    self._load()
                return None
            return f"couldn't download the IEEE's list of MAC address makers ({err or type(err).__name__})"

    def lookup(self, mac: str) -> str:
        if self.table is None:
            return ""
        return self.table.get(clean_mac(mac).replace(":", "")[:6], "")


def manuf_to_csv(text: str) -> str:
    """Wireshark's manuf ("00:00:0C<tab>Cisco<tab>Cisco Systems, Inc") in the IEEE's CSV shape, three-byte prefixes."""
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Registry", "Assignment", "Organization Name", "Organization Address"])
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        pre = parts[0].strip()
        if "/" in pre or len(parts) < 2:
            continue   # longer (MA-M, MA-S) blocks: the three-byte owner is enough here
        h = re.sub(r"[^0-9A-Fa-f]", "", pre)
        if len(h) == 6:
            w.writerow(["MA-L", h.upper(), (parts[2] if len(parts) > 2 and parts[2].strip() else parts[1]).strip(), ""])
    return out.getvalue()


def parse_oui(text: str) -> dict[str, str]:
    """oui.csv: Registry,Assignment,Organization Name,Organization Address."""
    out = {}
    for row in csv.reader(io.StringIO(text)):
        if len(row) >= 3 and re.match(r"^[0-9A-Fa-f]{6}$", row[1].strip()):
            out[row[1].strip().upper()] = row[2].strip()[:120]
    return out


def mac_kind(mac: str) -> str:
    first = int(clean_mac(mac)[:2], 16)
    if first & 1:
        return "a multicast address"
    if first & 2:
        return "set locally (a virtual machine, a phone's private address, or a randomised one), so no maker"
    return ""
