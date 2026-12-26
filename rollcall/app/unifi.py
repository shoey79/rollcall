"""A UniFi Network controller, read only (1.144, owner 26 Dec): its access points, switches and gateways, every client
(which access point a Wi-Fi device is on, its signal and channel; which switch a wired one is on), and what happened
(an access point restarting, going offline, changing channel).

Two ways in, either or both (owner: "Both"):
  - an API key (UniFi Network, Settings, Control Plane, Integrations): the official Integration API, read only, no
    password kept. Devices and clients; no event log, so restarts and channel changes are worked out here from one
    reading to the next.
  - a local account (best a View Only admin): the controller's own API, with its event log too.
With both, the key is used for what it can read and the account adds the events.

UniFi OS (a console, or UniFi OS Server) puts the Network app under /proxy/network; an older stand-alone controller
(port 8443) has it at the root, and signs in at /api/login. Both are tried.

Rollcall uses what's read for: the controller's own check (a device offline), each device's page (how it's connected),
the clients Rollcall doesn't monitor, and to say why devices missed a check together (blips.py)."""
from __future__ import annotations

import asyncio
import re
import ssl
import time
from urllib.parse import urlparse

import aiohttp

from jellyfin import URL_RE, same_server  # noqa: F401  (same address rules)

KEY_RE = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")
SITE_RE = re.compile(r"^[A-Za-z0-9_\-]{1,64}$")
MAX_BYTES = 8 * 1024 * 1024
HISTORY = 86400            # what happened, kept a day
MAX_HISTORY = 400
TYPES = {"uap": "Access point", "usw": "Switch", "ugw": "Gateway", "udm": "Gateway", "uxg": "Gateway", "ubb": "Bridge",
         "uas": "Server", "usp": "Power", "uck": "Cloud Key"}


class UnifiError(Exception):
    def __init__(self, msg: str, login: bool = False):
        super().__init__(msg)
        self.login = login


def default_url(host: str, port: int = 443) -> str:
    h = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"https://{h}" + ("" if port == 443 else f":{port}")


def clean_url(url: str) -> str:
    """'https://unifi.example.local:11443/' -> 'https://unifi.example.local:11443'. Raises ValueError."""
    url = str(url or "").strip().rstrip("/")
    if not URL_RE.match(url) or not url.lower().startswith(("https://", "http://")):
        raise ValueError("The UniFi address must be like https://192.168.1.2 or https://unifi.example.local:11443")
    u = urlparse(url)
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError("The UniFi address has a port out of range")
    return url


def _mac(v) -> str:
    s = re.sub(r"[^0-9a-f]", "", str(v or "").lower())
    return ":".join(s[i:i + 2] for i in range(0, 12, 2)) if len(s) == 12 else ""


async def _get(session, url, headers=None, ssl_ctx=None, timeout=15, method="GET", body=None):
    try:
        async with session.request(method, url, headers=headers or {}, json=body, ssl=ssl_ctx, allow_redirects=False,
                                   timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            buf = bytearray()
            async for chunk in r.content.iter_chunked(1 << 16):   # the whole answer (content.read(n) gives only what's come)
                buf += chunk
                if len(buf) > MAX_BYTES:
                    raise UnifiError("the controller's answer was too big")
            try:
                import json
                data = json.loads(bytes(buf).decode("utf-8", "replace")) if buf else None
            except ValueError:
                data = None
            return r.status, data, r.headers
    except asyncio.TimeoutError:
        raise UnifiError("the controller didn't answer in time") from None
    except aiohttp.ClientError as err:
        raise UnifiError(f"couldn't reach the controller ({err.__class__.__name__})") from None


# -- with an API key: the Integration API ---------------------------------------------------------------------------
async def _by_key(session, base: str, key: str, site: str, ssl_ctx, timeout) -> dict:
    hdr = {"X-API-KEY": key, "Accept": "application/json"}
    api = base + "/proxy/network/integration/v1"
    st, d, _ = await _get(session, api + "/sites?limit=200", hdr, ssl_ctx, timeout)
    if st in (401, 403):
        raise UnifiError("the controller turned the API key down", login=True)
    if st == 404:
        raise UnifiError("no Integration API here (UniFi Network 9.0 or later on UniFi OS is needed for an API key)")
    if st != 200 or not isinstance(d, dict):
        raise UnifiError(f"the controller answered {st}")
    sites = d.get("data") or []
    pick = next((s for s in sites if site in (s.get("internalReference"), s.get("name"), s.get("id"))), None) or (sites[0] if len(sites) == 1 else None)
    if not pick:
        raise UnifiError(f"no site \"{site}\" on the controller ({', '.join(str(s.get('internalReference') or s.get('name')) for s in sites[:6])})")
    sid = pick.get("id")

    async def all_of(what):
        out, off = [], 0
        while off < 5000:
            st, d, _ = await _get(session, f"{api}/sites/{sid}/{what}?offset={off}&limit=200", hdr, ssl_ctx, timeout)
            if st != 200 or not isinstance(d, dict):
                raise UnifiError(f"the controller answered {st} for its {what}")
            page = d.get("data") or []
            out += page
            off += len(page)
            if not page or off >= int(d.get("totalCount") or 0):
                break
        return out
    devs, clients = await all_of("devices"), await all_of("clients")
    by_id = {}
    out_devs = []
    for x in devs:
        feats = [str(f).lower() for f in (x.get("features") or [])]
        kind = "uap" if "accesspoint" in "".join(feats) else "usw" if "switching" in feats else "ugw" if "gateway" in "".join(feats) else ""
        dv = {"mac": _mac(x.get("macAddress")), "name": str(x.get("name") or x.get("model") or "")[:80], "model": str(x.get("model") or "")[:40],
              "type": kind, "ip": str(x.get("ipAddress") or ""), "online": str(x.get("state") or "").upper() == "ONLINE",
              "uptime": None, "channels": [], "version": str(x.get("firmwareVersion") or "")[:30]}
        by_id[x.get("id")] = dv
        out_devs.append(dv)
    for x in [d for d in devs if by_id.get(d.get("id"), {}).get("online")][:60]:   # uptime and channels: per device
        st, s, _ = await _get(session, f"{api}/sites/{sid}/devices/{x.get('id')}/statistics/latest", hdr, ssl_ctx, timeout)
        if st == 200 and isinstance(s, dict):
            dv = by_id[x.get("id")]
            dv["uptime"] = s.get("uptimeSec")
            for r in ((s.get("interfaces") or {}).get("radios") or []):
                if r.get("channel"):
                    dv["channels"].append(int(r["channel"]))
    out_cl = []
    for c in clients:
        up = by_id.get(c.get("uplinkDeviceId")) or {}
        wired = str(c.get("type") or "").upper() == "WIRED"
        out_cl.append({"mac": _mac(c.get("macAddress")), "ip": str(c.get("ipAddress") or ""), "name": str(c.get("name") or "")[:80],
                       "wired": wired, "ap_mac": "" if wired else up.get("mac", ""), "sw_mac": up.get("mac", "") if wired else "",
                       "essid": "", "channel": None, "signal": None, "since": _ts(c.get("connectedAt"))})
    return {"devices": out_devs, "clients": out_cl, "events": [], "site": pick.get("internalReference") or site}


def _ts(v):
    if v in (None, ""):
        return None
    if isinstance(v, (int, float)):
        return float(v) / (1000 if v > 1e11 else 1)
    try:
        from datetime import datetime
        return datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


# -- with an account: the controller's own API, with its event log -------------------------------------------------
async def _by_login(session, base: str, user: str, password: str, site: str, ssl_ctx, timeout) -> dict:
    prefix, hdr = "/proxy/network", {"Accept": "application/json"}
    st, d, h = await _get(session, base + "/api/auth/login", hdr, ssl_ctx, timeout, "POST",
                          {"username": user, "password": password, "remember": False})
    if st == 404:   # a stand-alone controller, not UniFi OS
        prefix = ""
        st, d, h = await _get(session, base + "/api/login", hdr, ssl_ctx, timeout, "POST", {"username": user, "password": password})
    if st in (400, 401, 403):
        raise UnifiError("the controller turned the sign-in down (a local account is needed, not a UI.com one)", login=True)
    if st == 429:
        raise UnifiError("the controller is refusing sign-ins for a while (too many tries)", login=True)
    if st != 200:
        raise UnifiError(f"the controller answered {st} to the sign-in")
    if h.get("X-CSRF-Token") or h.get("x-csrf-token"):
        hdr["X-CSRF-Token"] = h.get("X-CSRF-Token") or h.get("x-csrf-token")
    api = f"{base}{prefix}/api/s/{site}"

    async def get(path):
        st, d, _ = await _get(session, api + path, hdr, ssl_ctx, timeout)
        if st in (401, 403):
            raise UnifiError("the account can't read this site", login=True)
        if st == 400 and isinstance(d, dict) and "NoSiteContext" in str(d.get("meta")):
            raise UnifiError(f"no site \"{site}\" on the controller (the site's short name, e.g. default)")
        if st != 200 or not isinstance(d, dict):
            raise UnifiError(f"the controller answered {st} for {path}")
        return d.get("data") or []
    devs, sta = await get("/stat/device"), await get("/stat/sta")
    try:
        ev = await get("/stat/event?_limit=300&within=24")
    except UnifiError:
        ev = []
    out_devs = [{"mac": _mac(x.get("mac")), "name": str(x.get("name") or x.get("model") or "")[:80], "model": str(x.get("model") or "")[:40],
                 "type": str(x.get("type") or ""), "ip": str(x.get("ip") or ""), "online": x.get("state") == 1,
                 "uptime": x.get("uptime"), "version": str(x.get("version") or "")[:30],
                 "channels": [int(r["channel"]) for r in (x.get("radio_table_stats") or []) if r.get("channel")]}
                for x in devs if x.get("adopted", True)]
    out_cl = [{"mac": _mac(c.get("mac")), "ip": str(c.get("ip") or c.get("last_ip") or ""), "name": str(c.get("name") or c.get("hostname") or "")[:80],
               "wired": bool(c.get("is_wired")), "ap_mac": _mac(c.get("ap_mac")), "sw_mac": _mac(c.get("sw_mac")) if c.get("is_wired") else "",
               "essid": str(c.get("essid") or "")[:64], "channel": c.get("channel"), "signal": c.get("signal") or c.get("rssi"),
               "since": (time.time() - float(c["uptime"])) if isinstance(c.get("uptime"), (int, float)) else None}
              for c in sta]
    out_ev = []
    for e in ev:
        k = str(e.get("key") or "")
        what = event_kind(k)
        if not what:
            continue
        out_ev.append({"at": _ts(e.get("time") or e.get("datetime")) or 0, "what": what, "key": k[:60],
                       "dev": _mac(e.get("ap") or e.get("sw") or e.get("gw")), "client": _mac(e.get("user") or e.get("guest")),
                       "msg": str(e.get("msg") or "")[:200]})
    return {"devices": out_devs, "clients": out_cl, "events": out_ev, "site": site}


def event_kind(key: str) -> str:
    """The controller's event keys this cares about, in a word."""
    k = key.upper()
    if "RESTART" in k or "REBOOT" in k:
        return "restarted"
    if "LOST_CONTACT" in k or "DISCONNECTED" in k and k.startswith(("EVT_AP", "EVT_SW", "EVT_GW")):
        return "offline"
    if k.startswith(("EVT_AP_CONNECTED", "EVT_SW_CONNECTED", "EVT_GW_CONNECTED")):
        return "back"
    if "CHANNEL" in k:
        return "channel"
    if k.startswith("EVT_WU_DISCONNECTED") or k.startswith("EVT_WG_DISCONNECTED"):
        return "client_left"
    if k.startswith(("EVT_WU_ROAM", "EVT_WG_ROAM")):
        return "client_roamed"
    return ""


async def read(base: str, site: str = "default", key: str = "", user: str = "", password: str = "",
               ssl_ctx: ssl.SSLContext | None = None, timeout: float = 15) -> dict:
    """Devices, clients and (with an account) events. Raises UnifiError."""
    if not key and not (user and password):
        raise UnifiError("enter an API key or a local account under Edit", login=True)
    t0 = time.monotonic()
    jar = aiohttp.CookieJar(unsafe=True)   # cookies for an address as well as a name
    async with aiohttp.ClientSession(cookie_jar=jar) as session:
        if key:
            d = await _by_key(session, base, key, site, ssl_ctx, timeout)
            d["via"] = "key"
            if user and password:
                try:
                    acc = await _by_login(session, base, user, password, site, ssl_ctx, timeout)
                    d["events"], d["via"] = acc["events"], "both"
                    # the account's richer client details (signal, channel, network name), matched by MAC
                    more = {c["mac"]: c for c in acc["clients"] if c["mac"]}
                    for c in d["clients"]:
                        m = more.get(c["mac"])
                        if m:
                            for f in ("essid", "channel", "signal", "ap_mac"):
                                c[f] = c[f] or m[f]
                except UnifiError as err:
                    d["events_error"] = str(err)
        else:
            d = await _by_login(session, base, user, password, site, ssl_ctx, timeout)
            d["via"] = "login"
    d["ms"] = int((time.monotonic() - t0) * 1000)
    return d


# -- what changed, from one reading to the next ------------------------------------------------------------------
def changes(prev: dict | None, cur: dict, now: float) -> list[dict]:
    """Restarts (uptime went down), going offline and back, and channel changes, worked out from two readings; for the
    API key, which has no event log, and as a second opinion for the account."""
    if not prev:
        return []
    old = {d["mac"]: d for d in prev.get("devices") or [] if d.get("mac")}
    out = []
    for d in cur.get("devices") or []:
        o = old.get(d.get("mac"))
        if not o:
            continue
        if o.get("online") and not d.get("online"):
            out.append({"at": now, "what": "offline", "dev": d["mac"], "msg": f"{d['name']} went offline"})
        elif not o.get("online") and d.get("online"):
            out.append({"at": now, "what": "back", "dev": d["mac"], "msg": f"{d['name']} came back"})
        elif (isinstance(d.get("uptime"), (int, float)) and isinstance(o.get("uptime"), (int, float))
              and d["uptime"] + 5 < o["uptime"]):
            out.append({"at": now - d["uptime"], "what": "restarted", "dev": d["mac"], "msg": f"{d['name']} restarted"})
        if d.get("online") and o.get("channels") and d.get("channels") and sorted(o["channels"]) != sorted(d["channels"]):
            out.append({"at": now, "what": "channel", "dev": d["mac"],
                        "msg": f"{d['name']} changed channel ({', '.join(map(str, o['channels']))} to {', '.join(map(str, d['channels']))})"})
    return out


def merge_history(hist: list, d: dict, found: list, now: float) -> list:
    """What happened in the last day: the controller's events and those worked out here, without doubles."""
    out = [e for e in hist if e.get("at", 0) > now - HISTORY]
    names = {x["mac"]: x["name"] for x in d.get("devices") or []}
    for e in (d.get("events") or []) + found:
        if e.get("at", 0) <= now - HISTORY:
            continue
        if any(x.get("what") == e["what"] and x.get("dev") == e.get("dev") and x.get("client") == e.get("client")
               and abs(x.get("at", 0) - e["at"]) < 120 for x in out):
            continue
        out.append({**e, "dev_name": names.get(e.get("dev"), "")})
    return sorted(out, key=lambda e: e["at"])[-MAX_HISTORY:]


def evaluate(d: dict) -> tuple:
    """The controller's check: red with a device offline, else up with how many there are."""
    devs = d.get("devices") or []
    off = [x["name"] for x in devs if not x.get("online")]
    clients = d.get("clients") or []
    if off:
        return False, d.get("ms"), f"{len(off)} of {len(devs)} UniFi device{'s' if len(devs) != 1 else ''} offline: {', '.join(off[:4])}{' …' if len(off) > 4 else ''}"
    return True, d.get("ms"), f"{len(devs)} device{'s' if len(devs) != 1 else ''}, {len(clients)} client{'s' if len(clients) != 1 else ''}"


def find_client(d: dict, ips=(), macs=()) -> dict | None:
    ips = {str(i) for i in ips if i}
    macs = {_mac(m) for m in macs if m}
    for c in d.get("clients") or []:
        if (c.get("mac") and c["mac"] in macs) or (c.get("ip") and c["ip"] in ips):
            return c
    return None


def device_by_mac(d: dict, mac: str) -> dict | None:
    return next((x for x in d.get("devices") or [] if x.get("mac") == mac), None)


def explain(d: dict, hist: list, clients: list, at: float, window: float) -> str:
    """Why these clients missed a check together at `at`, if the controller says: the access point (or switch) they're
    on restarting, going offline or changing channel near then; else, that they're all on one, if they are."""
    ups = {c.get("ap_mac") or c.get("sw_mac") for c in clients if c and (c.get("ap_mac") or c.get("sw_mac"))}
    near = [e for e in hist if e.get("dev") in ups and e.get("what") in ("restarted", "offline", "channel")
            and abs(e.get("at", 0) - at) <= max(window, 300)]
    if near:
        e = min(near, key=lambda e: abs(e["at"] - at))
        return e.get("msg") or f"{e.get('dev_name') or 'its access point'} {e['what']}"
    if len(ups) == 1 and len(clients) > 1:
        dv = device_by_mac(d, next(iter(ups))) or {}
        return f"all on {dv.get('name') or 'one access point'}"
    left = [e for e in hist if e.get("what") == "client_left" and e.get("client") in {c.get("mac") for c in clients if c}
            and abs(e.get("at", 0) - at) <= max(window, 300)]
    if len(left) > 1:
        return "the controller saw them drop off Wi-Fi then"
    return ""
