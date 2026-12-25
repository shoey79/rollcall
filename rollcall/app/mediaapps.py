"""Download and request apps read with their own API keys (owner, 25 Dec: "SABnzbd, Sonarr, Radarr etc. ... and Ombi").

Each is a check on its device, read by the add-on over HTTP at each check, as Jellyfin and Plex are. A device can
have several (a Docker host often runs them all side by side), each with its own address and key.

  Sonarr, Radarr (API v3), Lidarr, Readarr, Prowlarr (API v1): the key in the X-Api-Key header.
    /system/status   version and the app's name (so a Radarr key given for Sonarr's port is caught)
    /health          the app's own warnings and errors, as its System > Status page lists them
    /queue/status    downloads in the queue, and how many have errors or warnings (not Prowlarr)
    /diskspace       free space on each root folder and drive the app sees (not Prowlarr)
    /update          the versions it knows of: a newer installable one is "update available"
  Bazarr: the key in X-API-KEY; /api/system/status and /api/system/health.
  SABnzbd: the key in the query (its only way); mode=version, mode=queue (paused, speed, what's left, free space,
    warnings) and mode=history (failed downloads).
  Ombi: the key in the ApiKey header; /api/v1/Settings/about (version), /api/v1/Request/count (waiting for approval).
  Overseerr and Jellyseerr: X-Api-Key; /api/v1/status (version, update available, restart needed),
    /api/v1/request/count (pending).

Read only: nothing here changes anything in the apps. A key is only sent to the address set for it, and redirects
aren't followed, so it can't be handed on somewhere else.
"""
from __future__ import annotations

import asyncio
import json
import re
import ssl
import time
from urllib.parse import quote, urlparse

import aiohttp

MAX_BYTES = 2 * 1024 * 1024
KEY_RE = re.compile(r"^[A-Za-z0-9_=+/-]{16,128}$")
URL_RE = re.compile(r"^https?://[A-Za-z0-9.\-]+(:\d{1,5})?(/[A-Za-z0-9._~\-/]*)?$|^https?://\[[0-9A-Fa-f:]+\](:\d{1,5})?(/[A-Za-z0-9._~\-/]*)?$")
DISK_LOW_PCT = 5      # amber below this much free on a folder the app downloads or files into
DISK_LOW_GB = 10      # ... and less than this many GB

# app: (name, default port, family, API path, key header)
APPS = {
    "sonarr": ("Sonarr", 8989, "arr", "/api/v3", "X-Api-Key"),
    "radarr": ("Radarr", 7878, "arr", "/api/v3", "X-Api-Key"),
    "lidarr": ("Lidarr", 8686, "arr", "/api/v1", "X-Api-Key"),
    "readarr": ("Readarr", 8787, "arr", "/api/v1", "X-Api-Key"),
    "prowlarr": ("Prowlarr", 9696, "arr", "/api/v1", "X-Api-Key"),
    "bazarr": ("Bazarr", 6767, "bazarr", "/api", "X-API-KEY"),
    "sabnzbd": ("SABnzbd", 8080, "sab", "/api", ""),
    "ombi": ("Ombi", 5000, "ombi", "/api/v1", "ApiKey"),
    "overseerr": ("Overseerr / Jellyseerr", 5055, "seerr", "/api/v1", "X-Api-Key"),
}
NO_QUEUE = ("prowlarr",)   # Prowlarr finds releases; the others download them


class AppError(Exception):
    """The app couldn't be read. login is True when it turned the key down."""

    def __init__(self, msg: str, login: bool = False):
        super().__init__(msg)
        self.login = login


def name(app: str) -> str:
    return APPS[app][0] if app in APPS else app


def clean_url(url: str, app: str = "") -> str:
    """'http://srv01.example.local:8989/' -> 'http://srv01.example.local:8989'. Raises ValueError."""
    url = str(url or "").strip().rstrip("/")
    if not URL_RE.match(url):
        raise ValueError(f"The {name(app) or 'app'} address must be like http://192.168.1.20:{APPS[app][1] if app in APPS else 8080} "
                         "(no query or user name)")
    u = urlparse(url)
    if u.port is not None and not 1 <= u.port <= 65535:
        raise ValueError(f"The {name(app)} address has a port out of range")
    return url


def clean_key(key: str, app: str = "") -> str:
    key = str(key or "").strip()
    if not KEY_RE.match(key):
        raise ValueError(f"That doesn't look like a {name(app)} API key (letters and numbers, usually 32: "
                         "Settings > General in the app)")
    return key


def default_url(host: str, app: str) -> str:
    port = APPS[app][1] if app in APPS else 80
    return f"http://[{host}]:{port}" if ":" in host and not host.startswith("[") else f"http://{host}:{port}"


def same_server(a: str, b: str) -> bool:
    """The same machine (name or IP), for keeping a key when only http/https or the port changes."""
    try:
        ha, hb = (urlparse(a).hostname or "").lower(), (urlparse(b).hostname or "").lower()
        return bool(ha) and ha == hb
    except ValueError:
        return False


# Each app's requests, the same for Rollcall and for an agent reading an app on localhost (the agents have this list
# built in too, and never ask for anything else): (name, path after the API path, needed). SABnzbd's key goes in the
# query; the others' in a header.
REQUESTS = {
    "arr": (("status", "/system/status", True), ("health", "/health", False), ("queue", "/queue/status", False),
            ("disks", "/diskspace", False), ("update", "/update", False)),
    "bazarr": (("status", "/system/status", True), ("health", "/system/health", False)),
    "sab": (("version", "?mode=version&output=json", True), ("queue", "?mode=queue&output=json&limit=0", True),
            ("history", "?mode=history&output=json&limit=10&failed_only=1", False)),
    "ombi": (("count", "/Request/count", True), ("about", "/Settings/about", False)),
    "seerr": (("status", "/status", True), ("count", "/request/count", False)),
}
SKIP = {"prowlarr": ("queue", "disks")}   # Prowlarr finds releases; it has no queue or download folders
BASE_RE = re.compile(r"^(/[A-Za-z0-9_~\-][A-Za-z0-9._~\-]*)*$")   # no segment starting with a dot (no "..")   # a URL base, e.g. /sonarr


def requests(app: str) -> list:
    """[(name, path, needed)] for this app: path is everything after the address and URL base."""
    _, _, family, api, _ = APPS[app]
    return [(n, api + p, need) for n, p, need in REQUESTS[family] if n not in SKIP.get(app, ())]


async def _fetch(session, url: str, headers: dict, tls, timeout: float) -> dict:
    """One answer as the agents give it: {"code", "body"} or {"error"}."""
    try:
        async with session.get(url, headers={"Accept": "application/json", "User-Agent": "Rollcall", **headers}, ssl=tls,
                               allow_redirects=False, timeout=aiohttp.ClientTimeout(total=timeout)) as r:
            body = bytearray()
            async for part in r.content.iter_chunked(65536):
                body += part
                if len(body) > MAX_BYTES:
                    return {"error": "answer too large"}
            out = {"code": r.status, "body": bytes(body).decode("utf-8", "replace")}
            if 300 <= r.status < 400 and r.headers.get("Location"):   # where it pointed, without its query
                out["location"] = r.headers["Location"].split("?")[0][:200]
            return out
    except asyncio.TimeoutError:
        return {"error": "no answer (timed out)"}
    except aiohttp.ClientConnectorError as err:
        return {"error": (getattr(err, "strerror", None) or "can't connect").lower()}
    except aiohttp.ClientError as err:
        return {"error": f"connection failed ({type(err).__name__})"}


async def poll(app: str, base: str, key: str, tls: ssl.SSLContext | None, timeout: float = 15.0) -> dict:
    """Read the app from Rollcall. Raises AppError if it can't be reached or turns the key down."""
    if app not in APPS:
        raise AppError("unknown app")
    header = APPS[app][4]
    answers, ms = {}, None
    t0 = time.monotonic()
    async with aiohttp.ClientSession() as s:
        for n, path, need in requests(app):
            url = base + path + (f"&apikey={quote(key, safe='')}" if not header else "")
            answers[n] = await _fetch(s, url, {header: key} if header else {}, tls, timeout)
            if ms is None:
                ms = round((time.monotonic() - t0) * 1000, 1)
            if need and "error" in answers[n] and n == requests(app)[0][0]:
                break   # can't be reached: no point asking the rest
    return parse_answers(app, answers, ms)


def redirect_why(app: str, code: int, loc: str) -> str:
    """What a redirect that wasn't followed means, in words."""
    if not loc:
        return f"redirected (HTTP {code}); set the address it redirects to, with its URL base if it has one"
    if "login" in loc.lower():
        return (f"{name(app)} sent it to its login page ({loc}): it didn't take the API key. Check the key, and that the "
                f"address has {name(app)}'s URL base")
    return f"redirected (HTTP {code}) to {loc}: set that as the address (with its URL base), or check {name(app)}'s URL base"


def parse_answers(app: str, answers: dict, ms=None) -> dict:
    """What the app said, from Rollcall or an agent ({name: {"code", "body"} or {"error"}}), read as the app's reading.
    Raises AppError when a needed answer is missing or the key was turned down."""
    if app not in APPS:
        raise AppError("unknown app")
    got = {}
    for n, path, need in requests(app):
        a = answers.get(n) if isinstance(answers, dict) else None
        show = path.split("&")[0]
        if not isinstance(a, dict):
            if need:
                raise AppError(f"no answer from {show}")
            got[n] = None
            continue
        if a.get("error"):
            if need:
                raise AppError(str(a["error"])[:160])
            got[n] = None
            continue
        code = a.get("code")
        if code in (401, 403):
            raise AppError(f"the API key was refused (copy it from {name(app)}'s Settings > General)", login=True)
        if not isinstance(code, int) or code >= 300:
            if need:
                raise AppError(redirect_why(app, code, str(a.get("location") or "")) if isinstance(code, int) and code < 400
                               else f"HTTP {code} from {show}")
            got[n] = None
            continue
        try:
            got[n] = json.loads(a.get("body") or "")
        except ValueError:
            if need:
                if str(a.get("body") or "").lstrip()[:1] == "<":   # a web page: the app's own pages, not its API
                    raise AppError(f"{show} answered with a web page, not {name(app)}'s API: check the address and its URL base "
                                   f"(Settings > General > URL Base in {name(app)})") from None
                raise AppError(f"not {name(app)}? {show} didn't answer with JSON") from None
            got[n] = None
    family = APPS[app][2]
    if family == "arr":
        return parse_arr(app, got["status"], got["health"], got.get("queue"), got.get("disks"), got["update"], ms)
    if family == "bazarr":
        return parse_bazarr(got["status"], got["health"], ms)
    if family == "sab":
        return parse_sab(got["version"], got["queue"], got["history"], ms)
    if family == "ombi":
        return parse_requests(app, got["about"], got["count"], ms)
    return parse_requests(app, got["status"], got["count"], ms)


# --- read through the device's agent (owner, 25 Dec: SABnzbd listening on localhost only) ---------------------------
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "[::1]")


def local_target(url: str, app: str) -> tuple:
    """(port, URL base) for an app the agent reads on its own computer: the address must be localhost. Raises ValueError."""
    if not url:
        return APPS[app][1], ""
    u = urlparse(clean_url(url, app))
    if (u.hostname or "").lower() not in LOCAL_HOSTS:
        raise ValueError(f"Read through the agent, the {name(app)} address is on the device itself: like http://localhost:{APPS[app][1]}")
    if u.scheme != "http":
        raise ValueError(f"Read through the agent, {name(app)} is read over plain http on the device itself")
    base = (u.path or "").rstrip("/")
    if not BASE_RE.match(base):
        raise ValueError(f"The {name(app)} URL base can only have letters, numbers and . _ ~ -")
    return u.port or APPS[app][1], base


def jobs_text(jobs: list) -> bytes:
    """What Rollcall signs: which apps the agent reads, where, and with which key (one line each, sorted)."""
    lines = "".join(f"app={j['app']};port={j['port']};base={j['base']};key={j['key']}\n" for j in sorted(jobs, key=lambda j: j["app"]))
    return ("rollcall-media/1\n" + lines).encode()


def clean_agent_reading(raw) -> dict | None:
    """One app's answers from an agent's report: {"app", "at", "ms", "answers": {name: {"code", "body"} or {"error"}}}."""
    if not isinstance(raw, dict) or raw.get("app") not in APPS or not isinstance(raw.get("answers"), dict):
        return None
    names = {n for n, _, _ in requests(raw["app"])}
    ans = {}
    for n, a in raw["answers"].items():
        if n not in names or not isinstance(a, dict):
            continue
        if a.get("error"):
            ans[n] = {"error": str(a["error"])[:200]}
        elif isinstance(a.get("code"), int):
            ans[n] = {"code": a["code"], "body": str(a.get("body") or "")[:MAX_BYTES],
                      **({"location": str(a["location"]).split("?")[0][:200]} if a.get("location") else {})}
    return {"app": raw["app"], "at": raw.get("at") if isinstance(raw.get("at"), (int, float)) else None,
            "ms": raw.get("ms") if isinstance(raw.get("ms"), (int, float)) else None, "answers": ans}


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _vkey(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", str(v or ""))[:5])


def parse_arr(app: str, st, health, queue, disks, upd, ms=None) -> dict:
    if not isinstance(st, dict) or not st.get("version"):
        raise AppError(f"not {name(app)}? its status had no version")
    said = str(st.get("appName") or "")
    if said and said.lower() != app:
        raise AppError(f"that's {said}, not {name(app)}: check the address and port")
    issues = []
    for i in health if isinstance(health, list) else []:
        if isinstance(i, dict) and i.get("type") in ("warning", "error"):
            issues.append({"level": i["type"], "text": str(i.get("message") or i.get("source") or "")[:240],
                           "source": str(i.get("source") or "")[:60]})
    out = {"app": app, "version": str(st["version"])[:40], "branch": str(st.get("branch") or "")[:30], "ms": ms,
           "issues": issues[:20]}
    if isinstance(queue, dict):   # {"totalCount": 2, "errors": false, "warnings": false, "unknownErrors": false, ...}
        out["queue"] = {"total": int(_num(queue.get("totalCount")) or 0),
                        "errors": bool(queue.get("errors") or queue.get("unknownErrors")),
                        "warnings": bool(queue.get("warnings") or queue.get("unknownWarnings"))}
    if isinstance(disks, list):
        seen, ds = set(), []
        for d in disks:
            if not isinstance(d, dict):
                continue
            free, total = _num(d.get("freeSpace")), _num(d.get("totalSpace"))
            path = str(d.get("path") or d.get("label") or "")[:120]
            if not total or free is None or path in seen:
                continue
            seen.add(path)
            ds.append({"path": path, "free_gb": round(free / 1e9, 1), "total_gb": round(total / 1e9, 1),
                       "free_pct": round(free * 100 / total, 1)})
        out["disks"] = ds[:12]
    if isinstance(upd, list):
        newer = [u for u in upd if isinstance(u, dict) and u.get("version") and not u.get("installed")
                 and _vkey(u["version"]) > _vkey(out["version"])]
        if newer:
            out["update"] = str(max(newer, key=lambda u: _vkey(u["version"]))["version"])[:40]
    return out


def parse_bazarr(st, health, ms=None) -> dict:
    d = st.get("data") if isinstance(st, dict) else None
    if not isinstance(d, dict) or not d.get("bazarr_version"):
        raise AppError("not Bazarr? its status had no version")
    issues = [{"level": "warning", "text": f"{i.get('object') or ''}: {i.get('issue') or ''}".strip(": ")[:240], "source": ""}
              for i in ((health or {}).get("data") or []) if isinstance(i, dict)] if isinstance(health, dict) else []
    return {"app": "bazarr", "version": str(d["bazarr_version"])[:40], "ms": ms, "issues": issues[:20]}


def parse_sab(ver, queue, hist, ms=None) -> dict:
    for x in (ver, queue):   # a wrong key: {"status": false, "error": "API Key Incorrect"}
        if isinstance(x, dict) and x.get("error") and not x.get("queue"):
            raise AppError(f"SABnzbd said: {str(x['error'])[:120]}", login="key" in str(x["error"]).lower())
    if not isinstance(ver, dict) or not ver.get("version"):
        raise AppError("not SABnzbd? mode=version had no version")
    q = queue.get("queue") if isinstance(queue, dict) else None
    if not isinstance(q, dict):
        if isinstance(queue, dict) and queue.get("error"):
            raise AppError(f"SABnzbd said: {str(queue['error'])[:120]}", login="key" in str(queue["error"]).lower())
        raise AppError("not SABnzbd? mode=queue had no queue")
    free, total = _num(q.get("diskspace1")), _num(q.get("diskspacetotal1"))
    out = {"app": "sabnzbd", "version": str(ver["version"])[:40], "ms": ms, "issues": [],
           "paused": q.get("paused") is True or str(q.get("status") or "") == "Paused",
           "status": str(q.get("status") or "")[:30], "speed_kbs": _num(q.get("kbpersec")),
           "left_mb": _num(q.get("mbleft")), "queue": {"total": int(_num(q.get("noofslots_total") or q.get("noofslots")) or 0)},
           "warnings": int(_num(q.get("have_warnings")) or 0)}
    if free is not None and total:
        out["disks"] = [{"path": "Download folder", "free_gb": round(free, 1), "total_gb": round(total, 1),
                         "free_pct": round(free * 100 / total, 1)}]
    h = hist.get("history") if isinstance(hist, dict) else None
    if isinstance(h, dict):
        slots = [x for x in h.get("slots") or [] if isinstance(x, dict) and x.get("status") == "Failed"]
        out["failed"] = [{"name": str(x.get("name") or "")[:120], "why": str(x.get("fail_message") or "")[:200],
                          "at": int(_num(x.get("completed")) or 0)} for x in slots[:5]]
    return out


def parse_requests(app: str, st, count, ms=None) -> dict:
    """Ombi's about page, or Overseerr / Jellyseerr's status; and the requests counted."""
    st = st if isinstance(st, dict) else {}
    ver = st.get("version") or st.get("Version")
    if not ver and app != "ombi":
        raise AppError(f"not {name(app)}? its status had no version")
    if app == "ombi" and not isinstance(count, dict):
        raise AppError("not Ombi? Request/count didn't answer with the counts")
    out = {"app": app, "version": str(ver or "")[:40], "ms": ms, "issues": []}
    if app == "overseerr":
        if st.get("updateAvailable") is True:
            out["update"] = "newer version"
        if st.get("restartRequired") is True:
            out["issues"].append({"level": "warning", "text": "a restart is needed for settings to take effect", "source": ""})
    if isinstance(count, dict):
        out["pending"] = int(_num(count.get("pending") if "pending" in count else count.get("Pending")) or 0)
        out["approved"] = int(_num(count.get("approved") if "approved" in count else count.get("Approved")) or 0)
    return out


def evaluate(d: dict, now: float | None = None) -> tuple:
    """(ok, ms, detail[, "warn"]) for the check: amber for the app's own errors and warnings, queue errors, a
    paused SABnzbd, failed downloads in the last day, or a nearly full folder; never red while it answers."""
    now = now or time.time()
    app, bits, warn = d.get("app"), [f"{name(d.get('app'))} {d.get('version') or ''}".strip()], []
    errs = [i for i in d.get("issues") or [] if i["level"] == "error"]
    wrn = [i for i in d.get("issues") or [] if i["level"] == "warning"]
    cut = lambda t: t if len(t) <= 90 else t[:87].rstrip(" ,;:") + "..."  # noqa: E731  (the Apps tab has them in full)
    if errs:
        warn.append(f"{len(errs)} error{'s' if len(errs) > 1 else ''}: {cut(errs[0]['text'])}")
    if wrn:
        warn.append(f"{len(wrn)} warning{'s' if len(wrn) > 1 else ''}: {cut(wrn[0]['text'])}" if not errs else f"{len(wrn)} warning(s)")
    q = d.get("queue") or {}
    if app == "sabnzbd":
        if d.get("paused"):
            warn.append("paused")
        elif d.get("speed_kbs"):
            bits.append(f"downloading at {d['speed_kbs'] / 1024:.1f} MB/s")
        if q.get("total"):
            bits.append(f"{q['total']} in the queue")
        recent = [f for f in d.get("failed") or [] if f.get("at") and now - f["at"] < 86400]
        if recent:
            warn.append(f"{len(recent)} failed in the last day: {recent[0]['name']}")
        if d.get("warnings"):
            warn.append(f"{d['warnings']} warning(s) in SABnzbd")
    elif q:
        if q.get("total"):
            bits.append(f"{q['total']} in the queue")
        if q.get("errors"):
            warn.append("queue has downloads with errors")
    for dk in d.get("disks") or []:
        if dk["free_pct"] < DISK_LOW_PCT and dk["free_gb"] < DISK_LOW_GB:
            warn.append(f"{dk['path']} nearly full ({dk['free_gb']} GB free)")
    if d.get("pending"):
        bits.append(f"{d['pending']} request{'s' if d['pending'] > 1 else ''} waiting for approval")
    if d.get("update"):
        bits.append(f"update available ({d['update']})" if d["update"] != "newer version" else "update available")
    detail = "; ".join(warn + bits)[:240]   # what a check's line holds
    return (True, d.get("ms"), detail, "warn") if warn else (True, d.get("ms"), detail)
