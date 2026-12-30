"""An API for other programs (1.135, #25, thanks to Tom): read, and pause/resume (1.138, #26).

On the agent port (so other programs don't need Home Assistant's sign-in), over Rollcall's HTTPS only (1.150, review S5:
a key sent over plain HTTP could be read on the way, so the API refuses it there), with API keys made in Settings
(Dashboard and access). Keys are kept only as their SHA-256; each can be removed, and when it was last used is shown.
Never passwords, tokens or keys: every answer is built from a fixed list of fields, not passed through. Rate-limited.
Swagger's page (bundled, nothing from the internet) at /api/v1/docs, the OpenAPI description at /api/v1/openapi.json.

Pausing (#26): a key made as "read and pause" can also pause and resume devices, e.g. from a patching tool at the start
and end of its window. Nothing else can be changed through the API. The pause is shown as "Paused by <key name>". A
pause with a time limit ends within a day at most; one with until_resumed has no time limit (1.139). Either way, a pause
of BIG_PAUSE devices or more, of a group or all, or with no time limit, alerts everyone who gets alerts (1.150, review S5):
a stolen key can't quietly silence the estate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from pathlib import Path

from aiohttp import web

PREFIX = "rc_"
RATE = 120            # requests a minute per key
MAX_KEYS = 50
SWAGGER = Path(__file__).parent / "web" / "swagger"
MAX_MINUTES = 1440    # a time limit is at most a day, like the dashboard's; until_resumed has none, and alerts
BIG_PAUSE = 5         # pausing this many devices or more at once alerts
MAX_DEVICES = 1000
log = logging.getLogger("rollcall")

DEVICE_FIELDS = ("key", "name", "host", "ip", "status", "group", "model", "subtitle", "last_check", "last_change",
                 "latency_ms", "off_schedule", "maint_until", "maint_hold", "maint_open", "maint_by", "maint_reason", "expect_off", "ip_range",
                 "vm_host", "notes")
SERVICE_FIELDS = ("key", "label", "kind", "status", "detail", "last_check", "last_change", "target")
ADDRESS_FIELDS = ("name", "address", "version", "prefix", "origin", "kind")   # an SNMP device's interface addresses (1.138)
AGENT_FIELDS = ("version", "service_version", "os", "os_family", "os_build", "roles", "uptime_s", "last_seen")


def new_key() -> tuple[str, str]:
    """(the key to show once, its hash to keep)."""
    k = PREFIX + secrets.token_urlsafe(32)
    return k, hashlib.sha256(k.encode()).hexdigest()


def _pick(d: dict, fields) -> dict:
    return {f: d.get(f) for f in fields if f in d}


def device(h: dict, addresses: list | None = None) -> dict:
    out = _pick(h, DEVICE_FIELDS)
    out["checks"] = [_pick(s, SERVICE_FIELDS) for s in h.get("services") or []]
    if addresses:   # each interface's IPv4 and IPv6 addresses, read over SNMP; "name" is the interface
        out["addresses"] = [_pick(a, ADDRESS_FIELDS) for a in addresses]
    ag = h.get("agent")
    if isinstance(ag, dict):
        out["agent"] = _pick(ag, AGENT_FIELDS)
    return out


def _short(v) -> str:
    """A name or address to compare: lower case, without a domain (SRV01.contoso.local is SRV01)."""
    v = str(v or "").strip().lower()
    return v if re.match(r"^[\d.:]+$", v) else v.split(".")[0]


def match(hosts: list[dict], refs: list) -> tuple[list[dict], list[str]]:
    """The devices a program names (Rollcall's key, its name, host name or address), and the names nobody matched."""
    found, unknown = {}, []
    for r in refs:
        r = str(r or "").strip()
        if not r:
            continue
        hit = [h for h in hosts if h["key"] == r]
        if not hit:
            want = _short(r)
            hit = [h for h in hosts if want in {_short(h.get("name")), _short(h.get("host")), _short(h.get("ip"))} - {""}]
        if hit:
            for h in hit:
                found[h["key"]] = h
        else:
            unknown.append(r[:100])
    return list(found.values()), unknown


def openapi(base: str) -> dict:
    dev = {"type": "object", "properties": {f: {} for f in DEVICE_FIELDS + ("checks", "agent", "addresses")}}
    ok = lambda desc, schema: {"200": {"description": desc, "content": {"application/json": {"schema": schema}}}}  # noqa: E731
    key = [{"name": "key", "in": "path", "required": True, "schema": {"type": "string"},
            "description": "Rollcall's key for the device, or its name, host name or address"}]
    pause_body = {"type": "object", "properties": {
        "minutes": {"type": "integer", "minimum": 1, "maximum": MAX_MINUTES, "description": "Time limit. If it isn't back by then, it alerts."},
        "reason": {"type": "string", "maxLength": 120, "description": "Shown with the pause, e.g. 'patching'"},
        "until_resumed": {"type": "boolean", "default": False, "description": "No time limit: paused until resumed, through any restarts. minutes is then left out."},
        "hold": {"type": "boolean", "default": True, "description": "Stay paused through restarts until resumed or the time limit. "
                                                                       "false: resume by itself once it has gone down and come back, like the dashboard's Pause."}}}
    which = {"devices": {"type": "array", "items": {"type": "string"}, "description": "Keys, names, host names or addresses"},
             "group": {"type": "string", "description": "Every device in this group"},
             "all": {"type": "boolean", "description": "Every device"}}
    done = lambda desc: {"200": {"description": desc, "content": {"application/json": {"schema": {"type": "object"}}}},  # noqa: E731
                         "403": {"description": "This key is read only"}}
    body = lambda schema: {"required": True, "content": {"application/json": {"schema": schema}}}  # noqa: E731
    return {
        "openapi": "3.0.3",
        "info": {"title": "Rollcall API", "version": "1",
                 "description": "Send your API key (Settings, Dashboard and access, API keys) as "
                                "'Authorization: Bearer rc_...'. 120 requests a minute per key. "
                                "Every key can read; a key made as 'read and pause' can also pause and resume devices."},
        "servers": [{"url": base}],
        "components": {"securitySchemes": {"key": {"type": "http", "scheme": "bearer"}}},
        "security": [{"key": []}],
        "paths": {
            "/api/v1/devices": {"get": {"summary": "Every device, its status and checks", "responses": ok("Devices", {"type": "array", "items": dev})}},
            "/api/v1/devices/{key}": {"get": {"summary": "One device", "parameters": key, "responses": ok("A device", dev)}},
            "/api/v1/devices/{key}/history": {"get": {"summary": "Its check results, newest last",
                                                      "parameters": key + [{"name": "hours", "in": "query", "schema": {"type": "integer", "default": 24, "maximum": 168}}],
                                                      "responses": ok("Results", {"type": "array", "items": {"type": "object"}})}},
            "/api/v1/devices/{key}/software": {"get": {"summary": "Installed software (agent)", "parameters": key, "responses": ok("Apps", {"type": "array", "items": {"type": "object"}})}},
            "/api/v1/devices/{key}/vulnerabilities": {"get": {"summary": "Known vulnerabilities (agent)", "parameters": key, "responses": ok("Vulnerabilities", {"type": "object"})}},
            "/api/v1/alerts": {"get": {"summary": "What needs attention now: devices and checks not green", "responses": ok("Alerts", {"type": "array", "items": {"type": "object"}})}},
            "/api/v1/devices/{key}/pause": {"post": {"summary": "Pause its alerts (read and pause keys)", "parameters": key,
                                                     "requestBody": body(pause_body), "responses": done("Paused")}},
            "/api/v1/devices/{key}/resume": {"post": {"summary": "Resume its alerts (read and pause keys)", "parameters": key, "responses": done("Resumed")}},
            "/api/v1/pause": {"post": {"summary": "Pause several devices (read and pause keys)",
                                       "requestBody": body({"type": "object", "properties": {**which, **pause_body["properties"]}}),
                                       "responses": done("Which were paused, and any names not found")}},
            "/api/v1/resume": {"post": {"summary": "Resume several devices (read and pause keys)",
                                        "requestBody": body({"type": "object", "properties": which}),
                                        "responses": done("Which were resumed, and any names not found")}},
        },
    }


def add_routes(app: web.Application, monitor) -> None:
    hits: dict[str, list] = {}

    def keys() -> list:
        return monitor.agent_settings.setdefault("api_keys", [])

    def auth(req, pause: bool = False) -> dict:
        raw = req.headers.get("Authorization", "")
        tok = raw[7:].strip() if raw.lower().startswith("bearer ") else req.headers.get("X-API-Key", "").strip()
        if not tok.startswith(PREFIX) or not monitor.opts.get("api_enabled", False):
            raise web.HTTPUnauthorized(text="An API key is needed: Settings, Dashboard and access, API keys")
        h = hashlib.sha256(tok.encode()).hexdigest()
        k = next((k for k in keys() if hmac.compare_digest(k.get("hash", ""), h)), None)
        if not k:
            raise web.HTTPUnauthorized(text="That API key isn't known (removed?)")
        now = time.time()
        recent = [t for t in hits.get(h, []) if now - t < 60]
        if len(recent) >= RATE:
            raise web.HTTPTooManyRequests(text=f"More than {RATE} requests a minute", headers={"Retry-After": "60"})
        hits[h] = recent + [now]
        if now - float(k.get("last_used") or 0) > 60:
            k["last_used"] = int(now)
            monitor._save_agent_settings()
        if pause and k.get("can") != "pause":
            raise web.HTTPForbidden(text="This key is read only. Make a 'read and pause' key in Settings to pause devices.")
        return k

    def hosts() -> list:
        return monitor.snapshot()["hosts"]

    def addrs(h: dict) -> list:
        x = monitor.hosts.get(h["key"])
        return ((x.snmp_data or {}).get("addresses") or []) if x else []

    def find(key: str) -> dict:
        return one_device(key)[0]

    async def devices(req):
        auth(req)
        return web.json_response([device(h, addrs(h)) for h in hosts()])

    async def one(req):
        auth(req)
        h = find(req.match_info["key"])
        return web.json_response(device(h, addrs(h)))

    async def history(req):
        auth(req)
        h = find(req.match_info["key"])
        try:
            hours = max(1, min(168, int(req.query.get("hours", "24"))))
        except ValueError:
            hours = 24
        rows = monitor.store.rows(h["key"], time.time() - hours * 3600)
        return web.json_response([{"time": int(ts), "up": ok == 1, "maintenance": ok == 2} for ts, ok in rows][-5000:])

    async def software(req):
        auth(req)
        h = monitor.hosts.get(find(req.match_info["key"])["key"])
        rep = (h.agent_report if h else None) or {}
        apps = rep.get("apps") or []
        return web.json_response([{k: a.get(k) for k in ("name", "version", "publisher", "installed")} for a in apps if isinstance(a, dict)][:5000])

    async def vulns(req):
        auth(req)
        h = monitor.hosts.get(find(req.match_info["key"])["key"])
        v = monitor.vulns_view(h) if h and h.agent_id else None
        return web.json_response(v or {})

    async def alerts(req):
        auth(req)
        out = []
        for h in hosts():
            bad = [_pick(s, SERVICE_FIELDS) for s in h.get("services") or [] if s.get("status") in ("red", "amber")]
            if h.get("status") in ("red", "amber") or bad:
                out.append({"key": h["key"], "name": h["name"], "status": h.get("status"), "checks": bad})
        return web.json_response(out)

    async def read_body(req) -> dict:
        if not req.can_read_body:
            return {}
        try:
            b = await req.json()
        except (json.JSONDecodeError, ValueError):
            raise web.HTTPBadRequest(text="Expected JSON")
        if not isinstance(b, dict):
            raise web.HTTPBadRequest(text="Expected a JSON object")
        return b

    def pick(b: dict) -> tuple[list, list]:
        """The devices a several-at-once request names: a list, a group, or all of them."""
        hs = hosts()
        if b.get("all") is True:
            return hs, []
        if b.get("group"):
            g = str(b["group"]).strip().lower()
            got = [h for h in hs if str(h.get("group") or "").strip().lower() == g]
            return got, ([] if got else [str(b["group"])[:100]])
        refs = b.get("devices")
        if isinstance(refs, str):
            refs = [refs]
        if not isinstance(refs, list) or not refs or len(refs) > MAX_DEVICES:
            raise web.HTTPBadRequest(text="Name the devices (a list of names, addresses or keys), a group, or all: true")
        return match(hs, refs)

    def settings(b: dict) -> tuple[int, bool, str]:
        if b.get("until_resumed") is True:   # no time limit (#27): paused until resumed, through any restarts
            return 0, True, str(b.get("reason") or "").strip()[:120]
        raw = b.get("minutes")
        try:
            minutes = int(monitor.opts.get("maintenance_minutes", 30) if raw is None else raw)
        except (TypeError, ValueError):
            raise web.HTTPBadRequest(text="minutes must be a whole number")
        if not 1 <= minutes <= MAX_MINUTES:
            raise web.HTTPBadRequest(text=f"minutes must be between 1 and {MAX_MINUTES}")
        hold = b.get("hold", True)
        if not isinstance(hold, bool):
            raise web.HTTPBadRequest(text="hold must be true or false")
        return minutes, hold, str(b.get("reason") or "").strip()[:120]

    async def do_pause(k: dict, found: list, b: dict) -> list:
        minutes, hold, reason = settings(b)
        out = []
        for d in found:
            h = monitor.hosts.get(d["key"])
            if h:
                await monitor.start_maintenance(h, minutes, hold=hold, by=k.get("name") or "API key", reason=reason,
                                                open_ended=minutes == 0)
                out.append({"key": h.key, "name": h.name, "until": None if h.maint_open else int(h.maint_until), "hold": h.maint_hold})
        log.info("API key %r paused %d device(s) %s%s", k.get("name"), len(out), "with no time limit" if minutes == 0 else f"for {minutes} min",
                 f": {reason}" if reason else "")
        if out and (minutes == 0 or len(out) >= BIG_PAUSE or b.get("all") is True or b.get("group")):
            names = ", ".join(d["name"] for d in out[:5]) + (f" and {len(out) - 5} more" if len(out) > 5 else "")
            try:
                await monitor.notify(f"⏸ API key {k.get('name') or ''} paused {len(out)} device{'s' if len(out) != 1 else ''}",
                                     f"{names}: {'with no time limit' if minutes == 0 else f'for {minutes} minutes'}"
                                     f"{f' ({reason})' if reason else ''}. Not you? Remove the key in Settings, API, and resume them.",
                                     "ping_monitor_api_pause", level="event", cat="security")
            except Exception:  # noqa: BLE001 - the pause has happened; an alert that can't be sent doesn't undo it
                log.exception("Couldn't send the API pause alert")
        return out

    async def do_resume(k: dict, found: list) -> list:
        out = []
        for d in found:
            h = monitor.hosts.get(d["key"])
            if h and h.maint_until:
                await monitor.resume(h, k.get("name") or "API key")
                out.append({"key": h.key, "name": h.name})
        log.info("API key %r resumed %d device(s)", k.get("name"), len(out))
        return out

    def one_device(ref: str) -> list:
        found, _ = match(hosts(), [ref])
        if not found:
            raise web.HTTPNotFound(text="No such device")
        if len(found) > 1:
            raise web.HTTPConflict(text="More than one device has that name: use Rollcall's key for it, "
                                        "or /api/v1/pause with them all")
        return found

    async def pause_one(req):
        k = auth(req, pause=True)
        b = await read_body(req)
        out = await do_pause(k, one_device(req.match_info["key"]), b)
        return web.json_response(out[0])

    async def resume_one(req):
        k = auth(req, pause=True)
        out = await do_resume(k, one_device(req.match_info["key"]))
        return web.json_response({"resumed": bool(out)})

    async def pause_many(req):
        k = auth(req, pause=True)
        b = await read_body(req)
        settings(b)   # a bad time limit stops it before anything is paused
        found, unknown = pick(b)
        return web.json_response({"paused": await do_pause(k, found, b), "not_found": unknown})

    async def resume_many(req):
        k = auth(req, pause=True)
        found, unknown = pick(await read_body(req))
        return web.json_response({"resumed": await do_resume(k, found), "not_found": unknown})

    async def spec(req):
        return web.json_response(openapi(f"{req.scheme}://{req.host}"))

    async def docs(req):
        if not (SWAGGER / "swagger-ui-bundle.js").exists():
            raise web.HTTPNotFound(text="Swagger's page isn't in this build; the description is at /api/v1/openapi.json")
        page = """<!DOCTYPE html><html><head><meta charset="utf-8"><title>Rollcall API</title>
<link rel="stylesheet" href="/api/v1/swagger/swagger-ui.css"></head><body><div id="ui"></div>
<script src="/api/v1/swagger/swagger-ui-bundle.js"></script>
<script src="/api/v1/swagger/start.js"></script></body></html>"""
        return web.Response(text=page, content_type="text/html", headers={"Cache-Control": "no-store"})

    app.router.add_get("/api/v1/devices", devices)
    app.router.add_get("/api/v1/devices/{key}", one)
    app.router.add_get("/api/v1/devices/{key}/history", history)
    app.router.add_get("/api/v1/devices/{key}/software", software)
    app.router.add_get("/api/v1/devices/{key}/vulnerabilities", vulns)
    app.router.add_get("/api/v1/alerts", alerts)
    app.router.add_post("/api/v1/devices/{key}/pause", pause_one)
    app.router.add_post("/api/v1/devices/{key}/resume", resume_one)
    app.router.add_post("/api/v1/pause", pause_many)
    app.router.add_post("/api/v1/resume", resume_many)
    app.router.add_get("/api/v1/openapi.json", spec)
    app.router.add_get("/api/v1/docs", docs)
    if SWAGGER.exists():
        app.router.add_static("/api/v1/swagger/", SWAGGER)
