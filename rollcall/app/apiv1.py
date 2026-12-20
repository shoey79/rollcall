"""A read-only API for other programs (1.135, #25, thanks to Tom).

GET only, on the agent port (so other programs don't need Home Assistant's sign-in), with API keys made in Settings
(Dashboard and access). Keys are kept only as their SHA-256; each can be removed, and when it was last used is shown.
Never passwords, tokens or keys: every answer is built from a fixed list of fields, not passed through. Rate-limited.
Swagger's page (bundled, nothing from the internet) at /api/v1/docs, the OpenAPI description at /api/v1/openapi.json.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from pathlib import Path

from aiohttp import web

PREFIX = "rc_"
RATE = 120            # requests a minute per key
MAX_KEYS = 50
SWAGGER = Path(__file__).parent / "web" / "swagger"

DEVICE_FIELDS = ("key", "name", "host", "ip", "status", "group", "model", "subtitle", "last_check", "last_change",
                 "latency_ms", "off_schedule", "maint_until", "expect_off", "ip_range", "vm_host", "notes")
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


def openapi(base: str) -> dict:
    dev = {"type": "object", "properties": {f: {} for f in DEVICE_FIELDS + ("checks", "agent", "addresses")}}
    ok = lambda desc, schema: {"200": {"description": desc, "content": {"application/json": {"schema": schema}}}}  # noqa: E731
    key = [{"name": "key", "in": "path", "required": True, "schema": {"type": "string"}}]
    return {
        "openapi": "3.0.3",
        "info": {"title": "Rollcall read-only API", "version": "1",
                 "description": "Read only. Send your API key (Settings, Dashboard and access, API keys) as "
                                "'Authorization: Bearer rc_...'. 120 requests a minute per key."},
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
        },
    }


def add_routes(app: web.Application, monitor) -> None:
    hits: dict[str, list] = {}

    def keys() -> list:
        return monitor.agent_settings.setdefault("api_keys", [])

    def auth(req) -> dict:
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
        return k

    def hosts() -> list:
        return monitor.snapshot()["hosts"]

    def addrs(h: dict) -> list:
        x = monitor.hosts.get(h["key"])
        return ((x.snmp_data or {}).get("addresses") or []) if x else []

    def find(key: str) -> dict:
        h = next((x for x in hosts() if x["key"] == key), None)
        if not h:
            raise web.HTTPNotFound(text="No such device")
        return h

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
    app.router.add_get("/api/v1/openapi.json", spec)
    app.router.add_get("/api/v1/docs", docs)
    if SWAGGER.exists():
        app.router.add_static("/api/v1/swagger/", SWAGGER)
