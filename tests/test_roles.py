"""Who can do what: every route that changes something, tried as an ordinary Home Assistant user, an editor (named
in `editors`, not an admin) and an admin. Ordinary users can change nothing; editors everything except the admins-
only routes (exports and imports hold the private keys, security review RC-02); admins everything.

Run from the repository root:  python3 -m pytest tests/test_roles.py
"""
import asyncio
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
main = pytest.importorskip("main")
from aiohttp.test_utils import TestClient, TestServer  # noqa: E402
from test_upstream import FakeHA  # noqa: E402

ADMIN = {"u-admin": "owner"}
USERS = [{"id": "u-admin", "name": "owner", "is_admin": True}, {"id": "u-ed", "name": "helper", "is_admin": False},
         {"id": "u-guest", "name": "guest", "is_admin": False}]
AS = {"user": {"X-Remote-User-Id": "u-guest", "X-Remote-User-Name": "guest"},
      "editor": {"X-Remote-User-Id": "u-ed", "X-Remote-User-Name": "helper"},
      "admin": {"X-Remote-User-Id": "u-admin", "X-Remote-User-Name": "owner"}}

# Admins only. Anything else that changes something is for editors and admins.
ADMIN_ONLY = {("GET", "/api/export"), ("POST", "/api/export"), ("POST", "/api/hints/test"), ("POST", "/api/import"), ("POST", "/api/import/chunk"),
              ("POST", "/api/database/compact"), ("POST", "/api/agents/tls"), ("POST", "/api/agents/legacy-updates"),
              ("POST", "/api/whats-new/seen"), ("POST", "/api/offline/import"),
              ("GET", "/api/checklist"), ("POST", "/api/checklist/skip"),
              ("POST", "/api/tools/allow"),
              ("POST", "/api/hosts/{key}/immich_key")}   # the Immich API key (1.141): admins only   # Tools (1.131): which agent services run them, admins only   # Get more from Rollcall (1.120): admins only
ADMIN_ONLY_PREFIX = ("/api/messages", "/api/actions", "/api/selfservice")
ADMIN_ONLY |= {("GET", "/api/api-keys"), ("POST", "/api/api-keys"), ("DELETE", "/api/api-keys/{id}"), ("GET", "/api/hosts/{key}/agent-logs"), ("GET", "/api/wg"), ("POST", "/api/wg"), ("DELETE", "/api/wg/{id}"), ("GET", "/api/hosts/{key}/web/{target}/{path}"), ("POST", "/api/hosts/{key}/web/{target}/{path}"), ("PUT", "/api/hosts/{key}/web/{target}/{path}"), ("PATCH", "/api/hosts/{key}/web/{target}/{path}"), ("DELETE", "/api/hosts/{key}/web/{target}/{path}")}  # API keys, WireGuard PCs, device web pages (1.135)
ADMIN_ONLY |= {("GET", "/api/hosts/{key}/app-catalog")}   # the apps Rollcall can install (1.143)
# Deployment groups (1.146): they send installs, so admins only, reading them included
ADMIN_ONLY |= {("GET", "/api/deploy"), ("GET", "/api/deploy/apps"), ("GET", "/api/deploy/devices"), ("POST", "/api/deploy"), ("POST", "/api/deploy/{id}"),
               ("POST", "/api/deploy/upload"), ("POST", "/api/deploy/packages"), ("DELETE", "/api/deploy/packages/{id}")}
ADMIN_ONLY |= {("GET", "/api/schedules"), ("POST", "/api/schedules"), ("DELETE", "/api/schedules/{id}"), ("POST", "/api/schedules/{id}/run")}   # scheduled actions (1.147)
ADMIN_ONLY |= {("POST", "/api/remote"), ("GET", "/api/remote"), ("GET", "/api/remote/{sid}/ws")}   # remote control (1.147)
ADMIN_ONLY |= {("POST", "/api/actions/confirm")}   # shutdown codes (1.147)
ADMIN_ONLY |= {("GET", "/api/report"), ("GET", "/api/report/pdf"), ("POST", "/api/report/email"), ("POST", "/api/report/settings")}   # monthly report (1.147)
ADMIN_ONLY |= {("POST", "/api/agents/av-scan")}
ADMIN_ONLY |= {("POST", "/api/lockdown"), ("POST", "/api/bad-logins/let-in")}   # lockdown and refused addresses (1.149)   # the devices that scan a new Windows agent first (1.148)
ADMIN_ONLY |= {("GET", "/api/media"), ("POST", "/api/media"), ("DELETE", "/api/media/{id}"), ("POST", "/api/media/uploads"),
               ("DELETE", "/api/media/uploads/{token}"), ("GET", "/api/media/uploads/{token}"), ("POST", "/api/media/uploads/{token}/piece")}   # the media library (1.147)
# GET routes that show what only someone who can make changes should see
EDITOR_GETS = {"/api/database", "/api/exceptions", "/api/action1", "/api/log", "/api/agents", "/api/agents/msi", "/api/agents/script", "/api/discovery",
               "/api/ha/devices", "/api/ha/entities", "/api/settings",
               "/api/hosts/{key}/firewall-events",  # Sophos mail details are personal data
               "/api/hosts/{key}/syslog", "/api/hosts/{key}/ha",  # raw logs and HA readings (1.140, review R5)
               "/api/hosts/{key}/known-bad",  # which inside addresses talked to known-bad ones (1.134)
               "/api/hosts/{key}/rdp",  # Remote Desktop files: editors and admins (1.135)
               "/api/hosts/{key}/event-logs",  # event text can name users, files and commands
               "/api/logs/search", "/api/logs/setup",
               "/api/tools"}  # Tools (1.131): its sources; running most of them is checked in the handler (admins)  # every device's logs, saved searches and hide rules
ADMIN_GETS = {"/api/messages", "/api/actions", "/api/selfservice", "/api/actions/devices", "/api/actions/batches", "/api/actions/batches/{id}", "/api/changelog", "/api/offline", "/api/offline/export", "/api/hosts/{key}/dc-health", "/api/hosts/{key}/dc-health/{id}"}  # What's new and its changelog: admins only
# Routes anyone viewing the panel may use, though they're not GETs (they change nothing)
OPEN = {("POST", "/api/check/{key}"),   # Check now: only asks for a fresh check
        ("POST", "/api/ui")}             # each person's own dashboard choices (1.124): changes nothing for anyone else


class HA(FakeHA):
    enabled = True
    session = None
    async def list_users(self): return USERS
    async def write_options(self, *_a, **_k): return None
    async def addon_info(self, *_a, **_k): return {}


def need(method: str, path: str) -> str:
    if (method, path) in ADMIN_ONLY or (path.startswith(ADMIN_ONLY_PREFIX) and method != "GET") or (method == "GET" and path in ADMIN_GETS):
        return "admin"
    if method != "GET" or path in EDITOR_GETS:
        return "editor"
    return "anyone"


@pytest.fixture
def app(tmp_path, monkeypatch):
    for name, fn in (("HOSTS_PATH", "hosts.json"), ("IMPORT_MARK", "imported.json"), ("MAINT_PATH", "maint.json"),
                     ("AGENT_SETTINGS", "agent_settings.json"), ("DISCOVERY_PATH", "discovery.json"),
                     ("DB_HEALTH_PATH", "db_health.json"), ("CLAUDE_HINTS_PATH", "claude_hints.json"),
                     ("MESSAGES_PATH", "messages.json")):
        monkeypatch.setattr(main, name, tmp_path / fn)
    monkeypatch.setattr(main, "VULN_DIR", tmp_path / "vulns")
    monkeypatch.setattr(main, "SUPERVISOR_TOKEN", "test-token")   # as inside Home Assistant
    opts = {**main.DEFAULTS, "editors": ["helper"]}
    ha = HA()
    m = main.Monitor(opts, main.Store(tmp_path / "db.sqlite"), ha)
    return main.build_app(m, main.Access(opts, ha), None)


def routes(app):
    out = set()
    for r in app.router.routes():
        info = r.resource.get_info() if r.resource else {}
        path = info.get("path") or info.get("formatter") or ""
        if r.method in ("HEAD", "OPTIONS") or not path.startswith("/api/"):
            continue
        out.add((r.method, path))
    return sorted(out)


def test_every_route_needs_the_right_role(app):
    found = routes(app)
    assert ("GET", "/api/export") in found and len(found) > 60

    async def go():
        wrong = []
        async with TestClient(TestServer(app)) as c:
            for method, path in found:
                url = re.sub(r"\{[^}]+\}", "nosuch", path)
                want = need(method, path)
                for who in ("user", "editor", "admin"):
                    allowed = want == "anyone" or (want == "editor" and who != "user") or (want == "admin" and who == "admin") \
                        or (method, path) in OPEN
                    r = await c.request(method, url, headers=AS[who], data=b"{}" if method != "GET" else None)
                    blocked = r.status == 403 and b"admin" in (await r.read())
                    if blocked == allowed:
                        wrong.append(f"{method} {path} as {who}: {r.status} (expected {'allowed' if allowed else 'blocked'})")
        return wrong
    wrong = asyncio.run(go())
    assert not wrong, "\n".join(wrong)
