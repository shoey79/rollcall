"""Rollcall's own security (1.149): Home Assistant itself as a device, repeated bad logins, lockdown, unused API keys,
acknowledging with a reason and the security score (rcsec.py), and how main.py uses them.

Run from the repository root:  python3 -m pytest tests/test_rcsec.py
"""
import asyncio
import pytest
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import rcsec as R  # noqa: E402
import main  # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def iso(t):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(t, timezone.utc).isoformat()


# -- API keys ------------------------------------------------------------------------------------------------------
def test_unused_keys():
    keys = [{"id": "a", "name": "Grafana", "made": NOW - 200 * DAY, "last_used": NOW - 60},
            {"id": "b", "name": "Old dashboard", "made": NOW - 200 * DAY, "last_used": NOW - 124 * DAY},
            {"id": "c", "name": "Test key", "made": NOW - 96 * DAY}]
    st = R.stale_keys(keys, NOW)
    assert [k["id"] for k in st] == ["b", "c"] and st[1]["never"] and st[0]["unused_days"] == 124
    level, detail = R.keys_check(keys, NOW)
    assert level == "warn" and "Old dashboard (124 days)" in detail and "Test key (never used)" in detail
    assert R.keys_check(keys[:1], NOW)[0] == "ok" and R.keys_check([], NOW) == ("ok", "No API keys")


# -- repeated bad logins -------------------------------------------------------------------------------------------
def test_ten_in_ten_minutes_alerts_once_and_refuses():
    b = R.BadLogins()
    got = [b.record("192.168.1.50", "agent", NOW + i * 30, 60) for i in range(14)]
    assert [i for i, g in enumerate(got) if g] == [9]           # the tenth, and only once for the burst
    assert b.refused("192.168.1.50", NOW + 500) and not b.refused("192.168.1.50", NOW + 14 * 30 + 3601)
    assert not b.refused("192.168.1.51", NOW + 500)
    a = b.current(NOW + 500)[0]
    assert a["n"] == 14 and R.bad_words(a) == "14 wrong agent tokens"
    level, detail = R.logins_check(b.current(NOW + 500), NOW + 500)
    assert level == "crit" and "192.168.1.50" in detail and "refused until" in detail
    assert b.let_in("192.168.1.50") and not b.refused("192.168.1.50", NOW + 500)


def test_spread_out_attempts_never_alert():
    b = R.BadLogins()
    assert not any(b.record("10.0.1.20", "api", NOW + i * 120, 60) for i in range(30))   # one every 2 minutes


def test_api_keys_alone_amber_shared_address_refused_and_off_never_refused():
    b = R.BadLogins()
    for i in range(11):
        b.record("10.0.1.20", "api", NOW + i, 60)
    for i in range(10):   # an address an approved agent also uses (an office's NAT): refused too now (review R149-02);
        b.record("10.0.1.21", "agent", NOW + i, 60, trusted=True)    # its approved agents are let in by their tokens
    for i in range(10):
        b.record("10.0.1.22", "enrol", NOW + i, 0)                   # the setting is off
    assert b.refused("10.0.1.20", NOW + 20) and b.refused("10.0.1.21", NOW + 20) and not b.refused("10.0.1.22", NOW + 20)
    level, detail = R.logins_check([a for a in b.current(NOW + 20) if a["ip"] == "10.0.1.20"], NOW + 20)
    assert level == "warn" and "11 wrong API keys" in detail
    assert R.logins_check([], NOW)[0] == "ok"
    b.tidy(NOW + R.BAD_KEEP + 7200)
    assert not b.current(NOW + R.BAD_KEEP + 7200)


def test_guard_counts_refuses_and_closes_the_api_in_lockdown():
    from aiohttp import web
    from aiohttp.test_utils import TestClient, TestServer
    good = "g" * 64
    m = types.SimpleNamespace(bad_logins=R.BadLogins(), agent_settings={}, hits=[],
                              agents=types.SimpleNamespace(lookup=lambda t: ("approved", {}) if t == good else (None, None)))
    m.locked_down = lambda now=None: rcsec_lock[0]
    m.bad_login = lambda ip, kind, now: (m.hits.append(kind), m.bad_logins.record(ip, kind, now, 60))
    rcsec_lock = [False]
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    body = src.split("    @web.middleware\n    async def guard(req, handler):", 1)[1].split("\n    app = web.Application(", 1)[0]
    via = ["https"]
    ns = {"web": web, "time": main.time, "monitor": m, "_arrived_via": lambda req: via[0]}
    tok = src.split("    def token_ok(req, path: str) -> bool:", 1)[1].split("\n    @web.middleware", 1)[0]
    exec("def token_ok(req, path: str) -> bool:" + tok.replace("\n    ", "\n"), ns)
    exec("@web.middleware\nasync def guard(req, handler):" + body.replace("\n    ", "\n"), ns)

    async def unknown(req):
        return web.json_response({"error": "unknown agent"}, status=401)

    async def api(req):
        return web.json_response({"ok": True})

    async def go():
        app = web.Application(middlewares=[ns["guard"]])
        app.router.add_post("/agent/report", unknown)
        app.router.add_get("/api/v1/hosts", api)
        async with TestClient(TestServer(app)) as c:
            for _ in range(10):
                assert (await c.post("/agent/report")).status == 401
            assert m.hits == ["agent"] * 10
            assert (await c.get("/api/v1/hosts")).status == 429          # refused, the API too
            # (review R149-02) an approved agent behind the same address still gets in by its own token; a wrong one doesn't
            assert (await c.post("/agent/report", headers={"Authorization": "Bearer " + good})).status == 401   # past the guard
            assert (await c.post("/agent/report", headers={"Authorization": "Bearer " + "x" * 64})).status == 429
            assert (await c.get("/api/v1/hosts", headers={"Authorization": "Bearer " + good})).status == 429   # not the API
            m.bad_logins.let_in("127.0.0.1")
            assert (await c.get("/api/v1/hosts")).status == 200
            via[0] = "http"
            assert (await c.get("/api/v1/hosts")).status == 403          # (review S5) not over plain HTTP
            via[0] = "https"
            rcsec_lock[0] = True
            assert (await c.get("/api/v1/hosts")).status == 503          # lockdown
    asyncio.run(go())


# -- lockdown ------------------------------------------------------------------------------------------------------
def test_lockdown_times():
    assert R.lockdown_on({"until": NOW + 60}, NOW) and not R.lockdown_on({"until": NOW - 1}, NOW) and not R.lockdown_on(None, NOW)
    assert R.lockdown_left({"until": NOW + 5 * 3600 + 42 * 60 + 5}, NOW) == "5 h 42 min"


def test_lockdown_holds_actions_and_remote_off_without_touching_settings():
    m = types.SimpleNamespace(opts={"agent_actions": True, "remote_control": True}, agent_settings={})
    for n in ("locked_down", "actions_on", "remote_on"):
        setattr(m, n, types.MethodType(getattr(main.Monitor, n), m))
    assert m.actions_on() and m.remote_on()
    m.agent_settings["lockdown"] = {"until": main.time.time() + 3600}
    assert not m.actions_on() and not m.remote_on()
    assert m.opts == {"agent_actions": True, "remote_control": True}   # back as they were when it ends
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'self.opts.get("agent_actions")' not in src.replace('return bool(self.opts.get("agent_actions"))', "")
    assert 'monitor.opts.get("remote_control")' not in src


# -- the score -----------------------------------------------------------------------------------------------------
def test_score_counts_only_what_a_device_can_do():
    mac = R.device_score([{"key": "updates", "status": "green"}, {"key": "macsec", "status": "green"}, {"key": "disk", "status": "red"}])
    assert mac["score"] == 100 and "encryption" not in mac["areas"]   # no BitLocker check: nothing held against it
    pc = R.device_score([{"key": "updates", "status": "amber", "label": "Updates", "detail": "4 waiting"},
                         {"key": "bitlocker", "status": "red", "label": "BitLocker", "detail": "Off"},
                         {"key": "defender", "status": "green"}, {"key": "tls", "status": "unknown"}])
    assert pc["score"] == 33 and pc["gaps"][0] == {"area": "encryption", "text": "BitLocker: Off"} and "network" not in pc["areas"]
    assert R.device_score([{"key": "disk", "status": "red"}])["score"] is None


def test_acknowledged_with_a_reason():
    def one(reason):
        return R.device_score([{"key": "tls", "status": "green", "acked": True, "reason": reason}])["score"]
    assert one("na") == 100 and one("held") == 100 and one("") == 100 and one("risk") == 0
    tot = R.overall([R.device_score([{"key": "updates", "status": "green"}, {"key": "bitlocker", "status": "red"}]),
                     R.device_score([{"key": "updates", "status": "green"}])])
    assert tot["score"] == 67 and tot["devices"] == 2 and [a["key"] for a in tot["areas"]] == ["updates", "encryption"]


# -- Home Assistant itself ----------------------------------------------------------------------------------------
def test_ha_updates_and_health():
    st = {"update.home_assistant_core_update": {"state": "on", "attributes": {"title": "Home Assistant Core", "latest_version": "2026.12.4"}},
          "update.mosquitto": {"state": "off", "attributes": {}}, "light.x": {"state": "on"}}
    assert R.ha_updates(st) == ("warn", "1 waiting: Home Assistant Core 2026.12.4")
    assert R.ha_updates({})[0] == "ok"
    assert R.ha_health({"healthy": True, "supported": True}, {}) == ("ok", "Healthy and supported")
    level, detail = R.ha_health({"healthy": False, "supported": False}, {"unhealthy": ["docker"], "unsupported": ["os"]})
    assert level == "crit" and "unhealthy (docker)" in detail and "unsupported (os)" in detail
    assert R.ha_health(None, None)[0] == "warn"


def test_ha_backups():
    cfg = {"config": {"automatic_backups_configured": True, "schedule": {"recurrence": "daily"}}}
    local = {"backups": [{"date": iso(NOW - 6 * 3600), "agents": {"hassio.local": {"protected": True}}}]}
    level, detail = R.ha_backups(local, cfg, NOW)
    assert level == "warn" and detail == "Backups are kept only on this machine (add a location elsewhere: a NAS, cloud storage or Home Assistant Cloud)"
    good = {"backups": [{"date": iso(NOW - 6 * 3600), "agents": {"hassio.local": {"protected": True}, "cloud.cloud": {"protected": True}}}]}
    assert R.ha_backups(good, cfg, NOW) == ("ok", "Newest today, on this machine, Home Assistant Cloud; automatic and encrypted")
    plain = {"backups": [{"date": iso(NOW - 3 * DAY), "agents": {"cloud.cloud": {"protected": False}}}]}
    level, detail = R.ha_backups(plain, {"config": {}}, NOW)
    assert level == "warn" and "from 3 days ago" in detail and "not encrypted on Home Assistant Cloud" in detail and detail.count("3 days") == 1
    old = {"backups": [{"date": iso(NOW - 9 * DAY), "agents": {"cloud.cloud": {"protected": True}}}]}
    assert R.ha_backups(old, cfg, NOW)[0] == "crit" and R.ha_backups({"backups": []}, cfg, NOW)[0] == "crit"
    assert R.ha_backups(None, None, NOW)[0] == "warn"


def test_ha_addons():
    ads = [{"slug": "core_ssh", "name": "Advanced SSH", "protected": False}, {"slug": "rollcall", "name": "Rollcall", "protected": False},
           {"slug": "mosquitto", "name": "Mosquitto", "protected": True}]
    level, detail = R.ha_addons(ads, "rollcall")
    assert level == "warn" and "Advanced SSH" in detail and "Rollcall" not in detail
    assert R.ha_addons(ads[2:], "") == ("ok", "Protection mode on for all 1 add-on")
    assert R.ha_addons(None)[0] == "unread"


def test_ha_device_checks_parse_and_are_added_once():
    for c in main.Monitor.HA_SELF_CHECKS:
        (svc,) = main.parse_check(c)
        assert svc["kind"] == "hasys" and svc["label"] == R.HA_PARTS[c.split(":")[1]]
    added = []
    m = types.SimpleNamespace(agent_settings={}, hosts={}, HA_SELF_CHECKS=main.Monitor.HA_SELF_CHECKS, _save_agent_settings=lambda: None)

    async def add_host(entry):
        added.append(entry)
    m.add_host = add_host
    old = main.SUPERVISOR_TOKEN
    main.SUPERVISOR_TOKEN = "x"
    try:
        asyncio.run(main.Monitor.ha_self_add(m))
        asyncio.run(main.Monitor.ha_self_add(m))           # a removed one stays removed
    finally:
        main.SUPERVISOR_TOKEN = old
    assert len(added) == 1 and added[0]["name"] == "Home Assistant" and m.agent_settings["ha_self_added"]


def test_page_has_them():
    for bit in ('id="ldBtn"', 'id="ldChip"', "function ldPaint()", 'id="ackDlg"', "function ackAsk(", "data-apistale",
                "data-letin", "function ovSecHtml(hosts)", '{key: "security", label: "Security"'):
        assert bit in PAGE, bit


def test_ha_alert_wording():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    assert 'f"🔴 {h.name}: {s.label} needs attention"' in src and 'if new == RED and s.kind == "hasys":' in src
    lvl, detail = R.ha_backups({"backups": [{"date": iso(NOW - 63 * DAY), "agents": {"hassio.local": {"protected": False}}}]}, {"config": {}}, NOW)
    assert lvl == "crit" and detail == ("The newest backup is from 63 days ago; automatic backups aren't set up; backups are kept only on this "
                                        "machine (add a location elsewhere: a NAS, cloud storage or Home Assistant Cloud); not encrypted on this machine")


def test_ha_checks_can_be_acknowledged():
    """Owner, 30 Dec: "As I use Veeam to backup, I don't use HA's own, I need an acknowledge button"."""
    h = types.SimpleNamespace(key="ha", name="Home Assistant", next_due=NOW + 999,
                              services=[types.SimpleNamespace(key="backups", kind="hasys", label="Backups", status="red",
                                                              detail="The newest backup is from 63 days ago", desc="hasys backups", acked=False)])
    m = types.SimpleNamespace(agent_settings={"hosts": {}}, hosts={"ha": h}, _save_agent_settings=lambda: None)
    read = ["crit", "The newest backup is from 63 days ago"]

    async def fake_read(part, now):
        return tuple(read)
    m._hasys_read = fake_read
    for n in ("hasys_check", "acknowledge_check"):
        setattr(m, n, types.MethodType(getattr(main.Monitor, n), m))
    s = h.services[0]
    asyncio.run(m.acknowledge_check(h, "backups", "admin", False, "na", "Veeam backs it up"))
    got = asyncio.run(m.hasys_check("backups", NOW, h, s))
    assert got[3] == "info" and got[2].startswith("Doesn't apply here: Veeam backs it up") and s.acked   # greyed, never alerts
    s.status = "amber"
    asyncio.run(m.acknowledge_check(h, "backups", "admin", False, "held", ""))
    read[0] = "warn"
    assert asyncio.run(m.hasys_check("backups", NOW, h, s))[0] is True
    read[0] = "crit"                                         # worse than when acknowledged: alerts again
    assert asyncio.run(m.hasys_check("backups", NOW, h, s))[0] is False and not s.acked
    assert "svc:backups" not in m.agent_settings["hosts"]["ha"]["check_acks"]
    assert R.ha_addons([{"slug": "a", "name": "A"}])[0] == "unread"   # Supervisor wouldn't say: greyed, not amber
    assert 'data-ackcheck="${esc(a.ackcheck)}"' in PAGE and 's.kind === "hasys" ? "" : s.target' in PAGE


def test_tracking_is_bounded_and_spread_attempts_alert(monkeypatch):
    """(review R149-03) many addresses can't grow it without limit; a refused address is never dropped to make room;
    wrong logins spread over many addresses alert as one."""
    monkeypatch.setattr(R, "MAX_ADDRESSES", 50)
    monkeypatch.setattr(R, "MANY_LIMIT", 120)
    b = R.BadLogins()
    for i in range(10):
        b.record("10.0.1.99", "agent", NOW + i, 60)                  # refused
    got = []
    for n in range(200):                                              # 200 addresses, one wrong token each
        a = b.record(f"192.168.1.{n % 250}.{n}", "agent", NOW + 20 + n, 60)
        if a:
            got.append(a)
    assert len(b.hits) <= 50 and b.refused("10.0.1.99", NOW + 300)
    assert [a["ip"] for a in got] == [R.MANY]                          # one alert for the spread-out attempt
    level, detail = R.logins_check([b.alerts[R.MANY]], NOW + 300)
    assert level == "crit" and "from many addresses" in detail and not b.refused(R.MANY, NOW + 300)


def test_a_check_rollcall_cant_read_can_be_acknowledged():
    """(1.150, owner 31 Dec) Add-on protection greyed because Supervisor won't say: not under Needs attention, and an
    Acknowledge button in Checks to say it's been checked by hand."""
    h = types.SimpleNamespace(key="ha", name="Home Assistant", next_due=NOW + 999,
                              services=[types.SimpleNamespace(key="addons", kind="hasys", label="Add-on protection", status=main.MAINT,
                                                              detail="Supervisor doesn't let Rollcall read...", desc="hasys addons", acked=False)])
    m = types.SimpleNamespace(agent_settings={"hosts": {}}, hosts={"ha": h}, _save_agent_settings=lambda: None)

    async def fake_read(part, now):
        return "unread", "Supervisor doesn't let Rollcall read other add-ons' Protection mode"
    m._hasys_read = fake_read
    for n in ("hasys_check", "acknowledge_check"):
        setattr(m, n, types.MethodType(getattr(main.Monitor, n), m))
    s = h.services[0]
    assert asyncio.run(m.hasys_check("addons", NOW, h, s))[3] == "info"                 # grey before
    asyncio.run(m.acknowledge_check(h, "addons", "admin", False, "risk", "checked each add-on by hand"))
    got = asyncio.run(m.hasys_check("addons", NOW, h, s))
    assert got[0] is True and got[2].startswith("Accepted risk or fixing it later: checked each add-on by hand") and s.acked
    s.status = main.GREEN
    with pytest.raises(ValueError):
        asyncio.run(m.acknowledge_check(h, "addons", "admin", False, "risk", ""))       # nothing to acknowledge when green
    assert 's.status === "maintenance" || s.kind === "snmp"' in PAGE                     # grey isn't listed as needing attention
    assert 'title="Say why it\'s fine: you\'ve checked it yourself, or it doesn\'t apply">Acknowledge…</button>' in PAGE
