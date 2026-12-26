"""1.144 (owner, 26 Dec: "Build the top three now"): UniFi Network (API key, local account or both), the phone
notification's Acknowledge button and escalation, and Group Policy changes on a domain controller. Made-up names only
(AP01, SW01, IR01, DC01, CONTOSO, 10.0.1.x)."""
import asyncio
import json
import shutil
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from aiohttp import web

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import agents as agentlib  # noqa: E402
import escalate  # noqa: E402
import main  # noqa: E402
import unifi  # noqa: E402

PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
SRC = (APP / "main.py").read_text(encoding="utf-8")
AGENT = (APP / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PS = shutil.which("pwsh") or shutil.which("powershell")
AP, SW, IR1, IR2 = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:01:01", "aa:bb:cc:00:01:02"


# -- UniFi: a fake controller, both ways in --------------------------------------------------------------------------
def fake_controller(state):
    app = web.Application()

    def need_key(req):
        if req.headers.get("X-API-KEY") != "k" * 24:
            raise web.HTTPUnauthorized()

    async def sites(req):
        need_key(req)
        return web.json_response({"data": [{"id": "s1", "internalReference": "default", "name": "Default"}], "totalCount": 1})

    async def devices(req):
        need_key(req)
        return web.json_response({"data": [
            {"id": "d1", "name": "AP01", "model": "U6-Lite", "macAddress": AP.upper(), "ipAddress": "10.0.1.2", "state": state["ap"], "features": ["accessPoint"]},
            {"id": "d2", "name": "SW01", "model": "USW-Lite-8", "macAddress": SW, "ipAddress": "10.0.1.3", "state": "ONLINE", "features": ["switching"]}],
            "totalCount": 2})

    async def stats(req):
        need_key(req)
        return web.json_response({"uptimeSec": state["uptime"], "interfaces": {"radios": [{"channel": state["channel"]}]}})

    async def clients(req):
        need_key(req)
        return web.json_response({"data": [
            {"type": "WIRELESS", "name": "IR01", "macAddress": IR1, "ipAddress": "10.0.1.41", "uplinkDeviceId": "d1", "connectedAt": "2026-12-26T10:00:00Z"},
            {"type": "WIRELESS", "name": "Phone", "macAddress": IR2, "ipAddress": "10.0.1.99", "uplinkDeviceId": "d1"}], "totalCount": 2})

    async def login(req):
        b = await req.json()
        if b.get("username") != "rollcall" or b.get("password") != "pw":
            raise web.HTTPUnauthorized()
        r = web.json_response({})
        r.set_cookie("TOKEN", "t")
        r.headers["X-CSRF-Token"] = "c"
        return r

    def need_login(req):
        if req.cookies.get("TOKEN") != "t":
            raise web.HTTPUnauthorized()

    async def stat_device(req):
        need_login(req)
        return web.json_response({"data": [{"mac": AP, "name": "AP01", "model": "U6L", "type": "uap", "ip": "10.0.1.2", "state": 1, "uptime": state["uptime"],
                                            "radio_table_stats": [{"channel": state["channel"]}]}]})

    async def stat_sta(req):
        need_login(req)
        return web.json_response({"data": [{"mac": IR1, "ip": "10.0.1.41", "hostname": "ir01", "ap_mac": AP, "essid": "IoT", "channel": 6, "signal": -64, "uptime": 600}]})

    async def stat_event(req):
        need_login(req)
        return web.json_response({"data": [{"key": "EVT_AP_RestartedUnknown", "time": int(state["restart_at"] * 1000), "ap": AP, "msg": "AP[AP01] was restarted"},
                                           {"key": "EVT_WU_Connected", "time": 1, "user": IR1}]})
    for path, fn in (("/proxy/network/integration/v1/sites", sites), ("/proxy/network/integration/v1/sites/s1/devices", devices),
                     ("/proxy/network/integration/v1/sites/s1/clients", clients),
                     ("/proxy/network/api/s/default/stat/device", stat_device), ("/proxy/network/api/s/default/stat/sta", stat_sta),
                     ("/proxy/network/api/s/default/stat/event", stat_event)):
        app.router.add_get(path, fn)
    app.router.add_get("/proxy/network/integration/v1/sites/s1/devices/{id}/statistics/latest", stats)
    app.router.add_post("/api/auth/login", login)
    return app


async def _serve(app):
    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    return runner, f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"


def test_unifi_with_a_key_an_account_and_both():
    state = {"ap": "ONLINE", "uptime": 5000, "channel": 6, "restart_at": time.time() - 60}

    async def go():
        runner, base = await _serve(fake_controller(state))
        try:
            k = await unifi.read(base, "default", key="k" * 24)
            a = await unifi.read(base, "default", user="rollcall", password="pw")
            both = await unifi.read(base, "default", key="k" * 24, user="rollcall", password="pw")
            with pytest.raises(unifi.UnifiError) as e:
                await unifi.read(base, "default", key="x" * 24)
            assert e.value.login
            with pytest.raises(unifi.UnifiError) as e:
                await unifi.read(base, "default", user="rollcall", password="no")
            assert e.value.login
            state.update(ap="OFFLINE")
            off = await unifi.read(base, "default", key="k" * 24)
            state.update(ap="ONLINE", uptime=30, channel=11)
            again = await unifi.read(base, "default", key="k" * 24)
            return k, a, both, off, again
        finally:
            await runner.cleanup()
    k, a, both, off, again = asyncio.run(go())
    assert k["via"] == "key" and [d["name"] for d in k["devices"]] == ["AP01", "SW01"] and k["devices"][0]["mac"] == AP
    assert k["devices"][0]["type"] == "uap" and k["devices"][0]["uptime"] == 5000 and k["devices"][0]["channels"] == [6]
    assert k["clients"][0]["ap_mac"] == AP and k["clients"][0]["since"] and k["events"] == []
    assert a["via"] == "login" and a["clients"][0]["signal"] == -64 and [e["what"] for e in a["events"]] == ["restarted"]   # only what matters
    assert both["via"] == "both" and both["events"] and both["clients"][0]["essid"] == "IoT"   # the account's details added
    assert unifi.evaluate(k)[0] is True and "2 devices, 2 clients" in unifi.evaluate(k)[2]
    assert unifi.evaluate(off)[0] is False and "AP01" in unifi.evaluate(off)[2]
    now = time.time()
    found = unifi.changes(k, off, now)
    assert [e["what"] for e in found] == ["offline"]
    found = unifi.changes(k, again, now)
    assert sorted(e["what"] for e in found if e["dev"] == AP) == ["channel", "restarted"]
    hist = unifi.merge_history([], again, found, now)
    assert unifi.explain(again, hist, [again["clients"][0]], now - 20, 90).startswith("AP01 ")
    assert unifi.explain(k, [], k["clients"], now, 90) == "all on AP01"
    assert unifi.find_client(k, ips=["10.0.1.41"])["name"] == "IR01" and unifi.find_client(k, macs=[IR2.upper().replace(":", "-")])["name"] == "Phone"
    for bad in ("ftp://x", "https://x/y?z", "x"):
        with pytest.raises(ValueError):
            unifi.clean_url(bad)


def test_unifi_through_rollcall(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "unifi", "name": "UniFi", "host": "10.0.1.2", "checks": ["unifi-api"], "unifi_key": "k" * 24},
                                           {"id": "ir01", "name": "IR01", "host": "10.0.1.41", "checks": []}])
    h, ir = m.hosts["unifi"], m.hosts["ir01"]
    assert [s.kind for s in h.services] == ["unifi"] and h.un_key == "k" * 24 and m._entry(h)["unifi_key"] == "k" * 24
    assert m.unifi_base(h) == "https://10.0.1.2"
    h.un_data = {"devices": [{"mac": AP, "name": "AP01", "type": "uap", "online": True}],
                 "clients": [{"mac": IR1, "ip": "10.0.1.41", "name": "ir01", "ap_mac": AP, "essid": "IoT", "channel": 6, "signal": -64},
                             {"mac": IR2, "ip": "10.0.1.99", "name": "Phone", "ap_mac": AP}]}
    h.un_hist = [{"at": time.time() - 30, "what": "restarted", "dev": AP, "msg": "AP01 restarted"}]
    w = m.wifi_of(ir)
    assert w["on"] == "AP01" and w["essid"] == "IoT" and w["via"] == "UniFi" and not w["wired"]
    assert [c["name"] for c in m.unifi_unknown(h)] == ["Phone"]                     # IR01 is monitored
    assert m.blip_reason(["ir01"], time.time() - 20) == "AP01 restarted"
    # a new address for the controller: its key isn't sent there
    entry = main.validate_entry({"name": "UniFi", "host": "10.0.1.5", "checks": ["unifi-api"], "unifi_url": "", "unifi_user": ""})
    asyncio.run(m.update_host(h, entry))
    assert h.un_key == ""
    with pytest.raises(ValueError):
        main.validate_entry({"name": "U", "host": "10.0.1.2", "checks": [], "unifi_url": "", "unifi_key": "no spaces allowed here!"})
    assert "unifi-api" in main.PRESETS


# -- Acknowledge and escalate -----------------------------------------------------------------------------------------
def test_open_alerts_ack_and_escalation(tmp_path):
    a = escalate.Alerts(tmp_path / "e.json")
    now = time.time()
    a.raised("ping_monitor_srv01", "🔴 SRV01 is down", "No reply", True, now - 1000)
    a.raised("ping_monitor_srv01__agent_disk", "🔴 SRV01: disk", "C: full", False, now - 100)
    assert [t for t, _ in a.due(10, now)] == ["ping_monitor_srv01"]               # 16 minutes: due; the other not yet
    assert a.due(0, now) == []                                                     # off
    assert sorted(a.for_device("srv01")) == ["ping_monitor_srv01", "ping_monitor_srv01__agent_disk"] and a.for_device("srv0") == []
    assert a.ack("ping_monitor_srv01", "Lee")["acked_by"] == "Lee" and a.ack("ping_monitor_srv01", "Lee") is None
    assert a.due(10, now) == []
    assert escalate.Alerts(tmp_path / "e.json").open["ping_monitor_srv01"]["acked_by"] == "Lee"   # kept across restarts
    assert escalate.tag_from_action(escalate.action_for("ping_monitor_srv01")) == "ping_monitor_srv01" and escalate.tag_from_action("OTHER") == ""
    assert a.closed("ping_monitor_srv01") and not a.closed("ping_monitor_srv01")


def test_notifications_have_the_button_and_escalate(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "ESCALATE_PATH", tmp_path / "escalate.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    sent = []

    async def service(domain, svc, data):
        sent.append((svc, data))
    m.ha.service = service
    m.opts.update(notify_services=["mobile_app_lee"], escalate_services=["notify.mobile_app_second"], escalate_minutes=10)
    m.alerts_open = escalate.Alerts(tmp_path / "escalate.json")
    h = m.hosts["srv01"]
    h.status = main.RED
    asyncio.run(m.notify("🔴 SRV01 is down", "No reply", tag="ping_monitor_srv01"))
    assert sent[-1][0] == "mobile_app_lee" and sent[-1][1]["data"]["actions"] == [{"action": "RC_ACK|ping_monitor_srv01", "title": "Acknowledge"}]
    m.alerts_open.open["ping_monitor_srv01"]["at"] -= 700
    asyncio.run(m.escalate_due(time.time()))
    assert sent[-1][0] == "mobile_app_second" and sent[-1][1]["title"].startswith("⏫") and "10 minutes" in sent[-1][1]["message"]
    n = len(sent)
    asyncio.run(m.escalate_due(time.time()))
    assert len(sent) == n                                                         # once
    assert asyncio.run(m.ack_alerts(["ping_monitor_srv01"], "Lee")) == 1
    assert {s for s, _ in sent[n:]} == {"mobile_app_lee", "mobile_app_second"} and "Acknowledged by Lee" in sent[-1][1]["message"]
    assert "actions" not in sent[-1][1]["data"]
    h.status = main.GREEN                                                         # back up, with or without a notification
    asyncio.run(m.escalate_due(time.time()))
    assert m.alerts_open.open == {}
    asyncio.run(m.notify("🔴 SRV01 is down", "No reply", tag="ping_monitor_srv01"))
    asyncio.run(m.notify("🟢 SRV01 is back up", "", tag="ping_monitor_srv01"))     # level ok: closed
    assert m.alerts_open.open == {}
    assert 'add_post("/api/hosts/{key}/alert-ack", editor_only(alert_ack))' in SRC and "monitor.phone_actions_loop()" in SRC
    assert 'data-alertseen="${esc(a.h.key)}"' in PAGE and "function openAlertsOf(key)" in PAGE
    assert "escalate_minutes: int(0,1440)" in (ROOT / "rollcall" / "config.yaml").read_text()


# -- Group Policy changes -----------------------------------------------------------------------------------------------
def test_gpo_changes_are_cleaned_and_judged():
    now = time.time()
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    r = agentlib.normalize_report({"hostname": "DC01", "checks": {"gpo_changes": {"audit": True, "items": [
        {"time": iso(now - 600), "id": 5136, "what": "edited", "gpo": "Default Domain Policy", "guid": "{31B2F340-016D-11D2-945F-00C04FB984F9}", "by": "CONTOSO\\admin"},
        {"time": iso(now - 300), "id": 5136, "what": "links changed", "gpo": "Workstations", "target": "OU=Laptops,DC=contoso,DC=local", "by": "CONTOSO\\admin"},
        {"bad": 1}]}}})
    assert len(r["checks"]["gpo_changes"]["items"]) == 2 and r["checks"]["gpo_changes"]["audit"] is True
    ch = [{"time": iso(now - 600), "what": "edited", "gpo": "Default Domain Policy", "by": "CONTOSO\\admin", "_rx": now - 500},
          {"time": iso(now - 300), "what": "links changed", "gpo": "Workstations", "target": "OU=Laptops,DC=contoso,DC=local", "by": "CONTOSO\\admin", "_rx": now - 200}]
    lvl, txt = agentlib.gpo_changes_state(True, ch, now)
    assert lvl == agentlib.WARN and txt == "Links on Laptops changed (Workstations) by CONTOSO\\admin; 1 more in 24 hours"
    assert agentlib.gpo_changes_state(True, ch, now, ack_at=now - 100)[0] == agentlib.OK            # acknowledged
    assert agentlib.gpo_changes_state(True, ch, now, alert=False) == (agentlib.OK, "Links on Laptops changed (Workstations) by CONTOSO\\admin (alerting is off)")
    assert agentlib.gpo_changes_state(True, ch, now + 2 * 86400) == (agentlib.OK, "2 changes in 30 days")
    assert agentlib.gpo_changes_state(False, [], now)[1].startswith("Not audited")
    assert "gpochanges" in main.TIME_ACK_KINDS and 'gpochanges: ["domain", "Group Policy changes"]' in PAGE
    assert 'sect("Group Policy changes"' in PAGE and "agent_gpo_alert: bool" in (ROOT / "rollcall" / "config.yaml").read_text()


def test_gpo_changes_are_kept_30_days(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "dc01", "name": "DC01", "host": "10.0.1.5", "checks": []}])
    h, now = m.hosts["dc01"], time.time()
    m.agents = types.SimpleNamespace(agents={})
    iso = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    old = {"time": iso(now - 40 * 86400), "what": "edited", "gpo": "Old", "guid": "{A}"}
    m.agent_settings["hosts"]["dc01"] = {"gpo_changes": [old]}
    rep = {"checks": {"gpo_changes": {"audit": True, "items": [{"time": iso(now - 60), "what": "created", "gpo": "New GPO", "guid": "{B}", "by": "CONTOSO\\admin"}]}}}
    m._track_gpo(h, rep, now)
    m._track_gpo(h, rep, now + 5)                                                  # the same again: once
    got = m.agent_settings["hosts"]["dc01"]["gpo_changes"]
    assert [c["gpo"] for c in got] == ["New GPO"] and got[0]["_rx"] == now
    assert m._host_settings(h)["gpo_changes"] == got


@pytest.mark.skipif(not PS, reason="needs PowerShell")
def test_agent_reads_gpo_changes():
    i = AGENT.index("function Get-GpoChanges"); j = AGENT.index("function Get-SecurityReport")
    script = r"""
function Limit-Text($t, $n) { [string]$t }
function ConvertTo-UtcString($d) { $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Get-EventFields($e) { $e.F }
function Get-NewEvents($l, $s, $ids, $lv, $c, $st) {
  $t = [datetime]'2026-12-26T14:02:10'
  $mk = { param($id, $f, $sec) $o = [pscustomobject]@{ Id = $id; TimeCreated = $t.AddSeconds($sec); F = $f }; $o | Add-Member ScriptMethod Dispose { } ; $o }
  $gpo = 'CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=contoso,DC=local'
  @(
    (& $mk 5136 @{ ObjectClass = 'groupPolicyContainer'; AttributeLDAPDisplayName = 'versionNumber'; OperationType = '%%14674'; ObjectDN = $gpo; SubjectDomainName = 'CONTOSO'; SubjectUserName = 'admin' } 0),
    (& $mk 5136 @{ ObjectClass = 'groupPolicyContainer'; AttributeLDAPDisplayName = 'versionNumber'; OperationType = '%%14675'; ObjectDN = $gpo; SubjectDomainName = 'CONTOSO'; SubjectUserName = 'admin' } 1),
    (& $mk 5136 @{ ObjectClass = 'groupPolicyContainer'; AttributeLDAPDisplayName = 'versionNumber'; OperationType = '%%14674'; ObjectDN = $gpo; SubjectDomainName = 'CONTOSO'; SubjectUserName = 'admin' } 5),
    (& $mk 5136 @{ ObjectClass = 'organizationalUnit'; AttributeLDAPDisplayName = 'gPLink'; OperationType = '%%14674'; ObjectDN = 'OU=Laptops,DC=contoso,DC=local'; AttributeValue = '[LDAP://cn={31B2F340-016D-11D2-945F-00C04FB984F9},cn=policies,cn=system,DC=contoso,DC=local;0]'; SubjectDomainName = 'CONTOSO'; SubjectUserName = 'admin' } 20),
    (& $mk 5136 @{ ObjectClass = 'user'; AttributeLDAPDisplayName = 'description'; OperationType = '%%14674'; ObjectDN = 'CN=x'; SubjectUserName = 'admin' } 30),
    (& $mk 5141 @{ ObjectClass = 'groupPolicyContainer'; ObjectDN = 'CN={11111111-2222-3333-4444-555555555555},CN=Policies,CN=System,DC=contoso,DC=local'; SubjectDomainName = 'CONTOSO'; SubjectUserName = 'admin' } 40)
  )
}
""" + AGENT[i:j] + r"""
$st = [pscustomobject]@{ gpo_audit_at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds(); gpo_audit = $true; cursors = @{} }
$r = Get-GpoChanges $st (Get-Date).AddDays(-1)
"audit=$($r.audit)"
foreach ($x in $r.items) { "$($x.what)|$($x.guid)|$($x.target)|$($x.by)" }
"""
    p = subprocess.run([PS, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, p.stderr
    lines = p.stdout.splitlines()
    assert lines[0] == "audit=True"
    assert lines[1:] == ["deleted|{11111111-2222-3333-4444-555555555555}||CONTOSO\\admin",
                         "links changed||OU=Laptops,DC=contoso,DC=local|CONTOSO\\admin",
                         "edited|{31B2F340-016D-11D2-945F-00C04FB984F9}||CONTOSO\\admin"], lines   # one edit, not three events
    assert "if ($discovery.roles -contains 'Domain controller') {" in AGENT and "$AgentVersion = '2.1.14'" in AGENT
