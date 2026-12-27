"""Privileged access (1.144, owner 26 Dec: "Can you also do #6"): someone added to Domain Admins, a computer's
Administrators group or another privileged group alerts at once (red on servers, amber on workstations), from the
security log's events and from the group's own list. Made-up names only (CONTOSO, SRV01, PC01, svc_backup)."""
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import agents as agentlib  # noqa: E402
import main  # noqa: E402

PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")


def test_the_judgement():
    now = time.time()
    adm = [{"time": now - 600, "change": "added", "account": "CONTOSO\\jsmith"}, {"time": now - 300, "change": "removed", "account": "CONTOSO\\old"}]
    ev = [{"time": "2026-12-26T14:00:00Z", "account": "CONTOSO\\jsmith", "group": "Builtin\\Administrators", "by": "CONTOSO\\admin", "_rx": now - 590},
          {"time": "2026-12-26T14:05:00Z", "account": "CONTOSO\\eve", "group": "CONTOSO\\Domain Admins", "by": "CONTOSO\\admin", "_rx": now - 60}]
    lvl, txt, items = agentlib.privileged_state(adm, ev, now)
    assert lvl == agentlib.CRIT and txt == "CONTOSO\\eve added to CONTOSO\\Domain Admins by CONTOSO\\admin; 1 more in 24 hours"
    assert len(items) == 2                                                     # jsmith once: the event and the group's list
    assert agentlib.privileged_state(adm, ev, now, workstation=True)[0] == agentlib.WARN
    assert agentlib.privileged_state(adm, ev, now, level="amber")[0] == agentlib.WARN
    assert agentlib.privileged_state(adm, ev, now, level="off")[0] == agentlib.OK
    assert agentlib.privileged_state(adm, ev, now, ack_at=now - 10)[0] == agentlib.OK      # acknowledged
    assert agentlib.privileged_state(adm, ev, now + 86400)[0] == agentlib.OK               # a day on
    ign = agentlib.Ignore(["admin:CONTOSO\\eve", "admin:jsmith"])
    assert agentlib.privileged_state(adm, ev, now, ign=ign)[0] == agentlib.OK
    assert agentlib.priv_group("CONTOSO\\Enterprise Admins") and not agentlib.priv_group("Builtin\\Remote Desktop Users")


def test_security_events_alert_at_once(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    h, now = m.hosts["srv01"], time.time()
    import types
    m.agents = types.SimpleNamespace(agents={})
    rep = {"security": {"items": [
        {"time": "2026-12-26T14:05:00Z", "id": 4728, "account": "CONTOSO\\eve", "group": "CONTOSO\\Domain Admins", "by": "CONTOSO\\admin"},
        {"time": "2026-12-26T14:06:00Z", "id": 4732, "account": "CONTOSO\\bob", "group": "Builtin\\Remote Desktop Users", "by": "CONTOSO\\admin"},
        {"time": "2026-12-26T14:07:00Z", "id": 4732, "account": "SRV01\\LAPSAdmin", "group": "Builtin\\Administrators", "by": "SYSTEM (CONTOSO\\SRV01$)"},
        {"time": "2026-12-26T14:08:00Z", "id": 4732, "account": "CONTOSO\\svc_backup", "group": "Builtin\\Administrators", "by": "CONTOSO\\admin"}]}}
    m.agent_settings["hosts"]["srv01"] = {"sec_filters": [{"events": [4732], "account": "*\\svc_backup", "group": "*", "note": "expected"}]}
    m._track_priv_events(h, rep, now)
    m._track_priv_events(h, rep, now + 5)                                       # the same report again: once
    got = m.agent_settings["hosts"]["srv01"]["priv_events"]
    assert [e["account"] for e in got] == ["CONTOSO\\eve"]                      # not RDP users, not Windows itself, not filtered
    s = m._host_settings(h)
    assert s["priv_events"] == got and "priv_ack" in s and "admin_changes" in s
    assert "privileged" in main.TIME_ACK_KINDS


def test_domain_security_follows_the_setting():
    now = time.time()
    dm = {"groups": []}
    ch = [{"time": now - 60, "change": "added", "group": "Domain Admins", "account": "eve"}]
    assert agentlib.domain_state(dm, ch, now, priv_level="red")[0] == agentlib.CRIT
    assert agentlib.domain_state(dm, ch, now, priv_level="amber")[0] == agentlib.WARN
    assert agentlib.domain_state(dm, ch, now, priv_level="off")[0] == agentlib.OK


def test_settings_and_page():
    cfg = (ROOT / "rollcall" / "config.yaml").read_text()
    assert "agent_priv_alert: red" in cfg and "agent_priv_alert: list(red|amber|off)" in cfg
    assert 'privileged: ["security", "Privileged access"]' in PAGE and 'sect("Privileged access"' in PAGE
    assert '"privileged"];' in PAGE and 'const kinds = ["admin",' in PAGE


def test_alerts_once_not_on_security_too():
    """1.146: an addition Privileged access alerts on no longer also turns Security amber, or Domain security on the
    PDC emulator; with Additions to privileged groups off, Security alerts on it as before."""
    ids = set(agentlib.DEFAULT_SECURITY_ALERT_IDS)
    def items():
        return [{"id": 4728, "account": "CONTOSO\\eve", "group": "CONTOSO\\Domain Admins", "by": "CONTOSO\\admin"},
                {"id": 4728, "account": "CONTOSO\\bob", "group": "CONTOSO\\Finance", "by": "CONTOSO\\admin"},
                {"id": 4732, "account": "SRV01\\LAPSAdmin", "group": "Builtin\\Administrators", "by": "SYSTEM (CONTOSO\\SRV01$)"},
                {"id": 4740, "account": "CONTOSO\\jsmith"}]
    it = items()
    agentlib.apply_sec_filters(it, [], ids, "red")
    assert [i["alert"] for i in it] == [False, True, True, True]          # only Domain Admins left to Privileged access
    assert it[0]["covered"] == "Privileged access" and "covered" not in it[1]
    for lvl in ("off", None):
        it = items()
        agentlib.apply_sec_filters(it, [], ids, lvl)
        assert all(i["alert"] for i in it) and not any("covered" in i for i in it)
    assert agentlib.evaluate({"security": {"items": items()}}, {"agent_priv_alert": "amber"}, now=time.time())["notable"]["security"][0]["alert"] is False

    now = time.time()
    dm = {"groups": []}
    ch = [{"time": now - 60, "change": "added", "group": "Domain Admins", "account": "eve", "covered": "Privileged access"}]
    assert agentlib.domain_state(dm, ch, now, priv_level="red")[0] == agentlib.OK
    assert agentlib.domain_state(dm, [{**ch[0], "covered": None}], now, priv_level="red")[0] == agentlib.CRIT
    assert 'alerted under ${esc(x.covered)}' in PAGE and "Alerted under ${esc(x.covered)}" in PAGE


def test_domain_changes_marked_from_any_dc(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "dc01", "name": "DC01", "host": "10.0.1.5", "checks": []}])
    now = time.time()
    m.agent_settings["hosts"]["dc02"] = {"priv_events": [{"account": "CONTOSO\\eve", "group": "CONTOSO\\Domain Admins", "_rx": now - 120}]}
    ch = [{"time": now - 30, "change": "added", "group": "Domain Admins", "account": "eve"},
          {"time": now - 30, "change": "added", "group": "Domain Admins", "account": "bob"},
          {"time": now - 30, "change": "removed", "group": "Domain Admins", "account": "eve"}]
    got = m._domain_changes_covered(ch)
    assert [c.get("covered") for c in got] == ["Privileged access", None, None]
    m.opts["agent_priv_alert"] = "off"
    assert not any(c.get("covered") for c in m._domain_changes_covered(ch))


def test_acknowledged_is_not_a_recovery(tmp_path, monkeypatch):
    """1.146: acknowledging Privileged access on the dashboard turned it green and sent a 🟢 "OK: No additions to
    privileged groups in 24 hours". Now the phone's alert says who acknowledged it, no 🟢 follows, and the green
    text still says there was one."""
    import asyncio
    import escalate
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "ESCALATE_PATH", tmp_path / "escalate.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "dc01", "name": "DC01", "host": "10.0.1.5", "checks": []}])
    sent = []

    async def service(domain, svc, data):
        sent.append((svc, data))
    m.ha.service = service
    m.opts.update(notify_services=["mobile_app_phone"])
    m.alerts_open = escalate.Alerts(tmp_path / "escalate.json")
    h = m.hosts["dc01"]
    sv = main.Service(key="agent_privileged", label="Privileged access", kind="agent", port=None, url=None, desc="agent")
    sv.status, sv.detail = main.RED, "CONTOSO\\eve added to CONTOSO\\Domain Admins by CONTOSO\\admin"
    h.agent_checks = [sv]
    tag = f"ping_monitor_{main.svc_key(h, sv)}"
    asyncio.run(m.notify("🟠 DC01: Privileged access", sv.detail, tag))
    assert tag in m.alerts_open.open

    async def no_reeval(_h):
        return None
    m.reevaluate = no_reeval
    asyncio.run(m.acknowledge(h, "privileged", "admin"))
    assert "Acknowledged by admin" in sent[-1][1]["message"] and sent[-1][1]["data"]["tag"] == tag
    n = len(sent)
    sv.acked = False
    asyncio.run(m.on_agent_check_change(h, sv, main.RED, main.GREEN))
    assert not any("🟢" in (d.get("title") or "") for _, d in sent[n:])        # no "OK" after an acknowledgement

    m.agent_settings["hosts"]["dc01"]["ack"]["privileged"]["at"] -= 3600       # later, a real recovery still says so
    asyncio.run(m.on_agent_check_change(h, sv, main.RED, main.GREEN))
    assert any("🟢" in (d.get("title") or "") for _, d in sent[n:])

    now = time.time()
    ev = [{"time": "x", "account": "CONTOSO\\eve", "group": "CONTOSO\\Domain Admins", "by": "CONTOSO\\admin", "_rx": now - 600}]
    assert agentlib.privileged_state([], ev, now, ack_at=now - 10) == (agentlib.OK, "1 addition to a privileged group in 24 hours, acknowledged", [])
    assert agentlib.privileged_state([], ev, now + 86400)[1] == "No additions to privileged groups in 24 hours"
