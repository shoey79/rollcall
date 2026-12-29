"""Get more from Rollcall (1.120): what isn't in use yet, worked out from the settings and what's been found."""
import sys
import time
from pathlib import Path
from types import SimpleNamespace as NS

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import checklist as C  # noqa: E402


def host(name, status="green", relay="", agent_id=None, last_change=None):
    return NS(name=name, status=status, relay=relay, agent_id=agent_id, removed=False, maint_until=None,
              last_change=last_change or time.time() - 7200)


def monitor(opts=None, agents=None, hosts=None, service_on=(), sites=0, tls=False):
    ag = {a["id"]: a for a in (agents or [])}
    return NS(opts=opts or {}, agents=NS(agents=ag), hosts={h.name: h for h in hosts or []},
              service_config=lambda a: {"on": a["id"] in service_on},
              tls_builtin=lambda: tls,
              wordpress=lambda aid: {"sites": [{}] * sites} if aid == "a1" else {})


def ids(v):
    return {r["id"]: r for r in v["items"]}


def test_a_fresh_install_offers_the_basics_only():
    v = C.view(monitor(hosts=[host("PC01")]), [], "1.120.0")
    got = ids(v)
    assert set(got) == {"email", "phone", "voice", "agents", "hints", "report", "api"}   # no agents yet: no agent rows
    assert not any(r["done"] for r in v["items"]) and v["todo"] == 7


def test_rows_tick_themselves_and_only_show_where_they_help():
    agents = [{"id": "a1", "os_family": "windows"}, {"id": "a2", "os_family": "linux"}]
    hosts = [host("SRV01", agent_id="a1"), host("PC02", status="red"), host("REMOTE01", relay="srv01")]
    m = monitor({"email_send": "smtp", "email_to": ["it@example.local"], "agent_sfc": "all", "notify_services": ["notify.mobile_app_phone"]},
                agents, hosts, service_on={"a1"}, sites=3)
    got = ids(C.view(m, ["voice"], "1.120.0"))
    assert got["email"]["done"] and got["digest"]["done"] and got["phone"]["done"] and got["sfc"]["done"]
    assert got["voice"]["skipped"] and not got["voice"]["done"]
    assert not got["service"]["done"] and got["service"]["why"] == "On for 1 · 1 could have it too (1 Linux)"
    assert got["relays"]["done"] and got["relays"]["why"] == "In use for 1 device"
    assert got["wordpress"]["why"] == "3 sites found · no Wordfence key" and not got["wordpress"]["done"]
    assert got["https"]["why"] == "Agents report over plain HTTP" and got["action1"]["why"] == "No API key"
    assert got["digest"]["new"] is False      # in use: not flagged new


def test_relays_offered_for_devices_that_stopped_answering():
    agents = [{"id": "a1", "os_family": "windows"}]
    m = monitor(agents=agents, hosts=[host("PC02", status="red"), host("PC03", status="red", last_change=time.time() - 60)])
    r = ids(C.view(m, [], "1.120.0"))["relays"]
    assert not r["done"] and r["why"].startswith("1 device not answering Home Assistant for over an hour")
    assert "relays" not in ids(C.view(monitor(agents=agents, hosts=[host("PC01")]), [], "1.120.0"))


def test_live_view_keeps_two_hours_of_readings():
    import agentlive as L
    rec, t = [], 1_000_000.0
    for i in range(300):                                 # 2.5 hours, every 30 s
        rec = L.add_recent(rec, {"cpu": i % 100, "mem": 40}, t + i * 30)
    now = t + 299 * 30
    s = L.live_series(rec, now)
    assert len(s["cpu"]) == 241 and s["cpu"][-1] == [now, 99.0, 99.0, 99.0]
    assert s["cpu"][0][0] >= now - 7200
    rec = L.add_recent(rec, {"cpu": None, "mem": 41}, now + 30)
    assert L.live_series(rec, now + 30)["mem"][-1][1] == 41.0 and L.live_series(rec, now + 30)["cpu"][-1][0] == now


def test_agents_that_update_themselves_and_off_by_default_features():
    """1.133 (owner, 13 Dec): Agents that update themselves, by the kinds of agent in use (router and firewall agents
    once they can check an update), and the features that are off until an admin turns them on."""
    agents = [{"id": "a1", "os_family": "windows"}, {"id": "r1", "os_family": "linux", "agent_kind": "sh", "usign": True},
              {"id": "f1", "os_family": "linux", "agent_kind": "sh"}]       # a firewall agent without the key yet
    m = monitor({}, agents, [host("SRV01", agent_id="a1")])
    m.agent_settings = {"auto_update": {"windows": True}}
    got = ids(C.view(m, [], "1.133.0"))
    assert got["autoupdate"]["why"] == "Off for OpenWrt" and not got["autoupdate"]["done"] and got["autoupdate"]["new"]
    m.agent_settings["auto_update"]["openwrt"] = True
    assert ids(C.view(m, [], "1.133.0"))["autoupdate"]["done"]
    assert {"actions", "messages", "badlists"} <= set(got) and not got["actions"]["done"]
    m.opts = {"agent_actions": True, "messages": True, "threatfox_api_key": "made-up"}
    got = ids(C.view(m, [], "1.133.0"))
    assert got["actions"]["done"] and got["messages"]["done"] and got["badlists"]["done"]


def test_newer_features_are_offered_where_they_help():
    """1.146 to 1.148: deployment groups, scheduled actions, remote control, the monthly report, the API, and the
    Defender scan before an agent update."""
    agents = [{"id": "a1", "os_family": "windows"}]
    hosts = [host("SRV01", agent_id="a1")]
    m = monitor({"agent_actions": True, "remote_control": True, "api_enabled": True}, agents, hosts)
    m.schedules = lambda: [{"id": "s1"}]
    m.deploy = NS(groups=[])
    m.report = NS(data={"settings": {"on": True, "to": ["it@example.local"]}})
    m.agent_settings = {"auto_update": {"windows": True}, "av_scan": {"devices": ["SRV01"]}, "api_keys": [{"id": "k1"}]}
    got = ids(C.view(m, [], "1.148.0"))
    assert got["schedules"]["done"] and not got["deploy"]["done"] and got["remote"]["done"] and got["report"]["done"]
    assert got["api"]["done"] and got["avscan"]["done"] and got["avscan"]["why"] == "On, on 1 device"
    assert got["deploy"]["open"] == "deploy" and got["schedules"]["open"] == "schedules" and got["report"]["open"] == "report"
    m.opts = {}                                   # actions off: no schedules or groups to offer
    got = ids(C.view(m, [], "1.148.0"))
    assert "schedules" not in got and "deploy" not in got and not got["remote"]["done"] and not got["api"]["done"]
    assert got["avscan"]["new"] is False          # it's done, so not New
