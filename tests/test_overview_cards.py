"""The new Overview's cards (1.138, owner's request 19 Dec): disks filling up, backups, certificates in the next 90 days
and failed sign-ins, all from what Rollcall already has. Names and addresses are made up."""
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import agents as agentlib  # noqa: E402
import certcheck  # noqa: E402
import main  # noqa: E402
import overview as ov  # noqa: E402
import uiprefs  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from test_ip_change_and_acks import monitor  # noqa: E402

DAY = 86400
NOW = 1_800_000_000.0
Z = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731


def daily(start, rate, days=90, drop_at=None, drop=0.0):
    return [[NOW - (days - i) * DAY, start + rate * i - (drop if drop_at is not None and i >= drop_at else 0), 0, 0]
            for i in range(days + 1)]


# -- disks ---------------------------------------------------------------------------------------------------------
def test_a_growing_drive_says_when_it_fills():
    f = ov.disk_forecast(daily(800, 2.0), 1000, NOW)   # 980 used, 2 GB a day: 10 days
    assert f["days"] == 10 and f["rate"] == 2.0 and f["used"] == 980 and f["pct"] == 98.0 and f["state"] == "soon"
    assert ov.disk_forecast(daily(100, 5.0), 1000, NOW)["state"] == "watch"    # 550 used, 450 left: 90 days
    assert ov.disk_forecast(daily(100, 2.0), 1000, NOW)["state"] == "later"


def test_flat_shrinking_slow_and_new_drives():
    st = lambda *a, **k: ov.disk_forecast(daily(*a, **k), 1000, NOW)["state"]  # noqa: E731
    assert st(500, 0.0) == "steady" and st(500, -1.0) == "steady"   # not growing, shrinking
    assert st(100, 0.05) == "steady"                                # full in about 50 years
    assert st(500, 1.0, days=4) == "new"                            # under a week of history
    assert ov.disk_forecast([], 1000, NOW)["state"] == "new"
    assert ov.disk_forecast(daily(0.5, 0.05), 1.0, NOW) is None     # a small partition isn't counted


def test_a_clean_up_starts_the_rate_again():
    # filling fast for two months, then 300 GB freed and only slowly since: the slow rate counts, not the fast one
    pts = [[NOW - (90 - i) * DAY, 300 + 8 * i if i < 60 else 300 + 8 * 60 - 300 + 0.5 * (i - 60), 0, 0] for i in range(91)]
    f = ov.disk_forecast(pts, 600, NOW)   # 495 used now: 105 GB at half a GB a day, not 13 days at 8
    assert f and abs(f["rate"] - 0.5) < 0.01 and f["days"] == 210 and f["state"] == "later"


def test_every_drive_soonest_first_with_counts():
    f = lambda d: {"days": d, "pct": 50, "used": 1, "size": 2, "rate": 1,  # noqa: E731
                   "state": "steady" if d is None else "soon" if d <= 30 else "watch" if d <= 90 else "later"}
    rows = [{"key": f"k{i}", "name": f"SRV0{i}", "vol": "D:", "forecast": f(d)} for i, d in enumerate([300, 20, 90, 5, None, 60])]
    rows.append({"key": "x", "name": "X", "vol": "C:", "forecast": None})   # a small partition
    out = ov.disks(rows)
    assert [r["days"] for r in out] == [5, 20, 60, 90, 300, None]
    assert ov.counts(out, "state") == {"soon": 2, "watch": 2, "later": 1, "steady": 1}


# -- backups -------------------------------------------------------------------------------------------------------
def store(nights=7, failed_last=("FS02",)):
    vms = {}
    for d in range(nights, 0, -1):
        s = NOW - d * DAY
        for i, vm in enumerate(["DC01", "FS02", "SQL01"]):
            st = "Failed" if d == 1 and vm in failed_last else "Success"
            vms.setdefault(vm.lower(), {"name": vm, "w": []})["w"].append([s + i * 600, s + i * 600 + 500, "Servers nightly", st, "a1"])
    return vms


def job(name, result="Success", fin=NOW - 3 * 3600, level="ok", why=""):
    return {"key": "vbr01", "name": "VBR01", "job": {"name": name, "result": result, "_finished": fin}, "level": level, "why": why}


def test_last_run_counts_its_vms_and_says_which_failed():
    out = ov.backups([job("Servers nightly", "Failed", level="crit", why="failed")], store(), NOW)
    b = out[0]
    assert (b["vms"], b["of"]) == (2, 3) and [f["vm"] for f in b["failed"]] == ["FS02"]
    assert b["runs"] == ["ok"] * 6 + ["bad"] and b["level"] == "crit"


def test_problems_first_and_every_job_listed():
    # a monthly job last run 20 days ago, and one with no finish time yet, are listed too (owner's report, 19 Dec)
    jobs = [job("Archive", fin=NOW - 20 * DAY), job("File servers"), job("Servers nightly", "Failed", level="crit"),
            job("Offsite copy", "Warning", level="warn", why="warning"), job("New job", fin=None)]
    assert [b["job"] for b in ov.backups(jobs, {}, NOW)] == ["Servers nightly", "Offsite copy", "Archive", "File servers", "New job"]
    assert len(ov.backups([job(f"Job {i:02}") for i in range(30)], {}, NOW)) == 30   # all of them; the card shows 8
    # a job with no windows (an agent backup, Microsoft 365) still shows, without VM counts
    assert "vms" not in ov.backups([job("File servers")], {}, NOW)[0]


def test_runs_a_few_hours_apart_are_separate():
    vms = {"sql01": {"name": "SQL01", "w": [[NOW - h * 3600, NOW - h * 3600 + 300, "SQL logs", "Success", "a1"] for h in (12, 8, 4)]}}
    b = ov.backups([job("SQL logs")], vms, NOW)[0]
    assert b["runs"] == ["ok", "ok", "ok"] and b["start"] == NOW - 4 * 3600


# -- certificates --------------------------------------------------------------------------------------------------
def test_certificates_soonest_first_and_once_each():
    items = [{"key": "web01", "device": "WEB01", "name": "intranet.example.local", "expires": NOW + 12 * DAY + 60, "source": "agent", "used_by": []},
             {"key": "web01", "device": "WEB01", "name": "intranet.example.local", "expires": NOW + 12 * DAY + 900, "source": "https", "used_by": []},
             {"key": "prn", "device": "PRINTER01", "name": "printer01", "expires": NOW - 3 * DAY, "source": "https", "used_by": []},
             {"key": "dc01", "device": "DC01", "name": "dc01.example.local", "expires": NOW + 200 * DAY, "source": "agent", "used_by": []}]
    c = ov.certs(items, NOW)
    assert [(x["name"], x["days"], x["source"], x["state"]) for x in c] == [
        ("printer01", -3, "https", "expired"), ("intranet.example.local", 12, "agent", "soon"), ("dc01.example.local", 200, "agent", "ok")]


def test_agent_certs_skip_replaced_and_old_ones():
    certs = [{"thumbprint": "aa", "subject": "CN=web01.example.local", "not_after": Z(NOW + 10 * DAY), "used_by": ["IIS"]},
             {"thumbprint": "bb", "subject": "CN=old.example.local", "not_after": Z(NOW - 90 * DAY), "used_by": []}]
    states = {"aa": ("warn", ""), "bb": ("old", "")}
    out = ov.agent_certs("web01", "WEB01", certs, states)
    assert [(c["name"], c["used_by"]) for c in out] == [("web01.example.local", ["IIS"])]


# -- failed sign-ins -----------------------------------------------------------------------------------------------
def hist():
    fl = [{"count": 40, "filtered": 0, "_rx": NOW - 20 * 3600 - 60,
           "top": [{"account": "admin", "source": "203.0.113.14", "count": 38}, {"account": "CONTOSO\\jsmith", "source": "PC07", "count": 2}]},
          {"count": 5, "filtered": 2, "_rx": NOW - 600, "top": [{"account": "CONTOSO\\jsmith", "source": "PC07", "count": 3},
                                                                  {"account": "svc_scan", "source": "SRV01", "count": 2, "filtered": True}]},
          {"count": 99, "filtered": 0, "_rx": NOW - 2 * DAY, "top": [{"account": "old", "source": "x", "count": 99}]}]
    sec = [{"id": 4740, "account": "CONTOSO\\jsmith", "time": Z(NOW - 900), "source": "PC07", "_rx": NOW - 600},
           {"id": 4740, "account": "CONTOSO\\jsmith", "time": Z(NOW - 900), "source": "PC07", "_rx": NOW - 300},   # the same one again
           {"id": 4720, "account": "CONTOSO\\new", "_rx": NOW - 600}]
    return [{"key": "dc01", "name": "DC01", "failed_logons": fl, "security": sec}]


def test_signins_by_hour_with_the_busiest_accounts():
    s = ov.signins(hist(), NOW)
    assert s["total"] == 43 and s["lockouts"] == 1 and s["devices"] == 1   # filtered ones and over a day ago don't count
    assert s["hours"][3] == 40 and s["hours"][23] == 3 and sum(s["hours"]) == 43
    assert [(t["account"], t["count"], t["locked"]) for t in s["top"]] == [("admin", 38, False), ("CONTOSO\\jsmith", 5, True)]


def test_signins_without_names_for_viewers():
    s = ov.signins(hist(), NOW, detail=False)
    assert s["total"] == 43 and "top" not in s and "locked" not in s and "203.0.113.14" not in json.dumps(s)


# -- the setting and the cert check --------------------------------------------------------------------------------
def test_hidden_cards_setting():
    assert uiprefs.clean({"ov_hide": ["disks", "signins"]}) == {"ov_hide": ["disks", "signins"]}
    for bad in (["disks", "disks"], ["weather"], "disks"):
        with pytest.raises(ValueError):
            uiprefs.clean({"ov_hide": bad})


def test_the_https_check_remembers_the_expiry(tmp_path):
    import asyncio
    import ssl
    from test_tlsscan import _cert
    _cert(tmp_path)   # valid for 200 days
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")

    async def go():
        async def handle(r, w):
            try:
                await r.read(10)
            except Exception:  # noqa: BLE001
                pass
            w.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        port = srv.sockets[0].getsockname()[1]
        res = await certcheck.check("127.0.0.1", port, "srv01.contoso.local", 30, 7, 3)
        srv.close()
        return port, res
    port, res = asyncio.run(go())
    exp, subject = certcheck.SEEN[("127.0.0.1", port)]
    assert res[0] is True and 199 <= (exp - time.time()) / DAY <= 200 and "srv01.contoso.local" in subject


# -- all together, from a Monitor ----------------------------------------------------------------------------------
def test_monitor_builds_every_card(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [
        {"id": "fs01", "name": "FS01", "host": "10.0.1.21", "checks": []},
        {"id": "vbr01", "name": "VBR01", "host": "10.0.1.40", "checks": []},
        {"id": "web", "name": "WEB01", "host": "10.0.1.30", "checks": ["cert:443"]}])
    now = time.time()
    m.agents = SimpleNamespace(agents={"a1": {"id": "a1", "os_family": "windows"}, "a2": {"id": "a2", "os_family": "windows"}})
    fs, vbr, web = m.hosts["fs01"], m.hosts["vbr01"], m.hosts["web"]
    fs.agent_id, vbr.agent_id = "a1", "a2"
    fs.agent_report = agentlib.normalize_report({"checks": {"certs": {"certs": [
        {"thumbprint": "aa" * 20, "subject": "CN=fs01.example.local", "not_before": Z(now - 300 * DAY), "not_after": Z(now + 20 * DAY)}]}}})
    vbr.agent_report = agentlib.normalize_report({"checks": {"backups": {"jobs": [
        {"source": "Backup & Replication", "id": "j1", "name": "File servers", "type": "Backup", "result": "Success",
         "finished": Z(now - 3600), "last_success": Z(now - 3600), "runs": [Z(now - 7200)]}]}}})
    for i in range(30, -1, -1):
        m.metrics.record("fs01", now - i * DAY, {"disk|D:|used": 1500 + 10 * (30 - i), "disk|D:|size": 2048})
    fs.agent_history["failed_logons"] = [{"count": 7, "filtered": 0, "_rx": now - 100, "top": [{"account": "admin", "source": "203.0.113.14", "count": 7}]}]
    svc = next(s for s in web.services if s.kind == "cert")
    svc.cert_until, svc.cert_name = now + 40 * DAY, "CN=www.example.local"
    c = m.overview_cards(True, now)
    assert c["disks"][0]["name"] == "FS01" and c["disks"][0]["vol"] == "D:" and 20 <= c["disks"][0]["days"] <= 26 and c["disks"][0]["state"] == "soon"
    assert c["backups"][0]["job"] == "File servers" and c["backups"][0]["level"] == "ok"
    assert [(x["device"], x["source"]) for x in c["certs"]] == [("FS01", "agent"), ("WEB01", "https")]
    sm = m.overview_summary(True, now)
    assert sm["disks"] == {"total": 1, "counts": {"soon": 1}, "licences": 0} and sm["backups"]["counts"] == {"ok": 1}
    assert sm["certs"]["counts"] == {"soon": 1, "watch": 1} and sm["signins"]["total"] == 7
    assert c["signins"]["total"] == 7 and c["signins"]["top"][0]["account"] == "admin"
    assert "top" not in m.overview_cards(False, now)["signins"]
    # an ignored drive isn't forecast, whether ignored on the device or for every device (owner's report, 19 Dec)
    m.agent_settings["hosts"].setdefault("fs01", {})["ignore"] = ["disk:D"]
    assert m.overview_cards(True, now + 3600)["disks"] == []
    m.agent_settings["hosts"]["fs01"]["ignore"] = []
    m.agent_settings["global_ignore"] = ["disk:*"]
    assert m.overview_cards(True, now + 7200)["disks"] == []
    m.agent_settings["global_ignore"] = []
    # every job ignored: nothing to show, so no card (owner, 20 Dec)
    m.agent_settings["hosts"].setdefault("vbr01", {})["ignore"] = ["backup:*"]
    assert m.overview_summary(True, now + 5400)["backups"] is None
    m.agent_settings["hosts"]["vbr01"]["ignore"] = []
    # no Veeam server, no backups card; no Windows agents, no sign-ins card
    vbr.agent_report, fs.agent_id, vbr.agent_id = None, None, None
    c = m.overview_cards(True, now + 9000)
    assert c["backups"] is None and c["signins"] is None


def test_disk_rate_is_steady_and_the_graph_agrees():
    """Owner, 24 Dec: the Disks card said a drive was full in 12 days and its graph said 155. One forecast for both: a
    weighted Theil-Sen rate since the last clean-up, recent days counting more, one-off jumps barely counting."""
    import time
    from pathlib import Path
    import overview as ov
    DAY = 86400
    now = time.time()
    today = int(now // DAY)

    def fc(vals, size):
        return ov.disk_forecast([[(today - len(vals) + 1 + i) * DAY, v, v, v] for i, v in enumerate(vals)], size, now)
    spike = [400] * 30
    spike[20] = 650
    assert fc(spike, 700)["rate"] == 0                                           # one spike: not growing
    batches = fc([300 + (i // 7) * 40 for i in range(60)], 700)
    assert batches["state"] == "soon" and 5 < batches["rate"] < 6.5              # weekly batches still count
    stopped = fc([300 + 5 * i for i in range(40)] + [500] * 20, 700)
    assert stopped["state"] == "steady"                                          # stopped three weeks ago
    shape = [500] * 12 + [520, 540, 560, 650, 790, 790, 320, 430, 430, 430, 430, 470, 520, 520, 560, 560, 560, 570, 550, 560]
    f = fc(shape, 701)
    assert f["cleanup"] is True and f["based_on_days"] == 14 and f["state"] == "soon"
    src = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "main.py").read_text()
    api = src[src.index("    async def host_metrics(req):"):src.index('        out["forecast"] = fc')]
    assert "ovlib.disk_forecast(" in api and "metricslib.disk_forecast(" not in api
