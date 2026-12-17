"""1.135.0-test.1: signed updaters in the compromise check, graphs under their own row, Remote Desktop links, OS version
filters, section shading, and Exchange/cluster on the preferred side."""
import asyncio
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import agents  # noqa: E402
import compromise as C  # noqa: E402

PAGE = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
EDGE = {"k": "run", "n": "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnce\\msedge_cleanup_{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
        "c": '"C:\\Program Files (x86)\\Microsoft\\EdgeWebView\\Application\\159.0.4402.55\\Installer\\setup.exe" --delete-old-versions',
        "x": "", "s": "Microsoft Corporation"}


def _ioc(*items):
    return C.normalize({"items": list(items)})


def test_signed_updater_run_entries_are_known_good(tmp_path):
    """Owner, 17 Dec: Edge WebView's RunOnce cleanup showed as new after every update."""
    st = C.Store(tmp_path)
    st.update("a1", _ioc(), "h0", (), 1000)                                        # the normal
    d = st.update("a1", _ioc(EDGE), "h1", (), 2000)
    assert not d["new"]
    bad = dict(EDGE, n=EDGE["n"].replace("msedge_cleanup", "evil"), c="C:\\Users\\Public\\x.exe", s="Microsoft Corporation")
    unsigned = dict(EDGE, n=EDGE["n"].replace("msedge_cleanup", "other"), s="")
    d = st.update("a1", _ioc(EDGE, bad, unsigned), "h2", (), 3000)
    assert len(d["new"]) == 2                                                       # outside Program Files, and unsigned


def test_expected_everywhere_still_matches_after_an_update():
    pat = "run:" + C.loose_pattern(EDGE["n"])
    later = {"kind": "run", "name": EDGE["n"].replace("F3017226", "0A1B2C3D")}
    assert pat.endswith("msedge_cleanup_*") and C.pattern_hit([pat], later)


def test_table_graphs_open_under_their_own_row():
    """Owner, 15 Dec: Graph on the Inlet row opened up in the tiles."""
    assert 'mBtn("tempRow:" + t.label' in PAGE and 't !== inlet && t !== exhaust' not in PAGE


def test_remote_desktop_file_and_button(tmp_path):
    import main
    from aiohttp.test_utils import TestClient, TestServer
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [{"id": "pc01", "name": "PC01", "host": "pc01.contoso.local", "checks": []},
                                   {"id": "pc02", "name": "PC02", "host": "10.0.1.22", "checks": [], "no_rdp": True}])
    for k in ("pc01", "pc02"):
        m.hosts[k].agent_id = "a-" + k
        m.hosts[k].agent_report = {"hostname": k.upper()}
    m.agents = type("A", (), {"agents": {"a-pc01": {"rdp_on": True}, "a-pc02": {"rdp_on": True}}})()
    m.opts["rdp_gateway"] = "rdgw.example.local"
    assert m.rdp_target(m.hosts["pc01"]) == "pc01.contoso.local" and m.rdp_target(m.hosts["pc02"]) is None
    mp.setattr(main, "SUPERVISOR_TOKEN", "")
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        out = []
        async with TestClient(TestServer(app)) as c:
            for key in ("pc01", "pc02"):
                r = await c.get(f"/api/hosts/{key}/rdp")
                out.append((r.status, await r.read(), r.headers.get("Content-Disposition", "")))
        return out
    (code, body, disp), second = asyncio.run(go())
    text = body.decode()
    assert code == 200 and 'filename="PC01.rdp"' in disp
    assert "full address:s:pc01.contoso.local" in text and "gatewayhostname:s:rdgw.example.local" in text
    assert "username" not in text.lower() and "password" not in text.lower()
    assert second[0] == 404
    mp.undo()
    assert "function rdpBtn(h)" in PAGE and 'id="fNoRdp"' in PAGE and "rdp://full%20address=s:" in PAGE


def test_os_version_and_build_conditions():
    assert 'osver:   {label: "OS version (agent)"' in PAGE and 'build:   {label: "OS build (agent)"' in PAGE
    assert 'case "osver":' in PAGE and 'case "build":' in PAGE and '<datalist id="osList">' in PAGE
    assert '{key: "os_build", label: "OS build"' in PAGE


def test_settings_sections_have_a_shaded_heading_bar():
    assert ".st-sec>h4,dialog:not(#detDlg) .sect>h3{background:color-mix(in srgb,var(--accent) 14%" in PAGE


def test_exchange_and_cluster_on_the_preferred_side():
    x = {"databases": [{"name": "DB01", "status": "Healthy", "index": "Healthy", "message": "", "active": False,
                        "copy_queue": 0, "replay_queue": 0, "pref": 1, "active_on": "EX02.contoso.local"}],
         "cluster_owner": "EX01", "queues": {}}
    lvl, why = agents.exchange_state(x, time.time(), 250, "EX01")
    assert lvl == agents.WARN and "DB01 is active on EX02, not here, its preferred server" in why
    x["databases"][0]["pref"] = 2
    assert "Cluster core group is on this server, but its databases are active on EX02" in agents.exchange_state(x, time.time(), 250, "EX01")[1]
    x["databases"][0].update(active=True, status="Mounted", active_on="EX01")
    assert agents.exchange_state(x, time.time(), 250, "EX01")[0] == agents.OK
