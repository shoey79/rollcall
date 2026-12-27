"""Deployment groups (1.146): admins make their own groups of Windows agent devices and the winget apps each should
have; Rollcall sends each device the steps it needs, one at a time, as the actions it already signs. Nothing is
built in. Made-up names only (PC01, PC02, SRV01, CONTOSO).

Run from the repository root:  python3 -m pytest tests/test_deploy.py
"""
import asyncio
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
sys.path.insert(0, str(ROOT / "tests"))
import actions as actlib  # noqa: E402
import deploy as D  # noqa: E402
import main  # noqa: E402

PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
SRC = (APP / "main.py").read_text(encoding="utf-8")
BODY = {"name": "Baseline", "devices": ["pc01", "pc02"], "when": "now", "open": "idle",
        "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "keep"}, {"id": "7zip.7zip", "name": "7-Zip", "want": "once"},
                 {"id": "TheDocumentFoundation.LibreOffice", "name": "LibreOffice", "want": "keep"}]}


def test_nothing_is_built_in(tmp_path):
    g = D.Groups(tmp_path / "deploy.json")
    assert g.groups == []                                                   # no groups of its own
    for bad, why in (({**BODY, "name": " "}, "name"), ({**BODY, "when": ""}, "when"), ({**BODY, "open": ""}, "open"),
                     ({**BODY, "apps": [{"id": "Google.Chrome", "name": "Chrome"}]}, "what to do"),
                     ({**BODY, "apps": [{"id": "Notepad++.Notepad++", "want": "pin"}]}, "version"),
                     ({**BODY, "when": "window", "window": {"from": "19:00", "to": "19:00"}}, "window")):
        with pytest.raises(ValueError, match=f"(?i){why}"):
            g.put(bad, "admin")
    once = {**BODY, "open": "", "apps": [{"id": "7zip.7zip", "name": "7-Zip", "want": "once"}]}
    assert g.put(once, "admin")["open"] == ""                               # nothing to close: not asked
    s = g.put({**BODY, "name": "Office", "devices": ["pc01", "gone"]}, "admin", known_keys={"pc01", "pc02"})
    assert s["devices"] == ["pc01"] and s["by"] == "admin" and not s["pilot"] and not s["alert"]
    with pytest.raises(ValueError, match="already"):
        g.put({**BODY, "name": "office"}, "admin")
    assert D.Groups(tmp_path / "deploy.json").get(s["id"])["name"] == "Office"   # kept
    g.forget_device("pc01")
    assert g.get(s["id"])["devices"] == []
    assert g.delete(s["id"]) and not g.get(s["id"])


def test_what_each_app_needs():
    keep, pin, once, rm = ({"id": "x", "want": w, **({"version": "8.7.4"} if w == "pin" else {})} for w in ("keep", "pin", "once", "uninstall"))
    old, new = [{"name": "X", "version": "1.0", "_arp": "2.0"}], [{"name": "X", "version": "2.0", "_arp": "2.0"}]
    assert D.need(keep, [], "2.0") == ("install", "2.0", None)
    assert D.need(keep, old, "2.0")[:2] == ("update", "2.0") and D.need(keep, new, "2.0")[0] == ""
    assert D.need(once, old, "2.0")[0] == "" and D.need(once, [], "2.0")[:2] == ("install", "2.0")
    assert D.need(pin, [], "9.0")[:2] == ("install", "8.7.4")
    assert D.need(pin, [{"version": "8.6"}], "9.0")[:2] == ("update", "8.7.4")
    assert D.need(pin, [{"version": "8.8"}], "9.0")[0] == ""                # never downgraded
    assert D.need(rm, old, "2.0")[0] == "uninstall" and D.need(rm, [], "2.0")[0] == ""


def test_copies_by_catalogue_then_name():
    apps = [{"name": "Google Chrome", "version": "120.0", "scope": "machine"}, {"name": "7-Zip 24.08 (x64)", "version": "24.08", "scope": "machine"},
            {"name": "Spotify", "version": "1.2", "scope": "user"}]
    match = lambda a: ("Google.Chrome", "Google Chrome", "121.0", "", "121.0.1") if "Chrome" in a["name"] else None
    assert [c["name"] for c in D.copies(apps, "google.chrome", "Google Chrome", match)] == ["Google Chrome"]
    assert D.copies(apps, "google.chrome", "Google Chrome", match)[0]["_arp"] == "121.0.1"
    assert [c["name"] for c in D.copies(apps, "7zip.7zip", "7-Zip", match)] == ["7-Zip 24.08 (x64)"]   # by name when winget can't say
    assert D.copies(apps, "Spotify.Spotify", "Spotify", match) == []      # one user's copy isn't the computer's


def test_window():
    g = {"when": "window", "window": {"from": "19:00", "to": "07:00"}}
    at = lambda hm: time.mktime(time.strptime(f"2026-12-27 {hm}", "%Y-%m-%d %H:%M"))
    assert D.in_window(g, at("20:00")) and D.in_window(g, at("03:00")) and not D.in_window(g, at("12:00"))
    assert D.in_window({"when": "window", "window": {"from": "09:00", "to": "17:00"}}, at("12:00"))
    assert D.in_window({"when": "now"}, at("12:00"))


@pytest.fixture
def mon(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    monkeypatch.setattr(main, "DEPLOY_PATH", tmp_path / "deploy.json")
    monkeypatch.setattr(main, "ACTIONS_PATH", tmp_path / "actions.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "192.168.1.21", "checks": []},
                                           {"id": "pc02", "name": "PC02", "host": "192.168.1.22", "checks": []},
                                           {"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    m.deploy, m.actions = D.Groups(tmp_path / "deploy.json"), actlib.Actions(tmp_path / "actions.json")
    m.opts["agent_actions"] = True
    agents = {f"a{k}": {"id": f"a{k}", "host_key": k, "os_family": "windows", "os": "Windows 11 Pro", "agent_version": v}
              for k, v in (("pc01", "2.1.14"), ("pc02", "2.1.14"), ("srv01", "2.1.5"))}
    m.agents = SimpleNamespace(agents=agents)
    pkgs = {"Google.Chrome": ("Google.Chrome", "Google Chrome", "143.0.1", "", "143.0.1"),
            "TheDocumentFoundation.LibreOffice": ("TheDocumentFoundation.LibreOffice", "LibreOffice", "25.8.4", "", "25.8.4.2")}
    m.winget = SimpleNamespace(latest=lambda pid: (pkgs.get(pid) or (0, 0, "24.09"))[2] if pid in pkgs or pid == "7zip.7zip" else None,
                               match=lambda a: pkgs["Google.Chrome"] if a["name"] == "Google Chrome" else None, packages={1: pkgs["Google.Chrome"]})
    sw = {"apc01": {"updated": time.time() - 60, "apps": [{"name": "Google Chrome", "version": "142.0", "scope": "machine", "arch": "x64", "code": "{C}"}]},
          "apc02": {"updated": time.time() - 60, "apps": []}, "asrv01": {"updated": time.time() - 60, "apps": []}}
    m.software = lambda aid: sw.get(aid) or {}
    sent = []

    async def installer(pid, ver, arch, install):
        if pid == "TheDocumentFoundation.LibreOffice" and ver == "bad":
            raise ValueError("It only installs per user")
        return {"app": pid, "version": ver, "arch": arch or "x64", "url": f"https://example.invalid/{pid}.msi", "sha256": "A" * 64, "itype": "msi", "args": "", "proc": ""}
    m._deploy_installer = installer

    async def now_(keys):
        sent.append(list(keys))
        return 0
    m.messages_now = now_
    m._sent, m._sw = sent, sw
    return m


def test_one_step_at_a_time_as_signed_actions(mon):
    m = mon
    g = m.deploy.put({**BODY, "devices": ["pc01", "pc02", "srv01"]}, "admin")
    assert asyncio.run(m.deploy_tick()) == 2                                 # SRV01's agent is too old: it waits
    by = {a["key"]: a for a in m.actions.items if a.get("deploy") == g["id"]}
    assert set(by) == {"pc01", "pc02"}
    assert by["pc01"]["action"] == "app_update" and by["pc01"]["pkg"] == "Google.Chrome" and by["pc01"]["version"] == "143.0.1"
    assert by["pc01"]["mode"] == "idle" and by["pc01"]["by"] == "Deployment group: Baseline"
    assert by["pc02"]["action"] == "app_install" and by["pc02"]["mode"] == "now" and by["pc02"]["url"].startswith("https://")
    assert m._sent == [["pc01", "pc02"]]
    assert asyncio.run(m.deploy_tick()) == 0                                 # one at a time on each device
    grid = m.deploy_grid(g)
    rows = {r["key"]: r for r in grid["rows"]}
    assert [c["state"] for c in rows["pc02"]["cells"]] == ["sending", "due", "due"]
    assert rows["srv01"]["cells"][0]["state"] == "cant" and "2.1.12" in rows["srv01"]["cells"][0]["detail"]
    # PC02 says it's done; its new list hasn't come: not sent again, waits for it
    by["pc02"].update(state="done", detail="Installed Google Chrome 143.0.1", updated=time.time())
    assert m.deploy_grid(g)["rows"][[r["key"] for r in m.deploy_grid(g)["rows"]].index("pc02")]["cells"][0]["state"] == "waiting"
    assert asyncio.run(m.deploy_tick()) == 1                                 # its next app: 7-Zip
    nxt = [a for a in m.actions.items if a["key"] == "pc02" and a["state"] == "sent"][0]
    assert nxt["pkg"] == "7zip.7zip" and nxt["version"] == "24.09"
    # PC01's update said it worked, its new list came, and Chrome is still the old version: not sent again
    by["pc01"].update(state="done", detail="Installed Google Chrome 143.0.1", updated=time.time() - 30)
    m._sw["apc01"]["updated"] = time.time()
    c = next(r for r in m.deploy_grid(g)["rows"] if r["key"] == "pc01")["cells"][0]
    assert c["state"] == "cant" and "still lists version 142.0" in c["detail"]
    assert not any(a["key"] == "pc01" and a["state"] == "sent" for a in m.actions.items if a.get("deploy"))
    g["retry"] = {"pc01": time.time() + 1}
    assert next(r for r in m.deploy_grid(g)["rows"] if r["key"] == "pc01")["cells"][0]["state"] == "due"


def test_failures_retry_alert_and_the_window(mon):
    m = mon
    notes = []

    async def notify(title, msg, tag, **kw):
        notes.append((title, msg))
    m.notify = notify
    g = m.deploy.put({**BODY, "devices": ["pc02"], "alert": True, "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "keep"}]}, "admin")
    asyncio.run(m.deploy_tick())
    a = next(x for x in m.actions.items if x.get("deploy"))
    a.update(state="failed", detail="Installer exit code 1603", updated=time.time())
    asyncio.run(m.deploy_tick())
    assert notes and "Google Chrome wasn't installed" in notes[0][0] and "1603" in notes[0][1]
    cell = m.deploy_grid(g)["rows"][0]["cells"][0]
    assert cell["state"] == "failed" and "tries again later" in cell["detail"]
    a["updated"] -= D.RETRY_AFTER + 1
    assert asyncio.run(m.deploy_tick()) == 1                                 # tried again after 6 hours
    assert len(notes) == 1                                                   # one alert for one failure
    for x in m.actions.items:
        if x.get("deploy") and x["state"] == "sent":
            x.update(state="failed", detail="Installer exit code 1603", updated=time.time() - D.RETRY_AFTER - 1)
    asyncio.run(m.deploy_tick())
    for x in m.actions.items:
        if x.get("deploy") and x["state"] == "sent":
            x.update(state="failed", detail="Installer exit code 1603", updated=time.time() - D.RETRY_AFTER - 1)
    assert "Retry" in m.deploy_grid(g)["rows"][0]["cells"][0]["detail"]     # three times: then it waits for Retry
    assert asyncio.run(m.deploy_tick()) == 0
    g["retry"] = {"pc02": time.time()}
    assert asyncio.run(m.deploy_tick()) == 1
    # A window that isn't now: waits, unless Run now
    w = m.deploy.put({**BODY, "name": "Night", "devices": ["pc01"], "when": "window", "window": {"from": "03:00", "to": "03:01"},
                      "apps": [{"id": "TheDocumentFoundation.LibreOffice", "name": "LibreOffice", "want": "keep"}]}, "admin")
    if not D.in_window(w, time.time()):
        c = m.deploy_grid(w)["rows"][0]["cells"][0]
        assert c["state"] == "waiting" and "03:00" in c["detail"]
        w["run_until"] = time.time() + 3600
        assert m.deploy_grid(w)["rows"][0]["cells"][0]["state"] == "due"
    w["paused"] = True
    assert m.deploy_grid(w)["rows"][0]["cells"][0]["state"] == "waiting"


def test_try_one_first(mon):
    m = mon
    m._sw["apc01"]["apps"] = []
    g = m.deploy.put({**BODY, "devices": ["pc01", "pc02"], "pilot": True, "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "keep"}]}, "admin")
    assert asyncio.run(m.deploy_tick()) == 1                                 # PC01 first (by name)
    first = next(x for x in m.actions.items if x.get("deploy"))
    assert first["key"] == "pc01"
    assert m.deploy_grid(g)["rows"][[r["key"] for r in m.deploy_grid(g)["rows"]].index("pc02")]["cells"][0]["detail"] == "Waiting for the first device to finish"
    first.update(state="done", updated=time.time() - D.PILOT_WAIT - 1)
    assert asyncio.run(m.deploy_tick()) == 1 and any(x["key"] == "pc02" for x in m.actions.items if x.get("deploy"))


def test_uninstall_and_cant_send(mon):
    m = mon
    g = m.deploy.put({**BODY, "devices": ["pc01"], "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "uninstall"}]}, "admin")
    asyncio.run(m.deploy_tick())
    a = next(x for x in m.actions.items if x.get("deploy"))
    assert a["action"] == "app_uninstall" and a["code"] == "{C}" and a["app"] == "Google Chrome" and a["op"] == "uninstall"
    p = m.deploy.put({**BODY, "name": "Pinned", "devices": ["pc02"], "apps": [{"id": "TheDocumentFoundation.LibreOffice", "name": "LibreOffice", "want": "pin", "version": "bad"}]}, "admin")
    assert asyncio.run(m.deploy_tick()) == 0
    c = m.deploy_grid(p)["rows"][0]["cells"][0]
    assert c["state"] == "failed" and "only installs per user" in c["detail"]


def test_catalogue_search_suggests_nothing(mon):
    m = mon
    m.winget_found = lambda: [{"id": "Google.Chrome", "name": "Google Chrome", "devices": 1, "behind": 1, "latest": "143.0.1"}]
    assert [a["id"] for a in m.deploy_catalogue("")] == ["Google.Chrome"]  # only what's on your devices, until you search
    assert [a["id"] for a in m.deploy_catalogue("chrome google")] == ["Google.Chrome"]
    assert m.deploy_catalogue("nothing-like-it") == []
    m.winget = None
    assert m.deploy_catalogue("chrome") == []


def test_the_page_and_routes():
    for route in ('add_get("/api/deploy", admin_only(deploy_get))', 'add_post("/api/deploy", admin_only(deploy_save))',
                  'add_post("/api/deploy/{id}", admin_only(deploy_do))', 'add_get("/api/deploy/apps", admin_only(deploy_apps))'):
        assert route in SRC
    assert 'id="dpBtn"' in PAGE and 'id="dpDlg"' in PAGE and "No deployment groups yet" in PAGE
    assert 'document.getElementById("dpBtn").hidden = !(data.can_admin && data.actions_on);' in PAGE
    assert "Choose what to do…" in PAGE and "Suggested" not in PAGE[PAGE.index("// ---- Deployment groups"):PAGE.index("// ---- Actions on many devices")]
    assert "self.deploy.forget_device(h.key)" in SRC and "monitor.deploy_loop()" in SRC


def test_security_review(tmp_path, mon):
    """The review of 1.146: an app's name comes from the catalogue (it finds the app's copies), it must be in it, name
    matches are whole words, Retry takes only a device in the group, and a group file is checked when it's read."""
    cat = {"google.chrome": ("Google.Chrome", "Google Chrome", "143.0.1", "", "")}
    g = D.Groups(tmp_path / "d.json")
    s = g.put({**BODY, "apps": [{"id": "google.chrome", "name": "Microsoft", "want": "uninstall"}]}, "admin", catalogue=lambda p: cat.get(p.casefold()))
    assert s["apps"][0] == {"id": "Google.Chrome", "name": "Google Chrome", "want": "uninstall"}   # not the page's "Microsoft"
    with pytest.raises(ValueError, match="isn't in the winget catalogue"):
        g.put({**BODY, "name": "X", "apps": [{"id": "Made.Up", "name": "Made Up", "want": "keep"}]}, "admin", catalogue=lambda p: cat.get(p.casefold()))
    apps = [{"name": "GitHub Desktop", "version": "3.4", "scope": "machine"}, {"name": "Git", "version": "2.47", "scope": "machine"},
            {"name": "Git version 2.47.1", "version": "2.47.1", "scope": "machine"}]
    assert [c["name"] for c in D.copies(apps, "Git.Git", "Git", None)] == []          # under 4 letters: never by name
    apps2 = [{"name": "Zoom Workplace", "version": "6"}, {"name": "ZoomIt", "version": "8"}]
    assert [c["name"] for c in D.copies(apps2, "Zoom.Zoom", "Zoom", None)] == ["Zoom Workplace"]   # a whole word
    # A group file from an import, or edited by hand: checked as a saved one is
    (tmp_path / "bad.json").write_text(__import__("json").dumps({"groups": [
        {"id": "g0123456789", "name": "Fine", "devices": ["pc01"], "when": "now", "open": "idle", "apps": [{"id": "Google.Chrome", "name": "Google Chrome", "want": "keep"}],
         "retry": {"pc01": 5, "x" * 500: 1, "y": "no"}},
        {"id": "g9999999999", "name": "Bad", "devices": [], "when": "always", "apps": []},
        {"id": "../evil", "name": "Bad", "devices": [], "when": "now", "apps": []},
        "nonsense"]}))
    got = D.Groups(tmp_path / "bad.json").groups
    assert [x["name"] for x in got] == ["Fine"] and set(got[0]["retry"]) == {"pc01", "x" * 64}
    assert "deploy_package" in SRC and 'error": "That device isn\'t in this group"' in SRC


def test_settings_app_search_shows_only_matches():
    """Settings, Apps that may be updated: a search showed every ticked app too, so with many ticked it seemed to do
    nothing. It shows only what matches, ticked or not, and says when nothing on the devices does."""
    assert '<label${(q ? match : ticked || i < 40) ? "" : " hidden"} data-approw=' in PAGE
    assert "r.hidden = !(q ? r.dataset.approw.includes(q) : r.hasAttribute(\"data-on\")" in PAGE
    assert 'id="appNone"' in PAGE and 'id="svcNone"' in PAGE
    assert '[...wrap.querySelectorAll("[data-appid]")].filter(c => c.checked)' in PAGE   # hidden but ticked still saved


def test_ticking_keeps_the_scroll():
    """Ticking a device drew the editor again and jumped back to the top: where both lists were is kept."""
    assert 'was = [body.scrollTop, ...[...body.querySelectorAll(".dp-pick")].map(x => x.scrollTop)]' in PAGE
    assert "body.scrollTop = was[0];" in PAGE and "el.focus({preventScroll: true})" in PAGE
