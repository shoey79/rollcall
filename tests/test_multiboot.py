"""One PC, several operating systems (GitHub #29): devices combined into one PC, the running OS monitored, the others
never alerting for being off. Names and addresses are made up.

Run from the repository root:  python3 -m pytest tests/test_multiboot.py
"""
import asyncio
import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import main  # noqa: E402
import multiboot  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def test_store_combine_separate_and_forget(tmp_path):
    st = multiboot.Store(tmp_path / "mb.json")
    ok = lambda k: True  # noqa: E731
    assert st.combine("pc01-linux", "pc01-win", ok) == "pc01-win"
    assert st.members("pc01-linux") == st.members("pc01-win") == ["pc01-win", "pc01-linux"]
    with pytest.raises(ValueError, match="already"):
        st.combine("pc01-win", "pc01-linux", ok)
    assert st.combine("pc01-bsd", "pc01-linux", ok) == "pc01-win"        # into the PC's main entry
    assert multiboot.Store(tmp_path / "mb.json").members("pc01-bsd") == ["pc01-win", "pc01-bsd", "pc01-linux"]   # saved
    st.combine("pc01-x", "pc01-win", ok)
    with pytest.raises(ValueError, match="up to 4"):
        st.combine("pc01-y", "pc01-win", ok)
    st.separate("pc01-win")                                                # the main entry leaves: the next takes over
    assert st.members("pc01-linux") == ["pc01-bsd", "pc01-linux", "pc01-x"] and st.members("pc01-win") == []
    st.forget("pc01-linux")
    st.forget("pc01-x")
    assert st.members("pc01-bsd") == [] and st.links == {}


def test_who_is_running():
    now = 10_000.0
    win = {"key": "w", "agent": True, "seen": now - 2000, "up": True}    # same address: ping answers for both
    lin = {"key": "l", "agent": True, "seen": now - 60, "up": True}
    assert multiboot.running([win, lin], now, 600) == "l"                # the agent that's talking
    assert multiboot.running([{**win, "live": True}, lin], now, 600) == "w"   # its agent service connected
    assert multiboot.running([{**win, "seen": now - 5000}, {**lin, "seen": now - 5000}], now, 600) == ""
    assert multiboot.running([{"key": "a", "up": False}, {"key": "b", "up": True}], now, 600) == "b"   # ping only


def test_the_os_not_running_never_alerts(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "BOOT_PATH", tmp_path / "multiboot.json")
    m, sent = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "10.0.1.30", "checks": []},
                                              {"id": "pc01-linux", "name": "PC01 Linux", "host": "10.0.1.30", "checks": []}])
    up = {"v": False}

    async def fake_ping(ip, *a, **k):
        return up["v"], 1.0

    async def fake_resolve(h):
        return h
    monkeypatch.setattr(main, "ping", fake_ping)
    monkeypatch.setattr(main, "resolve", fake_resolve)
    win, lin = m.hosts["pc01"], m.hosts["pc01-linux"]
    m.boot.combine("pc01-linux", "pc01", lambda k: k in m.hosts)
    now = time.time()
    win.agent_id, lin.agent_id = "a-win", "a-lin"
    win.agent_seen, lin.agent_seen = now - 3600, now - 30                # Linux is the one running
    up["v"] = True
    for _ in range(3):
        for h in (win, lin):
            asyncio.run(m.check(h))
    assert lin.status == main.GREEN and lin.boot_running == "pc01-linux"
    assert win.status == main.MAINT and win.off_schedule                 # not running: normal, never red
    view = m.boot_view(win)
    assert view["running"] == "pc01-linux" and [x["running"] for x in view["members"]] == [False, True]
    assert m.boot_view(lin)["of"] == "pc01"
    # switched to Windows: its agent talks, Linux's goes quiet
    win.agent_seen, lin.agent_seen = time.time(), time.time() - 3600
    for _ in range(3):
        for h in (win, lin):
            asyncio.run(m.check(h))
    assert win.status == main.GREEN and lin.status == main.MAINT
    # PC switched off: the main entry alerts as the PC; the other stays quiet
    win.agent_seen = time.time() - 3600
    up["v"] = False
    for _ in range(4):
        for h in (win, lin):
            asyncio.run(m.check(h))
    assert win.status == main.RED and lin.status == main.MAINT and lin.off_schedule
    assert not any("PC01 Linux" in t for _, t, _ in sent)


def test_api_and_page(tmp_path, monkeypatch):
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'add_post("/api/hosts/{key}/multiboot", editor_only(multiboot_set))' in src
    assert "self.boot.forget(h.key)" in src
    assert "if (bootOther(h)) return false;" in PAGE and "function bootBox(h)" in PAGE and "bootBox(hh)" in PAGE
    assert "listedHosts().map(bootRunner)" in PAGE and "${bootLine(h)}" in PAGE
    json.dumps(multiboot.Store(tmp_path / "x.json").links)


def test_not_needed_here_and_bringing_it_back(tmp_path, monkeypatch):
    """Owner, 25 Dec: a "Not needed here" for the offer, with a way for admins to bring it back."""
    monkeypatch.setattr(main, "BOOT_PATH", tmp_path / "multiboot.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "10.0.1.30", "checks": []},
                                           {"id": "srv01", "name": "SRV01", "host": "10.0.1.31", "checks": []}])
    pc, srv = m.hosts["pc01"], m.hosts["srv01"]
    assert m.boot_view(srv) is None                                     # offered
    m.boot.hide("srv01")
    assert m.boot_view(srv) == {"offer": False} and m.boot_view(pc) is None
    assert multiboot.Store(tmp_path / "multiboot.json").hidden == {"srv01"}   # kept
    m.opts["multiboot_offer"] = False                                   # "Hide on every device"
    assert m.boot_view(pc) == {"offer": False}
    m.opts["multiboot_offer"] = True
    m.boot.show_all()                                                   # Settings: turned back on
    assert m.boot_view(srv) is None and multiboot.Store(tmp_path / "multiboot.json").hidden == set()
    m.boot.hide("srv01")
    m.boot.forget("srv01")                                              # a removed device is forgotten
    assert m.boot.hidden == set()
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'if changes.get("multiboot_offer") is True:' in src and 'await live.save({"multiboot_offer": False}' in src
    assert 'data-boothide="*"' in PAGE and "Not needed here" in PAGE and "if (b && b.offer === false) return" in PAGE
