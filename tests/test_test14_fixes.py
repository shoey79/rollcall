"""Owner's feedback on test build 13 (25 Dec): install/uninstall asked in Rollcall's own dialog and remembered on the
Software list, clearer headings in Install an app, latency on the Network tab, and the names of the addresses failed
sign-ins came from. Names and addresses are made up.

Run from the repository root:  python3 -m pytest tests/test_test14_fixes.py
"""
import asyncio
import socket
import sys
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "rollcall" / "app"
sys.path.insert(0, str(APP))
import actions as A  # noqa: E402
import main  # noqa: E402

PAGE = (APP / "web" / "index.html").read_text(encoding="utf-8")
SRC = (APP / "main.py").read_text(encoding="utf-8")


def test_installs_and_uninstalls_asked_are_remembered(tmp_path):
    acts = A.Actions(tmp_path / "a.json")
    m = types.SimpleNamespace(actions=acts)
    entry = {"app": "Notepad++ (x64)", "version": "8.9.8.1", "code": "Notepad++", "arch": "x64"}
    acts.add("pc01", "app_uninstall", "now", 0, 24, "admin", app=entry)
    acts.add("pc01", "restart", "idle", 0, 24, "admin")                      # not a software one: left out
    h = types.SimpleNamespace(key="pc01")
    v = main.Monitor.app_actions_view(m, h)
    assert v == [{"action": "app_uninstall", "app": "Notepad++ (x64)", "code": "Notepad++", "arch": "x64", "state": "sent",
                  "detail": "", "at": v[0]["at"]}]
    for a in acts.items:   # finished more than a day ago: the button comes back
        a.update(state="done", updated=time.time() - 2 * 86400)
    assert main.Monitor.app_actions_view(m, h) == []
    assert '"app_actions": self.app_actions_view(h)' in SRC
    assert "function appActState(list, action, match)" in PAGE and 'appActState(d.app_actions, "app_uninstall"' in PAGE
    assert 'if (asked && !/appact failed/.test(asked)) return ` ${asked}`;' in PAGE   # failed: the button again


def test_rollcalls_own_dialog_not_browser_prompts():
    i = PAGE.index("function appAskDlg()")
    j = PAGE.index("// Install an app from Rollcall's list (1.143, owner 25 Dec)")
    part = PAGE[i:j]
    assert "confirm(" not in part and "alert(" not in part
    assert 'value="now" checked' in part and 'value="idle"' in part and 'value="warn"' in part and 'id="appWarnMin"' in part
    inst = PAGE[PAGE.index('const b = e.target.closest("[data-appinst]");'):]
    inst = inst[:inst.index("\n});")]
    assert "confirm(" not in inst and "appAsk({" in inst
    assert all(m in A.WARN_MINUTES for m in (5, 10, 15, 30, 60))


def test_install_list_headings_and_labels():
    assert '<h4 class="instgrp">' in PAGE and ".instgrp{" in PAGE
    assert '!a.installed ? "Install" : a.latest && verLt(a.installed, a.latest) ? "Update" : "Reinstall"' in PAGE


def test_latency_on_the_network_tab():
    assert "function latencySect(h)" in PAGE and "if (hh && T.network) T.network = latencySect(hh) + T.network;" in PAGE


def test_reverse_dns_for_failed_sign_ins(monkeypatch):
    m = types.SimpleNamespace(PTR_TTL=main.Monitor.PTR_TTL, PTR_WAIT=main.Monitor.PTR_WAIT, PTR_MAX=main.Monitor.PTR_MAX)
    asked = []

    async def run():
        loop = asyncio.get_running_loop()

        async def fake(addr, flags):
            asked.append(addr[0])
            if addr[0] == "192.168.1.50":
                return "pc01.contoso.local", "0"
            raise socket.gaierror("no name")
        monkeypatch.setattr(loop, "getnameinfo", fake)
        first = await main.Monitor.ptr_names(m, ["192.168.1.50", "10.0.1.9", "not-an-address", "127.0.0.1", "192.168.1.50"])
        again = await main.Monitor.ptr_names(m, ["192.168.1.50", "10.0.1.9"])
        return first, again
    first, again = asyncio.run(run())
    assert first == {"192.168.1.50": "pc01.contoso.local"} and again == first
    assert sorted(asked) == ["10.0.1.9", "192.168.1.50"]     # once each, cached (a failed one too); never loopback
    assert 't["source_name"] = names[t["source"]]' in SRC and "= ${esc(t.source_name)}" in PAGE
