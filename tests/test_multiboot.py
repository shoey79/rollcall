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


# --- stage 2 (a tab for each OS on the PC's pages) and stage 3 (suggestions from the hardware) -------------------
# (owner, 25 Dec, from tomvining's answers: names and addresses may differ or match; Windows, Ubuntu and macOS, an
# agent on each)
def rep(serial="", macs=(), virtual=(), os_="Windows 11 Pro"):
    return {"os": os_, "serial": serial, "checks": {"nics": {"adapters": [{"name": f"n{i}", "mac": m} for i, m in enumerate(macs)]
                                                            + [{"name": f"v{i}", "mac": m, "virtual": True} for i, m in enumerate(virtual)]}}}


def test_hardware_identity():
    assert multiboot.serial_of({"serial": "PF2ABC12"}) == "PF2ABC12"
    for junk in ("", "0", "000000000", "To be filled by O.E.M.", "Default string", "System Serial Number", "None", "N/A", "xxxxxx", "123"):
        assert multiboot.serial_of({"serial": junk}) == "", junk
    r = rep(macs=["A4-5E-60-00-00-01", "3a:00:00:00:00:03", "00:00:00:00:00:00", "01:00:5e:00:00:01"], virtual=["00:15:5d:00:00:09"])
    assert multiboot.macs_of(r) == {"a45e60000001"}   # not made-up (locally administered), zero, multicast or virtual


def test_suggestions():
    now = 10_000.0
    devs = [{"key": "pc01", "name": "PC01", "serial": "PF2ABC12", "macs": {"a45e60000001"}, "seen": now - 3600, "pc": []},
            {"key": "pc01-ubuntu", "name": "ubuntu", "serial": "PF2ABC12", "macs": {"a45e60000001"}, "seen": now - 60, "pc": []},
            {"key": "pc01-mac", "name": "Hackintosh", "serial": "", "macs": {"a45e60000001", "a45e60000002"}, "seen": now - 7200, "pc": []},
            {"key": "srv01", "name": "SRV01", "serial": "SRV-1", "macs": {"a45e600000ff"}, "seen": now - 30, "pc": []},
            {"key": "lap01", "name": "LAP01", "serial": "LAPTOP-9", "macs": {"a45e600000ff"}, "seen": now - 20, "pc": []}]   # a dock's network card
    out = multiboot.suggestions(devs, now, 600)
    pairs = [(p["a"], p["b"]) for p in out]
    assert pairs[0] == ("pc01", "pc01-ubuntu") and out[0]["why"] == "the same serial number (PF2ABC12) and the same network card (a4:5e:60:00:00:01)"
    sets = {frozenset(p) for p in pairs}
    assert {frozenset(("pc01", "pc01-mac")), frozenset(("pc01-mac", "pc01-ubuntu"))} <= sets
    assert frozenset(("lap01", "srv01")) not in sets   # both running now: two computers sharing a dock, not one PC
    left = multiboot.suggestions(devs, now, 600, {"pc01|pc01-mac", "pc01-mac|pc01-ubuntu"})
    assert [(p["a"], p["b"]) for p in left] == [("pc01", "pc01-ubuntu")]
    devs[1]["pc"] = devs[0]["pc"] = ["pc01", "pc01-ubuntu"]   # already one PC: the Mac is suggested with it, not they together
    pairs = [(p["a"], p["b"]) for p in multiboot.suggestions(devs, now, 600)]
    assert ("pc01", "pc01-ubuntu") not in pairs and ("pc01", "pc01-mac") in pairs


def test_suggested_on_the_page_and_overview(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "BOOT_PATH", tmp_path / "multiboot.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "10.0.1.30", "checks": []},
                                           {"id": "pc01-ubuntu", "name": "ubuntu", "host": "10.0.1.31", "checks": []},
                                           {"id": "pc01-mac", "name": "PC01 Mac", "host": "10.0.1.32", "checks": []}])
    win, lin, mac = m.hosts["pc01"], m.hosts["pc01-ubuntu"], m.hosts["pc01-mac"]
    now = time.time()
    for h, r, seen in ((win, rep("PF2ABC12", ["a4:5e:60:00:00:01"]), now - 3600),
                       (lin, rep("PF2ABC12", ["a4:5e:60:00:00:01"], os_="Ubuntu 24.04.1 LTS"), now - 60),
                       (mac, rep("", ["a4:5e:60:00:00:01"], os_="macOS 15.2 (24C101)"), now - 9000)):
        h.agent_id, h.agent_report, h.agent_seen = "a-" + h.key, r, seen
    v = m.boot_view(win)
    assert {x["key"] for x in v["suggest"]} == {"pc01-ubuntu", "pc01-mac"} and "serial number" in v["suggest"][0]["why"]
    assert len(m.same_pc_view()) == 3 and m.same_pc_view()[0]["a"]["os"] == "Windows 11 Pro"
    m.boot.dismiss("pc01", "pc01-mac")                                   # "Not the same PC"
    m.__dict__.pop("_same_pc_cache", None)
    assert {x["key"] for x in m.boot_view(win)["suggest"]} == {"pc01-ubuntu"}
    assert multiboot.Store(tmp_path / "multiboot.json").not_same == {"pc01|pc01-mac"}   # kept
    m.boot.combine("pc01-ubuntu", "pc01", lambda k: k in m.hosts)
    m.__dict__.pop("_same_pc_cache", None)
    # Stage 2: every page of the PC has its operating systems, for the tabs along the top
    assert [x["key"] for x in m.boot_view(win)["pc"]] == [x["key"] for x in m.boot_view(lin)["pc"]] == ["pc01", "pc01-ubuntu"]
    m.opts["multiboot_offer"] = False                                    # offers off: no suggestions either
    m.__dict__.pop("_same_pc_cache", None)
    assert m.same_pc() == [] and m.boot_view(mac) == {"offer": False}
    m.boot.forget("pc01-mac")
    assert m.boot.not_same == set()
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'snap["same_pc"] = monitor.same_pc_view() if user["can_edit"] else []' in src and 'if body.get("not_same"):' in src


def test_page_os_tabs_and_suggestions():
    assert 'id="detOs" role="tablist"' in PAGE and "function osBar()" in PAGE and "keepDetTab = detTab;" in PAGE
    assert 'detTab = keepDetTab || "overview"; keepDetTab = null;' in PAGE
    assert "html += samePcHtml();" in PAGE and "data-bootnot=" in PAGE and "Looks like the same PC as" in PAGE
    import subprocess, shutil
    if shutil.which("node"):
        fn = PAGE[PAGE.index("function osShort("):PAGE.index("function osBar()")]
        out = subprocess.run(["node", "-e", fn + """
for (const [os, n] of [["Microsoft Windows 11 Pro", "PC01"], ["Ubuntu 24.04.1 LTS", "u"], ["macOS 10.15.8 (19H2036)", "m"],
    ["Windows Server 2022 Datacenter", "s"], ["Debian GNU/Linux 12 (bookworm)", "d"], ["", "PC02"]]) console.log(osShort(os, n));"""],
                             capture_output=True, text=True, timeout=30).stdout.splitlines()
        assert out[:6] == ["Windows 11", "Ubuntu 24.04", "macOS 10.15", "Windows Server 2022", "Debian GNU/Linux", "PC02"], out



def test_vms_are_never_suggested(tmp_path, monkeypatch):
    """(owner, 25 Dec: "make sure none of the checks confuse any VMs etc on the same host")"""
    r = rep(macs=["00:50:56:00:00:01", "00:0c:29:00:00:02", "00:15:5d:00:00:03", "08:00:27:00:00:04", "00:16:3e:00:00:05", "00:1c:42:00:00:06"])
    assert multiboot.macs_of(r) == set()             # hypervisors' MAC prefixes: never a PC's card
    monkeypatch.setattr(main, "BOOT_PATH", tmp_path / "multiboot.json")
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "hv01", "name": "HV01", "host": "10.0.1.40", "checks": []},
                                           {"id": "vm01", "name": "VM01", "host": "10.0.1.41", "checks": []},
                                           {"id": "vm02", "name": "VM02", "host": "10.0.1.42", "checks": []}])
    now = time.time()
    # A host and two cloned VMs that kept its serial and a physical-looking MAC, the VMs switched off just now
    for k, virt, seen in (("hv01", False, now - 30), ("vm01", True, now - 3600), ("vm02", True, now - 7200)):
        h = m.hosts[k]
        h.agent_id, h.agent_seen = "a-" + k, seen
        h.agent_report = {**rep("HOST-SERIAL-1", ["a4:5e:60:00:00:01"]), "virtual": virt}
    assert m.same_pc() == [] and m.boot_view(m.hosts["vm01"]) is None and m.boot_view(m.hosts["hv01"]) is None
    # As each agent says it: Windows and Linux name the hypervisor, the Mac says true; a model name as a backstop
    for r, vm in (({"virtual": "Hyper-V"}, True), ({"virtual": "KVM / QEMU"}, True), ({"virtual": True}, True), ({"virtual": ""}, False),
                  ({"virtual": False}, False), ({"hw_model": "Virtual Machine"}, True), ({"hw_model": "VMware7,1"}, True),
                  ({"hw_model": "OptiPlex 7090"}, False), ({}, False)):
        assert multiboot.is_vm(r) is vm, r
    for k in ("vm01", "vm02"):
        m.hosts[k].agent_report["virtual"] = "VMware"
    m.__dict__.pop("_same_pc_cache", None)
    assert m.same_pc() == []


def test_the_list_row_is_the_running_os():
    """GitHub #31 (tomvining): a PC running macOS showed its main entry's (Ubuntu's) checks, a day-old report and its
    uptime, so it looked paused or off though it was up. The row, and opening it, are the running OS's."""
    page = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    i = page.index("function rowHtml(h, now)")
    row = page[i:page.index("\nfunction ", i + 20)]
    assert "const up = r.uptime_24h;" in row and "stripSegs(r.history, r.history_start)" in row
    assert "${svcChips(r)}" in row and "ago(r.last_check, now)" in row and "ago(r.last_change, now)" in row and "r.latency_ms" in row
    assert 'class="namelink" data-device="${esc(r.key)}"' in row and '<button data-device="${esc(r.key)}"' in row


def test_issue31_lists_and_counts_go_by_the_running_os(tmp_path):
    """GitHub #31 again (tomvining, 1.147.0): the row showed Up, but the PC was still listed under "Paused or off",
    because the lists, counts, rules and sorting looked at the main entry (an OS that was off)."""
    import shutil
    import subprocess
    page = (Path(__file__).resolve().parent.parent / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    for bit in ('"q:quiet": {name: "Paused or off", match: h => live(h).status === "maintenance" || !!live(h).off_schedule',
                '["paused", "Paused or off", h => live(h).status === "maintenance" || !!live(h).off_schedule',
                'const n = f => hosts.filter(x => f(live(x), x)).length;',
                'col.val(byRun ? live(a) : a)', 'needsAttention(live(h))'):
        assert bit in page, bit
    if not shutil.which("node"):
        return
    i = page.index("function bootRunner(h)")
    funcs = page[i:page.index("function bootLine(h)")]
    j = page.index("const QF = [")
    qf = page[j:page.index("];", j) + 2]
    js = (funcs + "\nconst QUICK = {'q:updates': {match: () => false}}; const alerts = () => [];\n" + qf + """
const off = {key: "u", status: "maintenance", off_schedule: true, boot: {running: "m"}};
const mac = {key: "m", status: "green", off_schedule: false};
var data = {hosts: [off, mac]};
const paused = QF.find(x => x[0] === "paused")[2];
console.log(JSON.stringify([paused(off), paused({key: "x", status: "maintenance", off_schedule: true})]));
""").replace("const data", "var data")
    out = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "[false,true]"
