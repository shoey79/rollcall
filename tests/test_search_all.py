"""Search everything (1.144, owner 26 Dec: "search for anything...say...the brand of a pc... Or NIC brand"): make,
model, network cards, hardware, programs and more, each word anywhere on the device, with where it was found.
Made-up names only (PC01, SRV01, 10.0.1.x)."""
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import search  # noqa: E402

PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def host(name, **kw):
    return types.SimpleNamespace(name=name, host=kw.get("host", "10.0.1.20"), ip=None, notes=kw.get("notes", ""), services=[],
                                 key=name.lower(), removed=False, agent_id=kw.get("agent_id"), agent_report=kw.get("report"))


def test_fields_and_matching():
    rep = {"hw_vendor": "Dell Inc.", "hw_model": "OptiPlex 7090", "serial": "ABC1234", "os": "Windows 11 Pro",
           "sessions": [{"user": "CONTOSO\\jsmith"}],
           "checks": {"nics": {"adapters": [{"name": "Ethernet", "desc": "Intel(R) Ethernet Connection (16) I219-LM", "mac": "00-11-22-33-44-55", "ips": ["10.0.1.20"]}]}}}
    hw = {"hw": {"cpu": [{"name": "11th Gen Intel(R) Core(TM) i7-11700"}], "memory": {"modules": [{"maker": "Samsung", "part": "M378A1K43EB2"}]},
                 "gpu": [{"name": "NVIDIA GeForce GT 1030"}], "bios": {"vendor": "Dell Inc.", "version": "1.20.0"}}}
    sw = {"apps": [{"name": "Google Chrome", "version": "131.0", "publisher": "Google LLC"}]}
    f = search.fields(host("PC01", report=rep), None, rep, hw, sw, {"on": "AP01", "essid": "Office"})
    m = lambda q: search.match(f, q)  # noqa: E731
    assert m("dell optiplex")[0]["where"] in ("Make", "Model")                    # each word, anywhere
    assert m("i219")[0] == {"where": "Network card", "text": "Intel(R) Ethernet Connection (16) I219-LM"}
    assert m("geforce")[0]["where"] == "Graphics" and m("samsung")[0]["where"] == "Memory"
    assert m("chrome")[0]["where"] == "Program" and m("jsmith")[0]["where"] == "Signed in" and m("ap01")[0]["where"] == "Wi-Fi"
    assert m("00-11-22")[0]["where"] == "MAC address" and m("abc1234")[0]["where"] == "Serial number"
    assert m("dell lenovo") is None and m("") is None
    assert len(m("intel")) <= 3


def test_monitor_search_all(tmp_path, monkeypatch):
    from test_ip_change_and_acks import monitor
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "pc01", "name": "PC01", "host": "10.0.1.20", "checks": []},
                                           {"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []}])
    m.hosts["pc01"].agent_report = {"hw_vendor": "LENOVO", "checks": {"nics": {"adapters": [{"name": "Wi-Fi", "desc": "Realtek RTL8852BE"}]}}}
    got = m.search_all("realtek")
    assert list(got) == ["pc01"] and got["pc01"][0]["where"] == "Network card"
    assert m.search_all("lenovo realtek") and not m.search_all("lenovo intel") and m.search_all("x") == {}
    src = (ROOT / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
    assert 'app.router.add_get("/api/search", search_view)' in src


def test_page():
    assert "function askSearch()" in PAGE and "${searchWhy(h)}" in PAGE and 'fetch("api/search?q="' in PAGE
    assert "return deepSearch.q === q && !!deepSearch.hits[h.key];" in PAGE


def test_added_sensors_have_remove():
    """Owner, 26 Dec: "Added a sensor but how to remove? Need a remove button on the sensor"."""
    assert "function haRemoveBtn(id)" in PAGE and PAGE.count("haRemoveBtn(") >= 6
    assert '[...form.querySelectorAll("#customList .custom")].forEach(r => { if (rx.test(r.querySelector("input").value)) r.remove(); });' in PAGE


def test_one_line_per_program():
    """Found making the guide's screenshots: "7-Zip 24.08 (x64) 24.08" and the same program again with its maker."""
    sw = {"apps": [{"name": "7-Zip 24.08 (x64)", "version": "24.08", "publisher": "Igor Pavlov"}]}
    f = search.fields(host("PC01"), None, {}, {}, sw, None)
    assert [t for w, t in f if w == "Program"] == ["7-Zip 24.08 (x64) (Igor Pavlov)"]
    assert search.match(f, "7-zip") == [{"where": "Program", "text": "7-Zip 24.08 (x64) (Igor Pavlov)"}]
