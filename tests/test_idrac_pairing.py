"""An iDRAC paired with its server (owner's request, 2 Dec): matched by service tag (the iDRAC's, over SNMP, against
the serial the server's agent sends), or chosen in Edit. The server says what its iDRAC says (powered off, rather
than just not responding); the iDRAC says whose it is; its alerts go with the server's. Made-up servers."""
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import main  # noqa: E402
import snmp  # noqa: E402
from test_idrac import idrac  # noqa: E402
from test_startup_vpn_route import _FakeSnmp  # noqa: E402
from test_wordpress import monitor  # noqa: E402


def setup(tmp_path, monkeypatch, power=4):
    tmp_path.mkdir(parents=True, exist_ok=True)
    m, _ = monitor(tmp_path, monkeypatch, [{"id": "srv01", "name": "SRV01", "host": "10.0.1.10", "checks": []},
                                           {"id": "srv02", "name": "SRV02", "host": "10.0.1.12", "checks": []},
                                           {"id": "drac01", "name": "SRV01-iDRAC", "host": "10.0.1.11", "checks": []}])
    d = asyncio.run(snmp.read_dell(_FakeSnmp(idrac(**{f"{snmp.IDRAC}.4.0": power}))))
    m.hosts["drac01"].snmp_data = {"dell": d, "ports": []}
    m.hosts["srv01"].agent_id, m.hosts["srv01"].agent_report = "a1", {"serial": "abc1234"}     # case doesn't matter
    m.hosts["srv02"].agent_id, m.hosts["srv02"].agent_report = "a2", {"serial": "XYZ9876"}
    return m


def test_paired_by_service_tag_or_by_hand(tmp_path, monkeypatch):
    m = setup(tmp_path, monkeypatch)
    assert m.mgmt_pairs() == {"srv01": "drac01"}
    snap = {h["key"]: h for h in m.snapshot()["hosts"]}
    assert snap["srv01"]["mgmt"] == {"key": "drac01", "name": "SRV01-iDRAC", "status": snap["drac01"]["status"], "power": "on", "kind": "iDRAC"}
    assert snap["drac01"]["mgmt_of"] == {"key": "srv01", "name": "SRV01", "kind": "iDRAC"} and snap["srv02"]["mgmt"] is None
    v = m.mgmt_view(m.hosts["srv01"])
    assert v["auto"] and v["watts"] == 182 and v["inlet"] == 21.0 and v["tag"] == "ABC1234" and v["url"] == "https://10.0.1.11/"
    # Chosen by hand: it goes to that server instead (an iDRAC is only ever one server's)
    m.hosts["srv02"].mgmt = "drac01"
    assert m.mgmt_pairs() == {"srv02": "drac01"}
    # "None": never paired, even with a matching tag
    m.hosts["srv02"].mgmt, m.hosts["srv01"].mgmt = "", "none"
    assert m.mgmt_pairs() == {}
    # Kept when saved and loaded
    m.hosts["srv01"].mgmt = "drac01"
    assert main.validate_entry({"name": "SRV01", "host": "10.0.1.10", "mgmt": "drac01"})["mgmt"] == "drac01"
    assert main.validate_entry({"name": "SRV01", "host": "10.0.1.10", "mgmt": "none"})["mgmt"] == "none"


def test_down_alert_says_what_the_idrac_says(tmp_path, monkeypatch):
    sent = []
    for power, title, says in ((3, "🔴 SRV01 is powered off", "Its iDRAC says it's powered off."),
                               (4, "🔴 SRV01 is down", "Its iDRAC says it's powered on, so it's hung or off the network.")):
        m = setup(tmp_path / str(power), monkeypatch, power)

        async def notify(t, msg, tag, **k):
            sent.append((t, msg))

        async def persist(*a, **k):
            pass
        m.notify, m.persist = notify, persist
        asyncio.run(m._alert_down(m.hosts["srv01"], "down"))
        assert sent[-1][0] == title and says in sent[-1][1]
    # Paired: the iDRAC's own "Server: powered off" isn't said twice
    m = setup(tmp_path / "x", monkeypatch, 3)
    _w, items = m.snmp_eval(m.hosts["drac01"], m.hosts["drac01"].snmp_data, None)
    assert not any(i["what"] == "Server" for i in items)
    m.hosts["srv01"].mgmt = "none"
    _w, items = m.snmp_eval(m.hosts["drac01"], m.hosts["drac01"].snmp_data, None)
    assert any(i["what"] == "Server" and i["detail"] == "powered off" for i in items)


def test_hpe_ilo_pairs_by_serial_number(tmp_path, monkeypatch):
    """HPE servers too (owner's request, 3 Dec): an iLO read with its login reports the server's serial number, the
    same one the server's agent sends."""
    import ilo
    from test_ilo import ILO4
    m = setup(tmp_path, monkeypatch)
    m.hosts["drac01"].snmp_data = None
    x = m.hosts["drac01"]
    x.ilo_user, x.ilo_pass, x.ilo_data = "rollcall", "pw", ilo.parse(ILO4.replace("SN0000000", "XYZ9876"))
    x.ilo_items = m.ilo_eval(x, x.ilo_data)[1]
    assert x.ilo_data["serial"] == "XYZ9876"
    assert m.mgmt_pairs() == {"srv02": "drac01"}
    v = m.mgmt_view(m.hosts["srv02"])
    assert v["kind"] == "iLO" and v["watts"] == 180 and v["inlet"] == 21.0 and v["tag"] == "XYZ9876" and v["system"] == "critical"   # a fan failed
    assert any("Fan 2" in p for p in v["problems"])
    snap = {h["key"]: h for h in m.snapshot()["hosts"]}
    assert snap["srv02"]["mgmt"]["kind"] == "iLO" and snap["srv02"]["mgmt"]["power"] == "on" and snap["drac01"]["mgmt_of"]["kind"] == "iLO"
    # Powered off: the server's alert says so, and the iLO doesn't alert about it separately
    x.ilo_data = ilo.parse(ILO4.replace("SN0000000", "XYZ9876").replace('HOST_POWER="ON"', 'HOST_POWER="OFF"'))
    assert m.mgmt_power(m.hosts["srv02"]) == "off" and m.mgmt_kind(m.hosts["srv02"]) == "iLO"
    assert not any(i["what"] == "Server" and i["detail"] == "powered off" for i in m.ilo_eval(x, x.ilo_data)[1])
    # No login: not read, so not a controller
    x.ilo_user = ""
    assert m.mgmt_pairs() == {}
