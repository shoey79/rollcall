"""A Windows device's release name beside its build (owner, 29 Dec: "can they also have their other one such as
26H2"): Windows's own DisplayVersion when the agent sends it, else from the build number."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
import oslife  # noqa: E402


def r(os, build, fu=None):
    return {"os": os, "os_build": build, "checks": {"featureupd": fu} if fu else {}}


def test_release_names():
    assert oslife.release(r("Microsoft Windows 11 Pro", "10.0.26300.9711")) == "26H2"
    assert oslife.release(r("Microsoft Windows 11 Pro", "10.0.26100.1742")) == "24H2"
    assert oslife.release(r("Microsoft Windows 10 Pro", "10.0.19044.5131")) == "21H2"
    assert oslife.release(r("Microsoft Windows Server 2019 Standard", "10.0.17763.6532")) == "1809"
    assert oslife.release(r("Microsoft Windows Server 2022 Datacenter", "10.0.20348.2849")) == "21H2"
    assert oslife.release(r("Microsoft Windows Server 2025 Standard", "10.0.26100.2314")) == "24H2"
    assert oslife.release(r("Microsoft Windows 11 Pro", "10.0.26100.1742", {"version": "25H2"})) == "25H2"   # Windows's word wins
    assert oslife.release(r("Microsoft Windows 11 Pro", "10.0.99999.1")) is None
    assert oslife.release({"os": "Ubuntu 24.04.1 LTS", "os_build": "6.8.0-49"}) is None


def test_shown():
    page = (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert '{key: "os_release", label: "OS release"' in page and "d.agent.os_release" in page
    assert '"os_release": oslife.release(r)' in (Path(__file__).resolve().parents[1] / "rollcall" / "app" / "main.py").read_text(encoding="utf-8")
