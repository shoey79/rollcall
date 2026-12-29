"""What's known about a known-bad address (1.148, owner 29 Dec: "Can the compromise check perform lookups on the IP to
give more of an idea of what it's connecting to? (where data exists)"). Made-up names and documentation addresses."""
import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import badlist  # noqa: E402
import compromise  # noqa: E402
import ipinfo  # noqa: E402

RDAP = {"name": "EXAMPLE-NET-1", "country": "us", "startAddress": "203.0.113.0", "endAddress": "203.0.113.255",
        "cidr0_cidrs": [{"v4prefix": "203.0.113.0", "length": 24}],
        "entities": [{"roles": ["registrant"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Hosting Ltd"]]],
                      "entities": [{"roles": ["abuse"], "vcardArray": ["vcard", [["fn", {}, "text", "Abuse"], ["email", {}, "text", "abuse@hosting.example"]]]}]}]}


def test_rdap():
    got = ipinfo.from_rdap(RDAP)
    assert got == {"net": "EXAMPLE-NET-1", "range": "203.0.113.0/24", "country": "US", "org": "Example Hosting Ltd", "abuse": "abuse@hosting.example"}
    assert ipinfo.words({**got, "ptr": "host7.hosting.example"}) == [
        "Name: host7.hosting.example", "Registered to: Example Hosting Ltd · EXAMPLE-NET-1 (US), 203.0.113.0/24", "Report abuse to: abuse@hosting.example"]
    assert ipinfo.from_rdap("nope") == {} and ipinfo.words({"at": 1}) == []


def test_links():
    assert ipinfo.ref_link("203.0.113.7", "Feodo Tracker") == "https://feodotracker.abuse.ch/browse/host/203.0.113.7/"
    t = badlist.from_threatfox({"data": [{"id": "1234567", "ioc": "203.0.113.7:443", "ioc_type": "ip:port", "malware_printable": "Unknown malware", "threat_type": "botnet_cc"}]})
    assert t["203.0.113.7"]["ref"] == "https://threatfox.abuse.ch/ioc/1234567/"
    assert ipinfo.ref_link("203.0.113.7", "ThreatFox", t["203.0.113.7"]) == "https://threatfox.abuse.ch/ioc/1234567/"


def test_lookup_with_a_fake_registry(monkeypatch):
    class R:
        status = 200
        async def json(self, content_type=None): return RDAP
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False

    class S:
        def get(self, url, headers=None):
            assert url == "https://rdap.org/ip/8.8.4.4"
            return R()
    monkeypatch.setattr(ipinfo.socket, "gethostbyaddr", lambda ip: ("resolver.example", [], [ip]))
    got = asyncio.run(ipinfo.lookup(S(), "8.8.4.4"))
    assert got["ptr"] == "resolver.example" and got["org"] == "Example Hosting Ltd" and got["at"]
    assert asyncio.run(ipinfo.lookup(S(), "192.168.1.5")).keys() == {"at"}   # private: not looked up


def test_finding_carries_it(tmp_path):
    st = compromise.Store(tmp_path)
    d = st.get("a1"); d["baseline_at"] = 1; st.save("a1")
    st.badip("a1", "203.0.113.7", {"what": "Unknown malware (botnet cc)", "src": "ThreatFox", "ref": "https://threatfox.abuse.ch/ioc/1/"}, "connected", "2026-12-29T12:55:00Z")
    st.get("a1")["new"]["badip|203.0.113.7"]["ipinfo"] = {"at": 1, "org": "Example Hosting Ltd"}
    f = compromise.findings(st.get("a1"))[0]
    assert f["ref"] == "https://threatfox.abuse.ch/ioc/1/" and f["ipinfo"]["org"] == "Example Hosting Ltd"


def test_page():
    page = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")
    assert "function cpIp(x)" in page and "${cpParts(x)}${cpIp(x)}" in page and 'rel="noopener noreferrer">AbuseIPDB' in page
