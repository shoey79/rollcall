"""The Agent version check (1.132): amber when an agent is older than the add-on's, whatever the reason: updates off
(or never on), a staged update that stopped, or a router or firewall agent, which never updates itself; and when a
router agent can't use Rollcall's HTTPS because its certificate isn't built in. Made-up names only."""
import json
import re
import secrets
import time
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from test_update_signing_e2e import HAVE_ADDON_DEPS, Addon, UI, call  # noqa: E402

pytestmark = pytest.mark.skipif(not HAVE_ADDON_DEPS, reason="needs the add-on's packages")
APP = ROOT / "rollcall" / "app"


def version(path, rx):
    return re.search(rx, (APP / "agent" / path).read_text(encoding="utf-8"), re.M).group(1)


def enrol(a, name, **report):
    tok = secrets.token_hex(32)
    base = {"hostname": name, "ips": ["192.168.1.%d" % (40 + len(name))], **report}
    call(a.agent_url + "/agent/enrol", {"enrol_key": a.enrol_key("linux", a.agent_url), "token": tok, **base})
    a.approve_all()
    return tok, base


def report(a, tok, base):
    st, body = call(a.agent_url + "/agent/report", {**base, "agent_token": tok, "checks": {}}, {"Authorization": "Bearer " + tok})
    assert st == 200, body


def check(a, name):
    h = next(x for x in a.api("/api/status")["hosts"] if x["name"] == name)
    svc = next(s for s in h["services"] if s.get("key") == "agent_version")
    return svc["status"], svc.get("detail") or ""


def test_agent_version_check(tmp_path):
    lin = version("rollcall-agent.py", r'^AGENT_VERSION = "([^"]+)"')
    sh = version("rollcall-agent.sh", r'^AGENT_VERSION="([^"]+)"')
    a = Addon(tmp_path / "a").start()
    try:
        common = {"os": "Ubuntu 24.04", "os_family": "linux"}
        t1, b1 = enrol(a, "SRV01", agent_version=lin, **common)
        t2, b2 = enrol(a, "SRV02", agent_version="1.0.10", **common)
        rt = {"os": "OpenWrt 23.05", "os_family": "linux", "agent_kind": "sh", "tls_capable": True}
        t3, b3 = enrol(a, "RTR01", agent_version="1.0.2", **rt)
        t4, b4 = enrol(a, "RTR02", agent_version=sh, tls_ca=True, **rt)
        for t, b in ((t1, b1), (t2, b2), (t3, b3), (t4, b4)):
            report(a, t, b)
        st, d = check(a, "SRV01")
        assert st == "green" and d.startswith("Up to date"), d
        st, d = check(a, "SRV02")                                  # updates never turned on for Linux: amber, saying so
        assert st == "amber" and "Updates are off for Linux agents" in d, d
        st, d = check(a, "RTR01")                                  # router agents don't update themselves
        assert st == "amber" and "download it again" in d, d
        st, d = check(a, "RTR02")
        assert st == "green", d
        # Updates on: a day's grace for the staged update, then amber
        a.api("/api/agents/auto-update", {"os": "linux", "enabled": True}, "POST")
        report(a, t2, b2)
        st, d = check(a, "SRV02")
        assert st == "green" and d.startswith("Updating:"), d
    finally:
        a.stop()


def test_router_without_certificate_and_old_service(tmp_path):
    sh = version("rollcall-agent.sh", r'^AGENT_VERSION="([^"]+)"')
    win = version("RollcallAgent.ps1", r"^\$AgentVersion = '([^']+)'")
    svc = version("RollcallAgent.ps1", r"^\$ServiceVersion = '([^']+)'")
    a = Addon(tmp_path / "a", https=True).start(extra_env={"PM_SVC_REBUILD_GRACE": "2"})
    try:
        rt = {"os": "OpenWrt 23.05", "os_family": "linux", "agent_kind": "sh", "tls_capable": True}
        t1, b1 = enrol(a, "RTR01", agent_version=sh, tls_ca=False, **rt)
        w = {"os": "Windows Server 2022", "os_family": "windows", "agent_version": win}
        t2, b2 = enrol(a, "SRV01", service={"on": True, "running": True, "version": "1.0.0"}, **w)
        t3, b3 = enrol(a, "SRV02", service={"on": True, "running": True, "version": svc}, **w)
        for t, b in ((t1, b1), (t2, b2), (t3, b3)):
            report(a, t, b)
        st, d = check(a, "RTR01")
        assert st == "amber" and "isn't built in" in d, d
        st, d = check(a, "SRV01")
        assert st == "green" and d == f"Updating: agent service 1.0.0; this agent builds {svc}, and rebuilds it after its report", d
        st, d = check(a, "SRV02")
        assert st == "green" and f"service {svc}" in d, d
        time.sleep(2.5)                     # (owner, 29 Dec) amber only once it has stayed behind past the grace
        report(a, t2, b2)
        st, d = check(a, "SRV01")
        assert st == "amber" and d.startswith("Agent service 1.0.0") and "hasn't been rebuilt" in d, d
        report(a, t2, {**b2, "service": {"on": True, "running": True, "version": svc}})
        assert check(a, "SRV01")[0] == "green"
    finally:
        a.stop()
