"""Fixes from the security review of 1.140.0 (R1-R7), each checked against what the review described.
Made-up names and addresses only.

Run from the repository root:  python3 -m pytest tests/test_review_140.py
"""
import asyncio
import io
import json
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
pytest.importorskip("cryptography")
import agents as agentlib  # noqa: E402
import agenttls  # noqa: E402
import main  # noqa: E402
from test_ip_change_and_acks import monitor  # noqa: E402
from test_logsearch import ui  # noqa: E402,F401  (the fixture: a Monitor and its web app)

AGENT_DIR = ROOT / "rollcall" / "app" / "agent"
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


# -- R1: the enrolment key is never in an export's plain files ----------------------------------------------------------

def _export(tmp_path, monkeypatch, passphrase=""):
    data = tmp_path / "data"
    data.mkdir(parents=True, exist_ok=True)
    st = agentlib.AgentStore(data / "agents.json", data / "reports")
    files = {"agents.json": data / "agents.json"}
    monkeypatch.setattr(main, "backup_files", lambda: files)
    monkeypatch.setattr(main, "AGENTS_PATH", data / "agents.json")
    monkeypatch.setattr(main, "HOSTS_PATH", data / "hosts.json")
    monkeypatch.setattr(main, "OPTIONS_PATH", data / "options.json")
    monkeypatch.setattr(main, "DB_PATH", data / "db.sqlite")
    monkeypatch.setattr(main, "AGENT_REPORTS", data / "reports")
    monkeypatch.setattr(main, "ICONS_DIR", data / "icons")
    monkeypatch.setattr(main, "BACKUP_DIRS", {})
    main.Store(data / "db.sqlite")
    return st.enrol_key, main.make_backup("1.140.0", passphrase)


def test_r1_enrolment_key_only_sealed(tmp_path, monkeypatch):
    key, plain = _export(tmp_path, monkeypatch)
    z = zipfile.ZipFile(io.BytesIO(plain))
    assert "enrol_key" not in json.loads(z.read("agents.json"))
    assert key.encode() not in b"".join(z.read(n) for n in z.namelist())
    key, sealed = _export(tmp_path / "b", monkeypatch, "correct horse battery")
    zs = zipfile.ZipFile(io.BytesIO(sealed))
    assert key.encode() not in b"".join(zs.read(n) for n in zs.namelist())
    assert main.open_blob(zs.read("sealed.json"), "correct horse battery")["enrol_key"] == key
    assert "enrolment key" in json.loads(zs.read("manifest.json"))["sealed"]["keys"]
    # an export without the key in agents.json is still a good export
    monkeypatch.setattr(main, "RESTORE_DIR", tmp_path / "restore")
    monkeypatch.setattr(main, "restore_room", lambda: 10 ** 9)
    main.stage_restore(plain)
    assert "enrol_key" not in json.loads((tmp_path / "restore" / "agents.json").read_text())


def test_r1_restore_puts_the_key_back(tmp_path, monkeypatch):
    """Through the add-on: with the passphrase the export's key comes back; without it the install keeps its own."""
    from test_export_more import imp, main_data, upload
    from test_update_signing_e2e import HAVE_ADDON_DEPS, UI, Addon
    if not HAVE_ADDON_DEPS:
        pytest.skip("needs the add-on's packages")
    import urllib.request
    a = Addon(tmp_path / "old").start()
    try:
        old_key = json.loads((main_data(a) / "agents.json").read_text())["enrol_key"]
        req = urllib.request.Request(a.ui + "/api/export", data=json.dumps({"passphrase": "correct horse battery"}).encode(),
                                     headers={**UI, "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=60) as r:
            sealed = r.read()
        with urllib.request.urlopen(urllib.request.Request(a.ui + "/api/export", headers=UI), timeout=60) as r:
            plain = r.read()
    finally:
        a.stop()
    # with the passphrase the export's key comes back; a plain export has none, so the install keeps its own;
    # and since 1.140 a locked export can't be imported without its passphrase at all
    for blob, passphrase, want in ((sealed, "correct horse battery", "old"), (plain, "", "own")):
        b = Addon(tmp_path / f"new-{want}").start()
        try:
            own = json.loads((main_data(b) / "agents.json").read_text())["enrol_key"]
            if want == "old":
                code, body = imp(b, upload(b, blob, UI), "", UI)
                assert code == 400 and "locked" in body, body
            code, body = imp(b, upload(b, blob, UI), passphrase, UI)
            assert code == 200, body
        finally:
            b.stop()
        b.start()
        try:
            got = json.loads((main_data(b) / "agents.json").read_text())["enrol_key"]
            assert got == (old_key if want == "old" else own), want
        finally:
            b.stop()


# -- R2: router and firewall agents never go back to plain HTTP once HTTPS has been used ---------------------------------

@pytest.mark.parametrize("name,check", [("rollcall-agent.sh", "usign_ok"), ("rollcall-agent-freebsd.sh", "sig_ok")])
def test_r2_https_only_once_used_even_without_a_signature_checker(tmp_path, name, check):
    if not shutil.which("sh"):
        pytest.skip("needs sh")
    src = (AGENT_DIR / name).read_text()
    fn = re.search(r"^addresses\(\) \{.*?\n.*?^\}\n", src, re.S | re.M).group(0)
    assert f'[ -f "$DIR/tls_used" ] && {check} && continue' not in src          # what the review found
    d = tmp_path / "st"
    d.mkdir()
    (d / "ca.pem").write_text("x")
    (d / "port").write_text("8101")
    script = f"""
DIR={d}; PEM={d}/ca.pem; TLSPORT={d}/port; SERVER="http://10.0.1.5:8100"
tls_ok() {{ return 0; }}
{check}() {{ return 1; }}
{fn}
echo "before: $(addresses | tr '\\n' ' ')"
touch {d}/tls_used
echo "after: $(addresses | tr '\\n' ' ')"
rm {d}/port
echo "noport: $(addresses | tr '\\n' ' ')"
"""
    out = subprocess.run(["sh", "-c", script], capture_output=True, text=True, timeout=30).stdout
    assert "before: https://10.0.1.5:8101 http://10.0.1.5:8100" in out, out
    assert "after: https://10.0.1.5:8101 \n" in out, out
    assert "noport: \n" in out, out                      # nothing to try rather than plain HTTP
    assert 'if [ -n "$CA" ] && [ ! -f "$DIR/tls_used" ]; then' in src     # marked used whether or not it can check
    assert "download the agent again from Rollcall (Agents)" in src


# -- R3: /agent/tls-state limits ----------------------------------------------------------------------------------

def _agent_app(m):
    return main.build_agent_app(m)


def test_r3_many_agents_behind_one_address_and_a_hard_cap(tmp_path, monkeypatch):
    from aiohttp.test_utils import TestClient, TestServer
    m, _ = monitor(tmp_path, monkeypatch, [])
    m.agents = agentlib.AgentStore(tmp_path / "agents.json", tmp_path / "reports")
    monkeypatch.setattr(main, "AGENT_TLS", agenttls.AgentTLS(tmp_path / "tls"))
    monkeypatch.setattr(main, "TLS_STATE_ADDRESSES", 50)
    monkeypatch.setattr(main, "SIGNER", SimpleNamespace(sign=lambda b: "c2ln"))   # (CI has no signing key)
    app = _agent_app(m)
    seen = next(c.cell_contents for r in app.router.routes() if getattr(r.handler, "__name__", "") == "tls_state"
                for c in (r.handler.__closure__ or []) if isinstance(c.cell_contents, dict))

    async def go():
        async with TestClient(TestServer(app)) as c:
            codes = [(await c.get(f"/agent/tls-state?nonce={i:032x}")).status for i in range(100)]
            assert codes == [200] * 100, codes                       # 100 agents behind one NAT, at once
            for i in range(main.TLS_STATE_PER_MIN - 100):
                await c.get(f"/agent/tls-state?nonce={i:032x}")
            assert (await c.get("/agent/tls-state?nonce=" + "0" * 32)).status == 429
            # the cap: at most TLS_STATE_ADDRESSES addresses kept, the least recently used dropped
            seen.clear()
            seen.update({f"10.0.{i // 250}.{i % 250}": [9e12] for i in range(50)})
            assert (await c.get("/agent/tls-state?nonce=" + "1" * 32)).status == 200
    asyncio.run(go())
    assert main.TLS_STATE_PER_MIN >= 100
    assert len(seen) <= 50 and "10.0.0.0" not in seen and "127.0.0.1" in seen


# -- R4: an import's JSON files have size limits before they're read ----------------------------------------------

def test_r4_oversized_manifest_and_json_are_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "RESTORE_DIR", tmp_path / "restore")
    monkeypatch.setattr(main, "restore_room", lambda: 10 ** 10)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({"format": main.BACKUP_FORMAT, "pad": "x" * (main.MANIFEST_MAX + 10)}))
    with pytest.raises(ValueError, match="no manifest|too large"):
        main.stage_restore(buf.getvalue())
    monkeypatch.setattr(main, "JSON_ENTRY_MAX", 10_000)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({"format": main.BACKUP_FORMAT}))
        z.writestr("hosts.json", json.dumps([{"pad": "x" * 20_000}]))
    with pytest.raises(ValueError, match="hosts.json in the export is too large"):
        main.stage_restore(buf.getvalue())
    assert not (tmp_path / "restore").exists()


# -- R5: raw logs and Home Assistant data are for editors ------------------------------------------------------------

def test_r5_syslog_and_ha_data_need_an_editor(ui):
    from aiohttp.test_utils import TestClient, TestServer
    m, app, AS = ui

    async def go():
        async with TestClient(TestServer(app)) as c:
            for path in ("/api/hosts/k-rds01/syslog", "/api/hosts/k-rds01/ha"):
                assert (await c.get(path, headers=AS["user"])).status == 403, path
                assert (await c.get(path, headers=AS["editor"])).status == 200, path
    asyncio.run(go())
    assert 'h.syslog && data.can_edit === true) out.push(["logs", "Logs"])' in PAGE
    assert 'h.ha_device && data.can_edit === true) out.push(["ha", "Home Assistant"])' in PAGE
    assert 'h.syslog && ed ? get(base + "/syslog' in PAGE and 'h.ha_device && ed ? get(base + "/ha")' in PAGE


# -- R7: the staged rollout records a send only when a signed update goes back -----------------------------------------

def test_r7_rollout_sent_only_after_a_signed_update(tmp_path, monkeypatch):
    from aiohttp.test_utils import TestClient, TestServer
    m, _ = monitor(tmp_path, monkeypatch, [])
    st = agentlib.AgentStore(tmp_path / "agents.json", tmp_path / "reports")
    token = "a" * 64
    st.data["agents"]["ag1"] = {"id": "ag1", "hostname": "SRV01", "token_hash": agentlib.token_hash(token),
                                "os_family": "windows", "agent_version": "2.0.0"}
    st._index()
    m.agents = st
    sent = []
    monkeypatch.setattr(m, "agent_update_offer", lambda a, r: {"version": "2.0.1"})
    monkeypatch.setattr(m, "rollout_sent", lambda a, os_name: sent.append(a["id"]))
    signer = SimpleNamespace(sign=lambda b: (_ for _ in ()).throw(RuntimeError("no key")))
    monkeypatch.setattr(main, "SIGNER", signer)
    app = _agent_app(m)
    H = {"Authorization": f"Bearer {token}"}

    async def go():
        async with TestClient(TestServer(app)) as c:
            assert (await c.get("/agent/update?server=http://10.0.1.5:8100", headers=H)).status == 410
            assert sent == []                                        # what the review found
            assert (await c.get("/agent/update?server=http://10.0.1.5:8100&sig=rsa", headers=H)).status == 503
            assert sent == []
            signer.sign = lambda b: "c2ln"
            r = await c.get("/agent/update?server=http://10.0.1.5:8100&sig=rsa", headers=H)
            assert r.status == 200 and sent == ["ag1"]
    asyncio.run(go())


# -- R6: Rollcall's authority has its own key ----------------------------------------------------------------------

def _certs(pem: str):
    from cryptography import x509
    return [x509.load_pem_x509_certificate(("-----BEGIN CERTIFICATE-----" + p).encode())
            for p in pem.split("-----BEGIN CERTIFICATE-----")[1:]]


def _tls_ca(script: str) -> str:
    return re.search(r"^TLS_CA='([^']*)'", script, re.M).group(1)


def _verify(cert, issuer):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    issuer.public_key().verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))


def test_r6_a_new_install_starts_on_its_own_authority_key(tmp_path):
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=True)
    assert t.ensure_cert(["10.0.1.5"])
    assert t.ca_phase == "new" and not t.ca_path.exists() and t.ca_key_path.exists()
    leaf, ca = _certs(t.cert_path.read_text())
    ca2 = _certs(t.ca2_path.read_text())[0]
    assert ca.subject == ca2.subject and leaf.issuer == ca2.subject
    _verify(leaf, ca2)
    assert ca2.public_key().public_numbers() != t.key().public_key().public_numbers()     # not the HTTPS key
    assert len(_certs(t.cert_pem())) == 1


def test_r6_an_existing_install_moves_in_two_steps_and_keeps_its_pin(tmp_path):
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=True)
    t.ca_key = lambda: (_ for _ in ()).throw(AssertionError("not yet"))   # as before 1.140: no separate key
    t.state["ca"] = "both"
    old = t._make_ca(t.ca_path, "Rollcall agents CA", t.key())
    del t.ca_key
    t.ca2_path.unlink(missing_ok=True)
    pin = t.pin()
    # 1.140 starts: a new authority, the certificate still from the old one, agents told to trust both
    t.ensure_cert(["10.0.1.5"])
    assert t.ca_phase == "both" and t.ca2_path.exists()
    leaf = _certs(t.cert_path.read_text())[0]
    assert leaf.issuer == old.subject
    both = _certs(t.cert_pem())
    assert [c.subject for c in both] == [old.subject, _certs(t.ca2_path.read_text())[0].subject]
    id_both = t.ca_id()
    # the move: the certificate from the new authority, the same HTTPS key and pin, agents told to trust only it
    t.switch_ca()
    assert t.ensure_cert(["10.0.1.5"])
    leaf, ca = _certs(t.cert_path.read_text())
    _verify(leaf, _certs(t.ca2_path.read_text())[0])
    assert "10.0.1.5" in t.names() and t.pin() == pin and t.ca_phase == "new"
    assert len(_certs(t.cert_pem())) == 1 and t.ca_id() != id_both
    # a restored ca2.pem without its key (no passphrase) is made again with this install's key
    t.ca_key_path.unlink()
    t.ca_key()
    t.ensure_ca()
    assert _certs(t.ca2_path.read_text())[0].public_key().public_numbers() == t.ca_key().public_key().public_numbers()


def test_r6_router_agents_are_moved_before_the_switch(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [])
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=True)
    t._make_ca(t.ca_path, "Rollcall agents CA", t.key())   # an install from before 1.140
    t.cert_path.write_text("")
    t.ensure_cert(["10.0.1.5"])
    assert t.ca_phase == "both"
    monkeypatch.setattr(main, "AGENT_TLS", t)
    monkeypatch.setattr(m, "tls_builtin", lambda: True)
    m.tls_refresh = lambda: asyncio.sleep(0)
    m.agents = SimpleNamespace(agents={
        "r1": {"id": "r1", "hostname": "GW01", "agent_kind": "sh", "os": "OpenWrt 24.10", "tls_ca": True, "tls_ca_id": "", "usign": True},
        "r2": {"id": "r2", "hostname": "FW01", "agent_kind": "sh", "os": "OPNsense 25.7", "tls_ca": True, "tls_ca_id": "", "sigcheck": False},
        "w1": {"id": "w1", "hostname": "SRV01", "os_family": "windows"}}, pending={})
    assert [w["name"] for w in m.ca_waiting()] == ["FW01", "GW01"]
    # a router that can update itself is offered the same version again, built for both authorities
    m.agent_settings["auto_update"] = {"openwrt": True}
    latest = main._sh_script_version()
    assert m.agent_update_offer(m.agents.agents["r1"], {"agent_kind": "sh", "os": "OpenWrt 24.10", "usign": True,
                                                         "agent_version": latest, "tls_ca": True, "tls_ca_id": ""}) == {"version": latest}
    script = main.build_agent_script("openwrt", "http://10.0.1.5:8100", "k" * 32, False).decode()
    assert f"TLS_CA_ID='{t.ca_id()}'" in script and _tls_ca(script).count("BEGIN CERTIFICATE") == 2
    m.agents.agents["r1"]["tls_ca_id"] = t.ca_id()
    assert not asyncio.run(m.ca_check()) and t.ca_phase == "both"           # FW01 still waits
    m.agents.agents["r2"]["tls_ca_id"] = t.ca_id()
    assert asyncio.run(m.ca_check()) and t.ca_phase == "new"
    # now both are offered a copy trusting only the new one
    assert m.ca_stale(m.agents.agents["r1"]) and t.ca_id() != m.agents.agents["r1"]["tls_ca_id"]
    script = main.build_agent_script("openwrt", "http://10.0.1.5:8100", "k" * 32, False).decode()
    assert _tls_ca(script).count("BEGIN CERTIFICATE") == 1
    assert "caHtml(t, admin)" in PAGE and '{ca_switch: true}' in PAGE


def test_r6_switch_now_moves_whoever_waits(tmp_path, monkeypatch):
    m, _ = monitor(tmp_path, monkeypatch, [])
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=True)
    t._make_ca(t.ca_path, "Rollcall agents CA", t.key())
    t.cert_path.write_text("")
    t.ensure_cert(["10.0.1.5"])
    monkeypatch.setattr(main, "AGENT_TLS", t)
    m.tls_refresh = lambda: asyncio.sleep(0)
    m.agents = SimpleNamespace(agents={"r2": {"id": "r2", "hostname": "FW01", "agent_kind": "sh", "os": "OPNsense", "tls_ca": True}}, pending={})
    assert not asyncio.run(m.ca_check())
    assert asyncio.run(m.ca_check(force=True)) and t.ca_phase == "new"


def test_r6_shell_agents_report_what_they_trust():
    for name in ("rollcall-agent.sh", "rollcall-agent-freebsd.sh"):
        src = (AGENT_DIR / name).read_text()
        assert "TLS_CA_ID=''" in src and '"tls_ca_id":"%s"' in src and '"$TLS_CA_ID"' in src
        ver = re.search(r'^AGENT_VERSION="([\d.]+)"', src, re.M).group(1)
        assert tuple(int(x) for x in ver.split(".")) >= (2, 0, 1), ver     # from 2.0.1 on
    assert "agent_tls_ca_key.pem" in main.KEY_FILES and "agent_tls_ca_key.pem" in main.backup_files()
