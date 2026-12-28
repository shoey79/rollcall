"""Old TLS and weak ciphers (owner's request, 8 Dec): Rollcall writes its own ClientHello for each old protocol and
each weak kind of suite, and reads the server's answer. A made-up server here, and a real one (Python's own TLS)."""
import asyncio
import datetime as dt
import ssl
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import certcheck  # noqa: E402
import tlsscan as T  # noqa: E402


def offered(rec: bytes):
    """(version, suites) from a ClientHello record."""
    p = 5 + 4
    ver = struct.unpack(">H", rec[p:p + 2])[0]
    p += 2 + 32
    p += 1 + rec[p]
    n = struct.unpack(">H", rec[p:p + 2])[0]
    return ver, [struct.unpack(">H", rec[p + 2 + i:p + 4 + i])[0] for i in range(0, n, 2)]


def reply(ver, suite):
    body = struct.pack(">H", ver) + b"\0" * 32 + b"\0" + struct.pack(">H", suite) + b"\0"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack(">HH", ver, len(hs)) + hs


async def old_server(accept_versions, accept_suites):
    async def handle(r, w):
        rec = await r.read(4096)
        ver, suites = offered(rec)
        pick = next((s for s in suites if s in accept_suites), None)
        if ver in accept_versions and pick:
            w.write(reply(ver, pick))
        else:
            w.write(b"\x15\x03\x03\x00\x02\x02\x28")   # handshake_failure
        await w.drain()
        w.close()
    return await asyncio.start_server(handle, "127.0.0.1", 0)


def test_an_old_server_is_caught_and_a_good_one_isnt():
    async def go():
        srv = await old_server({0x0301, 0x0303}, {0x000A, 0x002F, 0xC013})   # TLS 1.0, and 3DES
        port = srv.sockets[0].getsockname()[1]
        opener = lambda: asyncio.open_connection("127.0.0.1", port)  # noqa: E731
        res = await T.scan(opener, "srv01.contoso.local", 3)
        srv.close()
        good = await old_server({0x0303}, {0xC02F})
        gp = good.sockets[0].getsockname()[1]
        res2 = await T.scan(lambda: asyncio.open_connection("127.0.0.1", gp), None, 3)
        good.close()
        return res, res2
    res, res2 = asyncio.run(go())
    assert res == {"protocols": ["TLS 1.0"], "weak": [{"kind": "3DES", "suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}]}
    assert T.summary(res) == "still accepts TLS 1.0 and 3DES (TLS_RSA_WITH_3DES_EDE_CBC_SHA)"
    assert res2 == {"protocols": [], "weak": []} and T.summary(res2) == ""


def _cert(tmp):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "srv01.contoso.local")])
    now = dt.datetime.now(dt.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
         .not_valid_before(now - dt.timedelta(days=1)).not_valid_after(now + dt.timedelta(days=200)).sign(key, hashes.SHA256()))
    (tmp / "c.pem").write_bytes(c.public_bytes(serialization.Encoding.PEM))
    (tmp / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def test_a_real_modern_server_passes_and_the_cert_check_says_so(tmp_path):
    _cert(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")

    async def go():
        async def handle(r, w):
            try:
                await r.read(10)
            except Exception:  # noqa: BLE001
                pass
            w.close()
        srv = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
        port = srv.sockets[0].getsockname()[1]
        T._cache.clear()
        res = await certcheck.check("127.0.0.1", port, "srv01.contoso.local", 30, 7, 3, weak_tls=True)
        srv.close()
        return res
    res = asyncio.run(go())
    assert res[0] is True and "valid until" in res[2] and "accepts" not in res[2], res


def test_the_cert_check_goes_amber_for_weak_tls(monkeypatch):
    async def fake_check(*a, **k):
        return True, None, "valid until 01 Jan 2027 (200 days): srv01.contoso.local (self-signed)"

    async def fake_scan(key, opener, sni, timeout=5, fresh_after=0):
        return {"protocols": ["TLS 1.0", "TLS 1.1"], "weak": [{"kind": "RC4", "suite": "TLS_RSA_WITH_RC4_128_SHA"}]}
    monkeypatch.setattr(certcheck, "_check", fake_check)
    monkeypatch.setattr(T, "cached", fake_scan)
    ok, _, detail, level = asyncio.run(certcheck.check("192.168.1.20", 443, "srv01", 30, 7, 3, weak_tls=True))
    assert ok is False and level == "warn"
    assert detail.endswith("still accepts TLS 1.0, TLS 1.1 and RC4 (TLS_RSA_WITH_RC4_128_SHA): turn these off on the server")
    assert asyncio.run(certcheck.check("192.168.1.20", 443, "srv01", 30, 7, 3, weak_tls=False))[0] is True   # turned off


def test_the_agents_report_becomes_a_weak_tls_check():
    import agents as A
    win = {"os": "windows", "build": 17763, "protocols": [{"name": "SSL 3.0", "on": False, "how": "default"},
           {"name": "TLS 1.0", "on": True, "how": "default"}, {"name": "TLS 1.1", "on": True, "how": "default"}],
           "suites": [{"kind": "3DES", "name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}]}
    c = A.tls_check(win)
    assert c["level"] == A.WARN and c["label"] == "Weak TLS"
    assert c["detail"].startswith("TLS 1.0 and TLS 1.1 are on (Windows' default for this version); 3DES cipher suites enabled (TLS_RSA_WITH_3DES_EDE_CBC_SHA).")
    assert c["ids"] == ["proto|TLS 1.0", "proto|TLS 1.1", "suite|TLS_RSA_WITH_3DES_EDE_CBC_SHA"]
    assert A.tls_check(win, "show")["level"] == A.OK and A.tls_check(win, "off") is None
    fixed = {"os": "windows", "protocols": [{"name": "TLS 1.0", "on": False, "how": "set"}], "suites": []}
    assert A.tls_check(fixed)["level"] == A.OK
    lin = {"os": "linux", "ssh": {"weak": [{"kind": "ciphers", "name": "aes128-cbc"}, {"kind": "macs", "name": "hmac-md5"}]}, "openssl_min": "TLSv1"}
    c = A.tls_check(lin)
    assert c["level"] == A.WARN and "SSH allows weak ciphers (aes128-cbc); MACs (hmac-md5)" in c["detail"]
    assert "OpenSSL's system settings allow TLSv1" in c["detail"] and "sshd_config" in c["detail"]
    # From a full report, under the option
    rep = {"checks": {"tls": win}}
    assert any(x["key"] == "tls" and x["level"] == A.WARN for x in A.evaluate(rep, {})["checks"])
    assert not any(x["key"] == "tls" for x in A.evaluate(rep, {"agent_weak_tls": "off"})["checks"])


def test_the_linux_agent_reads_sshd_and_openssl(monkeypatch, tmp_path):
    import importlib.util
    import os
    spec = importlib.util.spec_from_file_location("lagent", ROOT / "rollcall" / "app" / "agent" / "rollcall-agent.py")
    m = importlib.util.module_from_spec(spec)
    os.environ["PM_PREFIX"] = str(tmp_path)
    try:
        spec.loader.exec_module(m)
    finally:
        os.environ.pop("PM_PREFIX", None)
    monkeypatch.setattr(m.shutil, "which", lambda x: "/usr/sbin/sshd" if x == "sshd" else None)
    monkeypatch.setattr(m, "run", lambda cmd, timeout=0: (0, "port 22\nciphers chacha20-poly1305@openssh.com,aes256-ctr,aes128-cbc\n"
                        "macs hmac-sha2-256,hmac-md5-96\nkexalgorithms curve25519-sha256,diffie-hellman-group14-sha1\n", ""))
    monkeypatch.setattr(m, "read", lambda p, *a, **k: "[system_default_sect]\nMinProtocol = TLSv1\n" if p == "/etc/ssl/openssl.cnf" else "")
    r = m.tls_report()
    assert [x["name"] for x in r["ssh"]["weak"]] == ["aes128-cbc", "hmac-md5-96", "diffie-hellman-group14-sha1"]
    assert r["openssl_min"] == "TLSv1"


def test_the_windows_agent_reads_schannel_and_suites(tmp_path):
    import json
    import os
    import re
    import shutil
    import subprocess
    import pytest
    pwsh = os.environ.get("PWSH") or shutil.which("pwsh")
    if not pwsh:
        pytest.skip("needs PowerShell")
    src = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8-sig")
    fn = re.search(r"(function Get-TlsReport \{.*?\n\}\n)", src, re.S).group(1)
    body = r"""
$reg = @{
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.0\Server' = @{ Enabled = 0 }
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server' = @{ Enabled = 1 }
  'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\Triple DES 168' = @{ Enabled = 0 }
}
function Test-Path($p) { $reg.ContainsKey($p) }
function Get-ItemProperty($p, $ErrorAction) { [pscustomobject]$reg[$p] }
$TlsSchannel = 'SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
function Get-TlsRegValue($Sub, $Name) { $k = "HKLM:\$Sub"; if ($reg.ContainsKey($k) -and $reg[$k].ContainsKey($Name)) { @{ had = $true; value = $reg[$k][$Name] } } else { @{ had = $false; value = $null } } }
function Get-TlsUndo { $null }
function Get-TlsCipherSuite { @([pscustomobject]@{Name='TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384'}, [pscustomobject]@{Name='TLS_RSA_WITH_3DES_EDE_CBC_SHA'},
  [pscustomobject]@{Name='TLS_RSA_WITH_NULL_SHA256'}, [pscustomobject]@{Name='TLS_RSA_WITH_RC4_128_SHA'}) }
""" + fn + "\nGet-TlsReport | ConvertTo-Json -Depth 5 -Compress\n"
    (tmp_path / "t.ps1").write_text(body)
    out = subprocess.run([pwsh, "-NoProfile", "-File", str(tmp_path / "t.ps1")], capture_output=True, text=True, timeout=120)
    r = json.loads(out.stdout)
    p = {x["name"]: (x["on"], x["how"]) for x in r["protocols"]}
    assert p["SSL 3.0"] == (True, "set") and p["TLS 1.0"] == (False, "set") and p["TLS 1.1"][1] == "default"
    # 3DES turned off in SCHANNEL, NULL only counts when turned on: just RC4 left
    assert r["suites"] == [{"kind": "RC4", "name": "TLS_RSA_WITH_RC4_128_SHA"}]


def test_a_device_can_accept_weak_tls(monkeypatch):
    """1.122: kit that can't be fixed (an old iDRAC): its Edit accepts old TLS and weak ciphers; said, never amber."""
    import agents as A
    import main

    async def fake_check(*a, **k):
        return True, None, "valid until 01 Jan 2027 (200 days): idrac01.contoso.local (self-signed)"

    async def fake_scan(key, opener, sni, timeout=5, fresh_after=0):
        return {"protocols": ["TLS 1.0"], "weak": [{"kind": "3DES", "suite": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}]}
    monkeypatch.setattr(certcheck, "_check", fake_check)
    monkeypatch.setattr(T, "cached", fake_scan)
    ok, _, detail = asyncio.run(certcheck.check("192.168.1.30", 443, "idrac01", 30, 7, 3, weak_tls=True, weak_ok=True))
    assert ok is True and detail.endswith("still accepts TLS 1.0 and 3DES (TLS_RSA_WITH_3DES_EDE_CBC_SHA) (accepted for this device)")
    win = {"os": "windows", "protocols": [{"name": "TLS 1.0", "on": True, "how": "default"}], "suites": []}
    got = next(x for x in A.evaluate({"checks": {"tls": win}}, {}, settings={"weak_tls_ok": True})["checks"] if x["key"] == "tls")
    assert got["level"] == A.OK and "TLS 1.0 is on" in got["detail"]
    assert not any(x["key"] == "tls" for x in A.evaluate({"checks": {"tls": win}}, {"agent_weak_tls": "off"}, settings={"weak_tls_ok": True})["checks"])
    # Kept in the device's entry, and only when set
    assert main.validate_entry({"name": "IDRAC01", "host": "192.168.1.30", "checks": ["cert:443"], "weak_tls_ok": True}).get("weak_tls_ok") is True
    assert "weak_tls_ok" not in main.validate_entry({"name": "IDRAC01", "host": "192.168.1.30", "checks": ["cert:443"]})


def test_check_now_asks_again(monkeypatch):
    """1.123: the answer is kept for a day, but Check now asks again (an iDRAC just set to TLS 1.2 only)."""
    import time
    T._cache.clear()
    answers = [{"protocols": ["TLS 1.1"], "weak": []}, {"protocols": [], "weak": []}]

    async def fake_scan(opener, sni, timeout):
        return answers.pop(0)
    monkeypatch.setattr(T, "scan", fake_scan)
    first = asyncio.run(T.cached(("192.168.1.30", 443, ""), None, None))
    again = asyncio.run(T.cached(("192.168.1.30", 443, ""), None, None))
    assert first == again == {"protocols": ["TLS 1.1"], "weak": []} and len(answers) == 1      # kept
    pressed = time.time()
    assert asyncio.run(T.cached(("192.168.1.30", 443, ""), None, None, fresh_after=pressed)) == {"protocols": [], "weak": []}
    assert asyncio.run(T.cached(("192.168.1.30", 443, ""), None, None, fresh_after=pressed))["protocols"] == []   # once


def test_one_weak_tls_item_can_be_ignored():
    """Ignore on a row of the Security tab's Old TLS and weak ciphers (1.131): that item stops counting, the rest still do."""
    import agents as A
    win = {"os": "windows", "protocols": [{"name": "TLS 1.0", "on": True, "how": "default"}, {"name": "TLS 1.1", "on": True, "how": "set"},
                                          {"name": "TLS 1.2", "on": False}],
           "suites": [{"kind": "3DES", "name": "TLS_RSA_WITH_3DES_EDE_CBC_SHA"}]}
    assert A.clean_ignore_item("tls", "proto|TLS 1.0") == "tls:proto|TLS 1.0"
    ign = A.Ignore(["tls:proto|TLS 1.0", "tls:suite|TLS_RSA_WITH_3DES_EDE_CBC_SHA"])
    c = A.tls_check(win, "warn", ign)
    assert c["level"] == A.WARN and "TLS 1.1" in c["detail"] and "TLS 1.0" not in c["detail"] and "3DES" not in c["detail"]
    ign = A.Ignore(["tls:proto|TLS 1.0", "tls:proto|TLS 1.1", "tls:suite|TLS_RSA_WITH_3DES_EDE_CBC_SHA"])
    assert A.tls_check(win, "warn", ign)["level"] == A.OK
