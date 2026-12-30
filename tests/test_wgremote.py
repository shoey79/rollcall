"""Remote PCs over WireGuard (#24, 1.135)."""
import base64
import io
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "rollcall" / "app"))
import wgremote as W  # noqa: E402

OPTS = {"wg_endpoint": "home.example.com:51820", "wg_server_public_key": base64.b64encode(b"k" * 32).decode(),
        "wg_subnet": "10.10.10.0/24", "wg_rollcall_addr": "10.10.10.1"}


def test_settings_needed():
    assert W.check_settings({}) and W.check_settings({**OPTS, "wg_rollcall_addr": "nope"}) and not W.check_settings(OPTS)
    assert W.client_allowed(OPTS) == "10.10.10.0/24"


def test_a_wireguard_server_away_from_home_assistant():
    """WireGuard on a firewall, say (owner, 17 Dec): Rollcall on the LAN, reached through the tunnel."""
    opts = {**OPTS, "wg_rollcall_addr": "192.168.1.20"}
    assert not W.check_settings(opts) and W.client_allowed(opts) == "10.10.10.0/24, 192.168.1.20/32"
    rec, blob, peer, conf = W.make("PC01", opts, [], b"# agent", 8100)
    z = zipfile.ZipFile(io.BytesIO(blob))
    assert "AllowedIPs = 10.10.10.0/24, 192.168.1.20/32" in z.read("rollcall.conf").decode()
    assert "http://192.168.1.20:8100" in z.read("Install.ps1").decode()
    assert conf.startswith("# rollcall-pc01\n[Peer]\nPublicKey = " + rec["public_key"]) and "AllowedIPs = 10.10.10.2/32" in conf
    assert rec["ip"] == "10.10.10.2"


def test_make_a_pc():
    rec, blob, peer, conf = W.make("PC01 laptop", OPTS, ["10.10.10.2"], b"# agent", 8100)
    assert rec["ip"] == "10.10.10.3" and rec["peer"] == "rollcall-pc01-laptop" and "psk" not in rec and "private" not in str(rec)
    z = zipfile.ZipFile(io.BytesIO(blob))
    assert sorted(z.namelist()) == ["Install.cmd", "Install.ps1", "README.txt", "RollcallAgent.ps1", "rollcall.conf"]
    conf = z.read("rollcall.conf").decode()
    assert "Address = 10.10.10.3/32" in conf and "AllowedIPs = 10.10.10.0/24" in conf and "Endpoint = home.example.com:51820" in conf
    priv = conf.split("PrivateKey = ")[1].split("\n")[0]
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    pub = X25519PrivateKey.from_private_bytes(base64.b64decode(priv)).public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    assert base64.b64encode(pub).decode() == rec["public_key"]                       # the add-on gets the matching key
    assert f"public_key: {rec['public_key']}" in peer and "pre_shared_key:" in peer and "10.10.10.3" in peer
    ps = z.read("Install.ps1").decode()
    assert "http://10.10.10.1:8100" in ps and "WireGuard LLC" in ps and "/installtunnelservice" in ps
    with pytest.raises(ValueError):
        W.make("bad;name", OPTS, [], b"", 8100)


def test_make_and_remove_through_rollcall(tmp_path):
    import asyncio
    import main
    from aiohttp.test_utils import TestClient, TestServer
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from test_ip_change_and_acks import monitor
    mp = pytest.MonkeyPatch()
    m, _ = monitor(tmp_path, mp, [])
    m.opts.update(OPTS)
    m.agents = type("A", (), {"enrol_key": "k" * 32, "agents": {}})()
    mp.setattr(main, "SUPERVISOR_TOKEN", "")
    app = main.build_app(m, main.Access({**main.DEFAULTS, "admin_only_changes": False}, m.ha), None)

    async def go():
        async with TestClient(TestServer(app)) as c:
            a = await (await c.get("/api/wg")).json()
            made = await (await c.post("/api/wg", json={"name": "PC01"})).json()
            listed = await (await c.get("/api/wg")).json()
            gone = (await c.delete(f"/api/wg/{made['pc']['id']}")).status
            after = await (await c.get("/api/wg")).json()
            return a, made, listed, gone, after
    a, made, listed, gone, after = asyncio.run(go())
    mp.undo()
    assert not a.get("why_not") and made["pc"]["ip"] == "10.10.10.2" and "public_key:" in made["peer"] and "[Peer]" in made["peer_conf"]
    z = zipfile.ZipFile(io.BytesIO(base64.b64decode(made["zip"])))
    assert "PrivateKey = " in z.read("rollcall.conf").decode()
    saved = str(m.agent_settings.get("wg_pcs"))
    assert len(listed["pcs"]) == 1 and "PrivateKey" not in saved and "pre_shared" not in saved
    assert gone == 200 and after["pcs"] == []


def test_installer_checked_and_run_from_a_private_folder():
    """(review S7, 1.150) a new folder only SYSTEM and Administrators can change, the same path checked and run, and the
    signer's name matched as a whole."""
    s = W.INSTALL_PS1
    assert "Join-Path $env:TEMP 'wireguard-installer.exe'" not in s
    i = s.index("wg-setup-")
    block = s[i:i + 900]
    assert block.index("icacls $tmp /inheritance:r") < block.index("DownloadFile(") < block.index("Get-AuthenticodeSignature $setup") < block.index("Start-Process $setup")
    assert "CN=\"?WireGuard LLC\"?(,|$)" in block and "Remove-Item -LiteralPath $tmp" in block
