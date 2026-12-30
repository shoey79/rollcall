"""Agents on computers you don't look after day to day, over WireGuard (1.135, #24, thanks to Tom).

No WireGuard in the agent itself (a network driver to sign, which antivirus dislikes). Instead Rollcall makes each
remote PC its own WireGuard key pair and preshared key, and a zip to run on that PC: it installs the official
WireGuard for Windows app with that one tunnel, then the agent, pointed at Rollcall's address inside the tunnel. The
server end is Home Assistant's WireGuard add-on or any other WireGuard server: Rollcall gives the peer lines to add.
The PC's private key is only ever in the zip: Rollcall keeps its name, tunnel address and public key, to list and
remove it.
"""
from __future__ import annotations

import base64
import io
import ipaddress
import re
import secrets
import time
import zipfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

WG_INSTALLER = "https://download.wireguard.com/windows-client/wireguard-installer.exe"
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,30}$")


def keypair() -> tuple[str, str]:
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()


def check_settings(opts: dict) -> str:
    """Why it can't be done yet, or ''."""
    if not re.fullmatch(r"[A-Za-z0-9.-]{1,253}:\d{1,5}", str(opts.get("wg_endpoint") or "")):
        return "Set WireGuard's address from the internet (e.g. home.example.com:51820)"
    try:
        if len(base64.b64decode(str(opts.get("wg_server_public_key") or ""), validate=True)) != 32:
            raise ValueError
    except ValueError:
        return "Set the WireGuard server's public key"
    try:
        ipaddress.ip_network(str(opts.get("wg_subnet") or ""), strict=False)
    except ValueError:
        return "Set the tunnel's network"
    try:
        # In the tunnel (WireGuard on Home Assistant), or Rollcall's own address on your network when WireGuard runs
        # somewhere else, such as a firewall: the PC then reaches it through the tunnel (1.135, owner 17 Dec)
        ipaddress.ip_address(str(opts.get("wg_rollcall_addr") or ""))
    except ValueError:
        return "Set Rollcall's address as the PCs reach it through the tunnel"
    return ""


def client_allowed(opts: dict) -> str:
    """What the PC sends through the tunnel: the tunnel's network, plus Rollcall's address if it's outside it."""
    net = ipaddress.ip_network(str(opts["wg_subnet"]), strict=False)
    addr = ipaddress.ip_address(str(opts["wg_rollcall_addr"]))
    return str(net) if addr in net else f"{net}, {addr}/{addr.max_prefixlen}"


def next_address(opts: dict, taken) -> str:
    net = ipaddress.ip_network(str(opts["wg_subnet"]), strict=False)
    used = {str(opts["wg_rollcall_addr"])} | {str(t) for t in taken}
    for ip in list(net.hosts())[1:]:
        if str(ip) not in used:
            return str(ip)
    raise ValueError("The tunnel's network has no free addresses left")


def peer_name(name: str) -> str:
    return "rollcall-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30]


def peer_yaml(rec: dict, psk: str) -> str:
    """The lines to add under peers: in the WireGuard add-on's configuration."""
    return (f"- name: {rec['peer']}\n  addresses:\n    - {rec['ip']}\n  public_key: {rec['public_key']}\n"
            f"  pre_shared_key: {psk}\n  allowed_ips: []\n  client_allowed_ips: []\n")


def peer_conf(rec: dict, psk: str) -> str:
    """The same peer for any other WireGuard server (a firewall, a router, wg-quick): its [Peer] section."""
    return (f"# {rec['peer']}\n[Peer]\nPublicKey = {rec['public_key']}\nPresharedKey = {psk}\n"
            f"AllowedIPs = {rec['ip']}/32\n")


def make(name: str, opts: dict, taken, agent_script: bytes, agent_port: int) -> tuple[dict, bytes, str, str]:
    """(the record Rollcall keeps, the zip for the PC, the peer lines for Home Assistant's add-on, the same as a
    [Peer] section for any other WireGuard server). The private and preshared keys are only in the zip and the peer
    lines, shown once."""
    if not _NAME.match(name or ""):
        raise ValueError("Give it a short name: letters, numbers, spaces, dots and dashes")
    why = check_settings(opts)
    if why:
        raise ValueError(why)
    ip = next_address(opts, taken)
    priv, pub = keypair()
    psk = base64.b64encode(secrets.token_bytes(32)).decode()
    rec = {"id": secrets.token_hex(6), "name": name, "peer": peer_name(name), "ip": ip, "public_key": pub, "made": int(time.time())}
    conf = (f"[Interface]\nPrivateKey = {priv}\nAddress = {ip}/32\n\n[Peer]\nPublicKey = {opts['wg_server_public_key']}\n"
            f"PresharedKey = {psk}\nAllowedIPs = {client_allowed(opts)}\nEndpoint = {opts['wg_endpoint']}\nPersistentKeepalive = 25\n")
    install = INSTALL_PS1.replace("@ROLLCALL@", f"http://{opts['wg_rollcall_addr']}:{int(agent_port)}")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("rollcall.conf", conf)
        z.writestr("RollcallAgent.ps1", agent_script)
        z.writestr("Install.ps1", install)
        z.writestr("Install.cmd", "@echo off\r\npowershell.exe -NoProfile -ExecutionPolicy Bypass -File \"%~dp0Install.ps1\"\r\npause\r\n")
        z.writestr("README.txt", README.replace("@NAME@", name))
    return rec, buf.getvalue(), peer_yaml(rec, psk), peer_conf(rec, psk)


README = """Rollcall for @NAME@

Run Install.cmd as an administrator (right-click, Run as administrator). It:
1. Installs WireGuard for Windows from wireguard.com (checked as signed by WireGuard LLC), if it isn't there.
2. Adds the tunnel "rollcall" to Rollcall, which starts with Windows and only carries traffic for Rollcall.
3. Installs the Rollcall agent, which reports through the tunnel.

This folder holds this PC's own WireGuard key: delete it once installed, and don't share it.
"""

INSTALL_PS1 = r"""# Installs WireGuard's tunnel to Rollcall and the Rollcall agent (made by Rollcall, #24)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$wg = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
if (-not (Test-Path $wg)) {
    Write-Host 'Installing WireGuard for Windows...'
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    # (1.150, review S7) downloaded into a new folder only SYSTEM and Administrators can change, then checked and run
    # from there: nothing else can swap the file between the check and the run
    $tmp = Join-Path $env:ProgramData ('Rollcall\wg-setup-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    icacls $tmp /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
    try {
        $setup = Join-Path $tmp 'wireguard-installer.exe'
        (New-Object Net.WebClient).DownloadFile('""" + WG_INSTALLER + r"""', $setup)
        $sig = Get-AuthenticodeSignature $setup
        if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch '(^|,\s*)CN="?WireGuard LLC"?(,|$)') { throw "The WireGuard download isn't signed by WireGuard LLC: not run" }
        Start-Process $setup -ArgumentList '/S' -Wait
    } finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
    for ($i = 0; $i -lt 30 -and -not (Test-Path $wg); $i++) { Start-Sleep 2 }
    if (-not (Test-Path $wg)) { throw 'WireGuard did not install' }
}
$dir = Join-Path $env:ProgramData 'Rollcall\wireguard'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
icacls $dir /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'Administrators:(OI)(CI)F' | Out-Null
Copy-Item (Join-Path $here 'rollcall.conf') (Join-Path $dir 'rollcall.conf') -Force
Write-Host 'Adding the tunnel to Rollcall...'
& $wg /uninstalltunnelservice rollcall 2>$null
& $wg /installtunnelservice (Join-Path $dir 'rollcall.conf')
Start-Sleep 5
Write-Host 'Installing the Rollcall agent...'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $here 'RollcallAgent.ps1') -Install
Write-Host "Done: it reports to Rollcall at @ROLLCALL@ through the tunnel. Delete this folder now."
"""
