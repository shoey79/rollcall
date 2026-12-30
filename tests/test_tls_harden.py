"""Turn off old TLS and weak ciphers from Rollcall, as IIS Crypto's Best Practices does, and Undo (Windows agent 2.1.21).

Run from the repository root:  python3 -m pytest tests/test_tls_harden.py
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
import actions as A  # noqa: E402
import agents as agentlib  # noqa: E402

AGENT = (ROOT / "rollcall" / "app" / "agent" / "RollcallAgent.ps1").read_text(encoding="utf-8")
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def _fn(name):
    m = re.search(r"^function %s\b.*?^\}" % re.escape(name), AGENT, re.M | re.S)
    assert m, name
    return m.group(0)


def test_actions():
    assert A.ACTIONS["tls_harden"] == ("Turn off old TLS and weak ciphers", ("now",)) and A.ACTIONS["tls_undo"][1] == ("now",)
    assert A.ACTION_MIN["tls_harden"] == A.ACTION_MIN["tls_undo"] == "2.1.21"
    for a in ("tls_harden", "tls_undo"):
        assert a in A.OS_ACTIONS["windows"] and a not in A.OS_ACTIONS["linux"]
    assert A.why_not({"os_family": "windows", "agent_version": "2.1.20"}, "tls_harden") == "its agent needs 2.1.21 or later for this"


def test_agent_wiring():
    assert "$AgentVersion = '2.1.42'" in AGENT and AGENT.isascii()
    assert "tls_harden      = @('now')" in AGENT and "tls_undo        = @('now')" in AGENT
    assert "'tls_harden' { Invoke-ActTlsHarden $next }" in AGENT and "'tls_undo' { Invoke-ActTlsUndo $next }" in AGENT


def test_best_practices_set():
    s = _fn("Get-TlsHardenSet")
    for p in ("'SSL 2.0'", "'SSL 3.0'", "'TLS 1.0'", "'TLS 1.1'", "'PCT 1.0'", "'Multi-Protocol Unified Hello'"):
        assert p in s
    assert "foreach ($side in 'Server', 'Client')" in s and "TLS 1.2\\$side\", 'Enabled', 'DWord', 1)" in s
    for c in ("'NULL'", "'DES 56/56'", "'RC2 128/128'", "'RC4 128/128'", "'Triple DES 168'"):
        assert c in s
    assert "Hashes\\MD5\", 'Enabled', 'DWord', 0" in s and "'ServerMinKeyBitLength', 'DWord', 2048" in s
    assert "'SchUseStrongCrypto', 'DWord', 1" in s and "'SystemDefaultTlsVersions', 'DWord', 1" in s
    assert "Get-TlsRegKeyExists $n" in s                          # only a .NET that's there
    assert "Functions" not in s                                     # the suite order is left alone
    assert "TLS 1.3" not in s                                       # Windows' own default (on where it's supported)


def test_written_with_dotnet_not_new_item():
    # "RC4 128/128": PowerShell's registry commands read the "/" as a path separator
    for f in ("Set-TlsRegValue", "Get-TlsRegValue", "Invoke-ActTlsHarden", "Invoke-ActTlsUndo"):
        body = _fn(f)
        assert "New-Item" not in body and "Set-ItemProperty" not in body and "New-ItemProperty" not in body
    assert "RegistryView]::Registry64" in _fn("Open-TlsRegBase")
    rep = _fn("Get-TlsReport")
    assert "Get-TlsRegValue \"$TlsSchannel\\Ciphers\\$c\" 'Enabled'" in rep and "Get-ItemProperty $k -ErrorAction SilentlyContinue).Enabled }\n        $cipherOff" not in rep


def test_undo_keeps_first_values_and_only_its_own():
    h = _fn("Invoke-ActTlsHarden")
    assert "if (-not $u) {" in h and "Get-TlsRegValue $v[0] $v[1]" in h
    u = _fn("Invoke-ActTlsUndo")
    assert "Nothing to undo" in u and "Remove-Item -LiteralPath $TlsUndoPath" in u
    assert "-not $net) { continue }" in u and "$name -in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions'" in u


def test_report_says_hardened_and_restart():
    rep = _fn("Get-TlsReport")
    assert "$r.hardened = $true" in rep and "$r.restart_pending" in rep and ".ToUniversalTime() -gt" in rep


def test_page():
    assert '["TLS", ["tls_harden", "tls_undo"]]' in PAGE
    assert 'actBtn(null, "tls_harden", "Turn off old TLS and weak ciphers")' in PAGE and 'actBtn(null, "tls_undo", "Undo")' in PAGE
    assert 't.restart_pending === true ? actBtn(null, "restart", "Restart…")' in PAGE


def test_check_points_here():
    t = {"os": "windows", "protocols": [{"name": "TLS 1.0", "on": True, "how": "default"}], "suites": []}
    c = agentlib.tls_check(t, "warn", None)
    assert "Turn them off from its page in Rollcall (Old TLS and weak ciphers), or with IIS Crypto" in c["detail"]
