"""Shell agents carry Rollcall's HTTPS port in the download, so a new install joins when plain HTTP is off (issue 30),
and the Mac installer shows the first run's result instead of "Another run is still going".
Names and addresses are made up.

Run from the repository root:  python3 -m pytest tests/test_sh_https_port.py
"""
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
sys.path.insert(0, str(ROOT / "tests"))
import agenttls  # noqa: E402
import main  # noqa: E402
from test_macos_agent import make_env  # noqa: E402

AGENTS = ROOT / "rollcall" / "app" / "agent"
SERVER = "http://10.0.1.5:8100"


def _tls_on(tmp_path, monkeypatch):
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=True)
    assert t.ensure_cert(["10.0.1.5"])
    monkeypatch.setattr(main, "AGENT_TLS", t)
    monkeypatch.setattr(main, "SIGNER", SimpleNamespace(public_pem=lambda: "-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----"))
    return t


@pytest.mark.parametrize("os_name", ["macos", "freebsd", "openwrt"])
def test_the_download_carries_the_https_port(tmp_path, monkeypatch, os_name):
    _tls_on(tmp_path, monkeypatch)
    s = main.build_agent_script(os_name, SERVER, "k" * 32, False, 8443).decode()
    assert "TLS_PORT='8443'" in s
    # not mapped (Configuration → Network): nothing built in, as before
    assert "TLS_PORT=''" in main.build_agent_script(os_name, SERVER, "k" * 32, False, None).decode()
    assert "TLS_PORT=''" in main.build_agent_script(os_name, SERVER, "k" * 32, False, 70000).decode()


def test_no_port_while_https_is_off(tmp_path, monkeypatch):
    t = agenttls.AgentTLS(tmp_path / "tls")
    t.set(https=False)
    monkeypatch.setattr(main, "AGENT_TLS", t)
    s = main.build_agent_script("macos", SERVER, "k" * 32, False, 8443).decode()
    assert "TLS_PORT=''" in s and "TLS_CA='__PM_TLS_CA__'" in s


def test_every_download_route_passes_the_mapped_port():
    src = (ROOT / "rollcall" / "app" / "main.py").read_text()
    calls = re.findall(r"build_agent_script\(os_name, server, [^\n]*\n\s*([^\n]*)\)", src)
    assert len(calls) == 3 and all('getattr(monitor, "tls_public_port", AGENT_HTTPS_PORT)' in c for c in calls)


def _stub(path: Path, body: str):
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)


def _mac(tmp_path, monkeypatch, launchctl=": "):
    _tls_on(tmp_path, monkeypatch)
    script = tmp_path / "agent-download.sh"
    script.write_bytes(main.build_agent_script("macos", SERVER, "k" * 32, False, 8443))
    env = make_env(tmp_path)
    b = tmp_path / "bin"
    _stub(b / "curl", f'for a; do u="$a"; done; echo "$u" >> {tmp_path}/urls; exit 7')   # nothing answers
    _stub(b / "id", 'case "$1" in -u) echo 0 ;; *) /usr/bin/id "$@" ;; esac')
    _stub(b / "launchctl", launchctl)
    _stub(b / "chown", ":")
    return script, env


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_a_new_mac_install_tries_https_first_and_says_why_it_failed(tmp_path, monkeypatch):
    script, env = _mac(tmp_path, monkeypatch)
    p = subprocess.run(["sh", str(script), "--install"], capture_output=True, text=True, env=env, timeout=120)
    assert p.returncode == 0, p.stderr
    urls = (tmp_path / "urls").read_text().split()
    assert urls[0] == "https://10.0.1.5:8443/agent/report" and urls[1] == SERVER + "/agent/report"
    assert "Couldn't reach Rollcall" in p.stdout and "Another run is still going" not in p.stdout
    d = tmp_path / "rollcall"
    assert (d / "tls_port").read_text().strip() == "8443" and (d / "tls_seeded").exists()


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_the_installer_waits_for_launchds_first_run(tmp_path, monkeypatch):
    # launchctl load starts the job at once, as launchd does with RunAtLoad
    script, env = _mac(tmp_path, monkeypatch,
                       f'[ "$1" = load ] && {{ sh {tmp_path}/rollcall/agent.sh > /dev/null 2>&1 & }}; exit 0')
    p = subprocess.run(["sh", str(script), "--install"], capture_output=True, text=True, env=env, timeout=150)
    assert p.returncode == 0, p.stderr
    assert "Couldn't reach Rollcall" in p.stdout and "Another run is still going" not in p.stdout
    assert len((tmp_path / "urls").read_text().split()) == 2       # one run, not two
    assert "Another run" not in (tmp_path / "agent.log").read_text()


@pytest.mark.skipif(not shutil.which("sh"), reason="needs sh")
def test_the_port_is_seeded_once_not_after_https_is_turned_off(tmp_path, monkeypatch):
    script, env = _mac(tmp_path, monkeypatch)
    subprocess.run(["sh", str(script), "--install"], capture_output=True, text=True, env=env, timeout=120)
    d = tmp_path / "rollcall"
    (d / "tls_port").unlink()       # what https_state does when Rollcall says, signed, that HTTPS is off
    (tmp_path / "urls").unlink()
    subprocess.run(["sh", str(d / "agent.sh")], capture_output=True, text=True, env=env, timeout=120)
    assert (tmp_path / "urls").read_text().split() == [SERVER + "/agent/report"]
