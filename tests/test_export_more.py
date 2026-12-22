"""Moving to a new install (owner, 11 Dec): plain HTTP came back on after an import, the Wordfence key was missing,
and messages, installed-software history and the Fire TV key weren't in the export. Made-up names only.

Run from the repository root:  python3 -m pytest tests/test_export_more.py
"""
import io
import json
import sys
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
pytest.importorskip("cryptography")
import main  # noqa: E402
from test_update_signing_e2e import Addon, UI, call  # noqa: E402


def test_sealed_secrets_open_only_with_the_passphrase():
    blob = main.seal_secrets({"wordfence_api_key": "wf-made-up-key", "smtp_password": "made-up-pw"}, "correct horse battery")
    assert b"wf-made-up-key" not in blob and b"made-up-pw" not in blob
    assert main.open_secrets(blob, "correct horse battery") == {"wordfence_api_key": "wf-made-up-key", "smtp_password": "made-up-pw"}
    with pytest.raises(ValueError, match="doesn't open"):
        main.open_secrets(blob, "wrong passphrase!")
    d = json.loads(blob)
    d["data"] = d["data"][:-4] + "AAAA"
    with pytest.raises(ValueError):
        main.open_secrets(json.dumps(d).encode(), "correct horse battery")


def test_a_new_install_gets_everything(tmp_path):
    a = Addon(tmp_path / "old").start()
    try:
        # Things an install builds up: a message, software history, a password-scan result, a Fire TV key, HTTPS with plain HTTP off
        call(a.ui + "/api/hosts", {"name": "PC01", "host": "192.168.1.10", "checks": ["ping"]}, UI, "POST")
        root = main_data(a)
        (root / "software").mkdir(exist_ok=True)
        (root / "software" / "abc123.json").write_text(json.dumps({"apps": [{"name": "7-Zip", "version": "24.08"}], "changes": []}))
        (root / "secrets").mkdir(exist_ok=True)
        (root / "secrets" / "abc123.json").write_text(json.dumps({"found": []}))
        (root / "messages.json").write_text(json.dumps({"included": ["pc01"], "sent": []}))
        (root / "firetv").mkdir(exist_ok=True)
        (root / "firetv" / "adbkey").write_text("made-up key file")
        opts = json.loads((root / "options.json").read_text())
        opts["wordfence_api_key"] = "wf-made-up-key"
        (root / "options.json").write_text(json.dumps(opts))
        tls = root / "agent_tls"
        tls.mkdir(exist_ok=True)
        (tls / "state.json").write_text(json.dumps({"https": True, "plain_http": False, "plain_off_at": time.time() - 99}))
        # Without a passphrase: no keys at all, not even sealed
        with urllib.request.urlopen(urllib.request.Request(a.ui + "/api/export", headers=UI), timeout=60) as r:
            plain = r.read()
        z = zipfile.ZipFile(io.BytesIO(plain))
        assert "secrets.json" not in z.namelist() and "sealed.json" not in z.namelist() and b"wf-made-up-key" not in z.read("options.json")
        for n in ("software/abc123.json", "secrets/abc123.json", "messages.json", "agent_tls.json"):
            assert n in z.namelist(), n
        for n in ("firetv_adbkey", "update_key.pem", "router_key.json", "agent_tls_key.pem"):   # private keys: never in the clear (1.132, review R1)
            assert n not in z.namelist(), n
        assert json.loads(z.read("manifest.json"))["left_out"]
        # A short passphrase is refused; a good one seals them
        assert call(a.ui + "/api/export", {"passphrase": "short"}, UI)[0] == 400
        req = urllib.request.Request(a.ui + "/api/export", data=json.dumps({"passphrase": "correct horse battery"}).encode(),
                                     headers={**UI, "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=60) as r:
            sealed = r.read()
            assert 'filename="rollcall-export-' in r.headers["Content-Disposition"] and '.rcx"' in r.headers["Content-Disposition"]
        # 1.140: the whole file is locked, so nothing in it reads without the passphrase
        assert sealed.startswith(b"ROLLCALL-EXPORT-ENC1\n") and b"manifest.json" not in sealed and b"7-Zip" not in sealed
        zs = zipfile.ZipFile(io.BytesIO(_unlocked(sealed, "correct horse battery", tmp_path)))
        assert "sealed.json" in zs.namelist() and "secrets.json" not in zs.namelist()
        for n in ("firetv_adbkey", "update_key.pem", "agent_tls_key.pem"):
            assert n not in zs.namelist(), n
        everything = b"".join(zs.read(n) for n in zs.namelist())
        assert b"wf-made-up-key" not in everything and b"made-up key file" not in everything and b"PRIVATE KEY" not in everything
        assert "update_key.pem" in json.loads(zs.read("manifest.json"))["sealed"]["keys"]
    finally:
        a.stop()
    # The new install: a wrong passphrase changes nothing; the right one stages it all
    b = Addon(tmp_path / "new").start()
    try:
        up = upload(b, sealed, UI)
        r = imp(b, up, "wrong passphrase!", UI)
        assert r[0] == 400 and "doesn't open" in r[1]
        assert not (main_data(b) / "restore_pending" / "ready").exists()
        up = upload(b, sealed, UI)
        code, body = imp(b, up, "correct horse battery", UI)
        assert code == 200, body
        assert (main_data(b) / "restore_pending" / "ready").exists()
    finally:
        b.stop()
    # Applying it at start-up: every file in place, and HTTPS's settings are the export's, not the defaults
    b.start()
    try:
        root = main_data(b)
        assert json.loads((root / "software" / "abc123.json").read_text())["apps"][0]["name"] == "7-Zip"
        assert (root / "secrets" / "abc123.json").exists() and (root / "firetv" / "adbkey").read_text() == "made-up key file"
        assert json.loads((root / "messages.json").read_text())["included"] == ["pc01"]
        tls = json.loads(call(b.ui + "/api/agents", None, UI)[1])["tls"]
        assert tls["plain_http"] is False, tls                     # was: back on after an import
        assert json.loads((root / "agent_tls" / "state.json").read_text())["plain_http"] is False
    finally:
        b.stop()


def _unlocked(blob: bytes, passphrase: str, tmp: Path) -> bytes:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "rollcall" / "app"))
    import exportcrypt
    (tmp / "x.rcx").write_bytes(blob)
    exportcrypt.unlock_file(tmp / "x.rcx", tmp / "x.zip", passphrase)
    return (tmp / "x.zip").read_bytes()


def main_data(addon) -> Path:
    for attr in ("data", "data_dir", "dir", "root"):
        v = getattr(addon, attr, None)
        if v:
            return Path(v)
    raise AssertionError("no data folder on the test add-on")


def upload(addon, blob, UI):
    import secrets
    up = secrets.token_hex(8)
    req = urllib.request.Request(addon.ui + f"/api/import/chunk?upload={up}&offset=0", data=blob,
                                 headers={**UI, "Content-Type": "application/octet-stream"}, method="POST")
    urllib.request.urlopen(req, timeout=60).read()
    return up


def imp(addon, up, passphrase, UI):
    from urllib.parse import quote
    req = urllib.request.Request(addon.ui + f"/api/import?upload={up}&options=1", data=b"", method="POST",
                                 headers={**UI, "Content-Type": "application/octet-stream", "X-Rollcall-Passphrase": quote(passphrase)})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_device_passwords_are_split_out_and_put_back():
    """hosts.json in an export has no device passwords (1.132, review R1); sealed, they go back by device id. An import
    without them keeps the install's own for the same device."""
    entries = [{"id": "srv01", "name": "SRV01", "host": "192.168.1.20", "ilo_user": "admin", "ilo_pass": "made-up-pw",
                "snmp_community": "made-up-comm", "snmp_version": "3",
                "snmp_v3": {"user": "monitor", "auth": "SHA", "auth_pass": "made-up-a", "priv": "AES", "priv_pass": "made-up-p"}},
               {"id": "pc01", "name": "PC01", "host": "192.168.1.10"}]
    clean, found = main.split_host_secrets(entries)
    text = json.dumps(clean)
    assert "made-up" not in text and '"ilo_user": "admin"' in text and '"user": "monitor"' in text
    assert set(found) == {"srv01"} and found["srv01"]["snmp_v3"] == {"auth_pass": "made-up-a", "priv_pass": "made-up-p"}
    back = main.merge_host_secrets(json.loads(text), found)
    assert back == entries
    other = [dict(clean[0], ilo_pass="newer-pw"), clean[1]]               # only_missing: what the export has wins
    got = main.merge_host_secrets(other, found, only_missing=True)
    assert got[0]["ilo_pass"] == "newer-pw" and got[0]["snmp_community"] == "made-up-comm"
    blob = main.seal_blob({"options": {"smtp_password": "made-up-smtp"}, "files": {"update_key.pem": "UFJJVkFURQ==", "x.pem": "eA=="},
                           "hosts": found}, "correct horse battery")
    assert b"made-up" not in blob
    opened = main.open_blob(blob, "correct horse battery")
    assert opened["files"] == {"update_key.pem": b"PRIVATE"} and opened["options"] == {"smtp_password": "made-up-smtp"}
    with pytest.raises(ValueError, match="doesn't open"):
        main.open_blob(blob, "wrong passphrase!")
