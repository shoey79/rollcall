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
        assert "secrets.json" not in z.namelist() and b"wf-made-up-key" not in z.read("options.json")
        for n in ("software/abc123.json", "secrets/abc123.json", "messages.json", "firetv_adbkey", "agent_tls.json"):
            assert n in z.namelist(), n
        # A short passphrase is refused; a good one seals them
        assert call(a.ui + "/api/export", {"passphrase": "short"}, UI)[0] == 400
        req = urllib.request.Request(a.ui + "/api/export", data=json.dumps({"passphrase": "correct horse battery"}).encode(),
                                     headers={**UI, "Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=60) as r:
            sealed = r.read()
        assert "secrets.json" in zipfile.ZipFile(io.BytesIO(sealed)).namelist() and b"wf-made-up-key" not in sealed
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
