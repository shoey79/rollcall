"""The whole export locked with a passphrase (1.140, owner 22 Dec): only Rollcall opens it, a wrong passphrase or a
damaged, shortened or rearranged file is refused, and memory stays flat however large it is.

Run from the repository root:  python3 -m pytest tests/test_export_lock.py
"""
import io
import json
import sys
import tracemalloc
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "rollcall" / "app"))
pytest.importorskip("cryptography")
import exportcrypt as X  # noqa: E402

PW = "correct horse battery"
PAGE = (ROOT / "rollcall" / "app" / "web" / "index.html").read_text(encoding="utf-8")


def _zip(extra: int = 0) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
        z.writestr("manifest.json", json.dumps({"format": "rollcall-export", "hosts": 2}))
        z.writestr("hosts.json", json.dumps([{"name": "SRV01", "host": "10.0.1.5"}]))
        if extra:
            z.writestr("history.db", bytes(range(256)) * (extra // 256))
    return buf.getvalue()


def _open(blob: bytes, tmp: Path, pw: str = PW) -> bytes:
    (tmp / "in.rcx").write_bytes(blob)
    X.unlock_file(tmp / "in.rcx", tmp / "out.zip", pw)
    return (tmp / "out.zip").read_bytes()


@pytest.mark.parametrize("size", [0, 3 * X.PIECE + 1234])
def test_round_trip_and_nothing_readable(tmp_path, size):
    plain = _zip(size)
    locked = X.lock(plain, PW)
    assert X.is_locked(locked) and not X.is_locked(plain)
    assert b"SRV01" not in locked and b"10.0.1.5" not in locked and b"manifest.json" not in locked
    assert _open(locked, tmp_path) == plain
    assert X.lock(plain, PW) != locked                      # a new salt and nonce every time


def test_an_exact_number_of_pieces(tmp_path):
    plain = b"x" * (2 * X.PIECE)
    assert _open(X.lock(plain, PW), tmp_path) == plain


def test_wrong_or_missing_passphrase(tmp_path):
    locked = X.lock(_zip(2 * X.PIECE), PW)
    with pytest.raises(X.LockedError, match="doesn't open"):
        _open(locked, tmp_path, "the wrong one!!")
    assert not (tmp_path / "out.zip").exists()
    with pytest.raises(X.LockedError, match="enter its passphrase"):
        _open(locked, tmp_path, "")


def test_damage_is_refused(tmp_path):
    locked = bytearray(X.lock(_zip(3 * X.PIECE), PW))
    P = X.PIECE + X.TAG
    cases = {
        "a changed byte": locked[:X.HEADER + P + 10] + bytes([locked[X.HEADER + P + 10] ^ 1]) + locked[X.HEADER + P + 11:],
        "cut short at a piece": locked[:X.HEADER + 2 * P],
        "cut short in a piece": locked[:-100],
        "pieces swapped": locked[:X.HEADER] + locked[X.HEADER + P:X.HEADER + 2 * P] + locked[X.HEADER:X.HEADER + P] + locked[X.HEADER + 2 * P:],
        "a piece repeated": locked[:X.HEADER + P] + locked[X.HEADER:X.HEADER + P] + locked[X.HEADER + P:],
        "the header changed": locked[:len(X.MAGIC)] + bytes([locked[len(X.MAGIC)] ^ 1]) + locked[len(X.MAGIC) + 1:],
        "only the header": locked[:X.HEADER],
    }
    for why, blob in cases.items():
        with pytest.raises(X.LockedError):
            _open(bytes(blob), tmp_path)
        assert not (tmp_path / "out.zip").exists(), why
    # one piece only, cut to its first piece of a longer export: damaged, not "wrong passphrase"
    with pytest.raises(X.LockedError, match="damaged"):
        _open(bytes(locked[:X.HEADER + P]), tmp_path)


def test_memory_stays_flat_on_import(tmp_path):
    big = b"\0" * (40 * X.PIECE)
    (tmp_path / "big.rcx").write_bytes(X.lock(big, PW))
    tracemalloc.start()
    X.unlock_file(tmp_path / "big.rcx", tmp_path / "big.zip", PW)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert (tmp_path / "big.zip").stat().st_size == len(big)
    assert peak < 8 * X.PIECE, peak                         # a few pieces, not the 40 MB file


def test_the_space_limit(tmp_path):
    (tmp_path / "in.rcx").write_bytes(X.lock(b"x" * (3 * X.PIECE), PW))
    with pytest.raises(X.LockedError, match="too large"):
        X.unlock_file(tmp_path / "in.rcx", tmp_path / "out.zip", PW, limit=X.PIECE)
    assert not (tmp_path / "out.zip").exists()


def test_the_window_says_so():
    assert "Lock the whole export with a passphrase" in PAGE and "without it the export can't be opened at all" in PAGE
    assert 'accept=".zip,.rcx,application/zip"' in PAGE and "Passphrase, if the export is locked" in PAGE
