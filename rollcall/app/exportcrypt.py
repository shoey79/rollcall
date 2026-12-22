"""The whole export locked with a passphrase (1.140, owner 22 Dec; security review of 1.140: "backup as a whole is
not encrypted"). Only Rollcall opens it: there's no outside tool, by design.

The file:
    MAGIC (21 bytes) | salt (16) | nonce prefix (7) | pieces...

The key is made from the passphrase with scrypt (n=2**15, r=8, p=1), as the sealed secrets are. The export (a zip) is
cut into 1 MB pieces, each encrypted with AES-256-GCM under the nonce  prefix | piece number (4 bytes) | last (1 byte),
with the header as additional data. So a piece can't be swapped, repeated or dropped, and a file cut short at a piece
boundary is refused because its last piece isn't marked last. A wrong passphrase fails on the first piece.
"""
import os
import secrets
from pathlib import Path

MAGIC = b"ROLLCALL-EXPORT-ENC1\n"
PIECE = 1024 * 1024
TAG = 16
HEADER = len(MAGIC) + 16 + 7


class LockedError(ValueError):
    """A locked export and no passphrase, the wrong passphrase, or damage."""


def is_locked(path_or_bytes) -> bool:
    if isinstance(path_or_bytes, (bytes, bytearray)):
        return bytes(path_or_bytes[:len(MAGIC)]) == MAGIC
    try:
        with open(path_or_bytes, "rb") as f:
            return f.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _key(passphrase: str, salt: bytes) -> bytes:
    from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    return Scrypt(salt=salt, length=32, n=2 ** 15, r=8, p=1).derive(passphrase.encode("utf-8"))


def _nonce(prefix: bytes, n: int, last: bool) -> bytes:
    if n >= 2 ** 32:
        raise LockedError("The export is too large to lock")
    return prefix + n.to_bytes(4, "big") + (b"\x01" if last else b"\x00")


def lock(data: bytes, passphrase: str) -> bytes:
    """The export, locked with the passphrase."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, prefix = secrets.token_bytes(16), secrets.token_bytes(7)
    header = MAGIC + salt + prefix
    aes = AESGCM(_key(passphrase, salt))
    out = [header]
    count = max(1, -(-len(data) // PIECE))
    for i in range(count):
        out.append(aes.encrypt(_nonce(prefix, i, i == count - 1), data[i * PIECE:(i + 1) * PIECE], header))
    return b"".join(out)


def unlock_file(src: Path, dest: Path, passphrase: str, limit: int | None = None) -> int:
    """Unlock src into dest a piece at a time (memory stays flat whatever the size). Returns the bytes written.
    Raises LockedError for no or the wrong passphrase, or a damaged or shortened file; dest is then removed."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if not passphrase:
        raise LockedError("This export is locked: enter its passphrase to import it")
    written = 0
    try:
        with open(src, "rb") as f, open(dest, "wb") as out:
            header = f.read(HEADER)
            if len(header) != HEADER or not header.startswith(MAGIC):
                raise LockedError("That isn't a locked export from this add-on")
            salt, prefix = header[len(MAGIC):len(MAGIC) + 16], header[len(MAGIC) + 16:]
            aes = AESGCM(_key(passphrase, salt))
            n, piece = 0, f.read(PIECE + TAG)
            if not piece:
                raise LockedError("The export is damaged or incomplete")
            while piece:
                ahead = f.read(PIECE + TAG)
                last = not ahead
                try:
                    plain = aes.decrypt(_nonce(prefix, n, last), piece, header)
                except InvalidTag:
                    if n == 0:   # the passphrase, or the file cut short / added to? The other "last" mark tells
                        try:
                            aes.decrypt(_nonce(prefix, 0, not last), piece, header)
                        except InvalidTag:
                            raise LockedError("That passphrase doesn't open this export") from None
                    raise LockedError("The export is damaged or incomplete") from None
                written += len(plain)
                if limit is not None and written > limit:
                    raise LockedError("The export is too large for the space left on Home Assistant's disk")
                out.write(plain)
                n, piece = n + 1, ahead
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
    return written
