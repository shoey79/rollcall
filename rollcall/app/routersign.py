"""Rollcall's key for router agents (1.133): signatures OpenWrt's own `usign` can check.

The router agent is a shell script with nothing but what OpenWrt has built in, so it can't check Rollcall's RSA
signatures the way the Windows and Linux agents do. OpenWrt has `usign` (Ed25519; opkg used it for package lists),
so Rollcall keeps a second key in usign's format just for routers. With it, a router agent can take an update, and an
answer saying Rollcall's HTTPS is off or has moved, only when Rollcall signed it. Where usign isn't there, the agent
does neither and works as before.

usign's formats (github.com/openwrt/usign): a public key is "untrusted comment: ..." then base64 of "Ed", an 8-byte
fingerprint and the 32-byte key; a signature is the same with the 64-byte Ed25519 signature of the file itself.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
from pathlib import Path


class RouterKey:
    def __init__(self, path: Path):
        self.path = Path(path)
        self._key = None
        self._fp = b""

    def _load(self):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        if self._key is not None:
            return self._key
        if self.path.exists():
            d = json.loads(self.path.read_text())
            self._key = Ed25519PrivateKey.from_private_bytes(base64.b64decode(d["key"]))
            self._fp = bytes.fromhex(d["fingerprint"])
            return self._key
        from cryptography.hazmat.primitives import serialization
        key = Ed25519PrivateKey.generate()
        raw = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        fp = secrets.token_bytes(8)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"key": base64.b64encode(raw).decode(), "fingerprint": fp.hex()}, f)
        os.replace(tmp, self.path)
        self._key, self._fp = key, fp
        return key

    def public(self) -> str:
        """The public key's base64 line, as usign writes it (built into the router agent)."""
        from cryptography.hazmat.primitives import serialization
        pub = self._load().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return base64.b64encode(b"Ed" + self._fp + pub).decode()

    def sign(self, data: bytes) -> str:
        """A usign signature file's contents for data."""
        sig = self._load().sign(data)
        return "untrusted comment: signed by Rollcall\n" + base64.b64encode(b"Ed" + self._fp + sig).decode() + "\n"


def verify(public_b64: str, data: bytes, sig_file: str) -> bool:
    """What `usign -V` does, for the tests."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        pub = base64.b64decode(public_b64)
        sig = base64.b64decode(sig_file.strip().splitlines()[-1])
        if pub[:2] != b"Ed" or sig[:2] != b"Ed" or pub[2:10] != sig[2:10]:
            return False
        Ed25519PublicKey.from_public_bytes(pub[10:42]).verify(sig[10:74], data)
        return True
    except (InvalidSignature, ValueError, IndexError):
        return False
