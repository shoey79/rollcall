"""Old protocols and weak cipher suites a TLS service still accepts (owner's request, 8 Dec).

Python's own TLS (OpenSSL 3) can't even offer RC4, EXPORT or SSL 3 any more, so this writes its own ClientHello: one
offering only the suites of one weak kind (or one old protocol version), and reads the server's answer. A ServerHello
means it accepts it (and says which suite); an alert or a closed connection means it doesn't. No handshake is ever
finished and nothing is sent after the hello. Each kind is one short connection; the result is kept for a day per
address and port, so a service is asked about it once a day, not at every check.
"""
from __future__ import annotations

import asyncio
import os
import struct
import time

# Suites by kind: (id, name). Only what's weak in itself: CBC with SHA-1 on its own isn't flagged.
WEAK = {
    "RC4": [(0x0005, "TLS_RSA_WITH_RC4_128_SHA"), (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
            (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA")],
    "3DES": [(0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"), (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
             (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"), (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA")],
    "DES": [(0x0009, "TLS_RSA_WITH_DES_CBC_SHA"), (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA")],
    "NULL (no encryption)": [(0x0001, "TLS_RSA_WITH_NULL_MD5"), (0x0002, "TLS_RSA_WITH_NULL_SHA"), (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
                             (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"), (0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA")],
    "EXPORT": [(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"), (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"),
               (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"), (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA")],
    "anonymous (no authentication)": [(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"), (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
                                      (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"), (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
                                      (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"), (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA")],
}
# For the protocol tests: what an old server would pick from
COMMON = [0xC02F, 0xC030, 0xC02B, 0xC02C, 0x009E, 0x009C, 0x009D, 0xC013, 0xC014, 0xC009, 0xC00A, 0x002F, 0x0035,
          0x0033, 0x0039, 0x000A, 0x0005, 0x0004]
OLD = [("SSL 3", 0x0300), ("TLS 1.0", 0x0301), ("TLS 1.1", 0x0302)]
NAMES = {i: n for kind in WEAK.values() for i, n in kind}
KEEP = 86400
_cache: dict = {}


def hello(version: int, suites: list[int], server_name: str | None) -> bytes:
    """A ClientHello record offering `suites` at `version`."""
    ext = b""
    if version >= 0x0301:
        if server_name:
            n = server_name.encode("idna")
            sni = struct.pack(">BH", 0, len(n)) + n
            ext += struct.pack(">HH", 0x0000, len(sni) + 2) + struct.pack(">H", len(sni)) + sni
        groups = struct.pack(">HHHH", 0x001D, 0x0017, 0x0018, 0x0019)
        ext += struct.pack(">HHH", 0x000A, len(groups) + 2, len(groups)) + groups
        ext += struct.pack(">HHB", 0x000B, 2, 1) + b"\x00"
        sigs = struct.pack(">" + "H" * 8, 0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0804, 0x0805, 0x0201)
        ext += struct.pack(">HHH", 0x000D, len(sigs) + 2, len(sigs)) + sigs
        ext += struct.pack(">HHB", 0xFF01, 1, 0)
    cs = b"".join(struct.pack(">H", s) for s in suites)
    body = (struct.pack(">H", version) + os.urandom(32) + b"\x00" + struct.pack(">H", len(cs)) + cs + b"\x01\x00"
            + (struct.pack(">H", len(ext)) + ext if ext else b""))
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16" + struct.pack(">HH", min(version, 0x0301), len(hs)) + hs


def server_hello(data: bytes) -> tuple[int, int] | None:
    """(version, suite) from a ServerHello, or None (an alert, or anything else)."""
    if len(data) < 5 + 4 + 2 + 32 + 1 or data[0] != 0x16 or data[5] != 0x02:
        return None
    p = 5 + 4
    ver = struct.unpack(">H", data[p:p + 2])[0]
    p += 2 + 32
    p += 1 + data[p]
    if len(data) < p + 2:
        return None
    return ver, struct.unpack(">H", data[p:p + 2])[0]


async def _ask(opener, version: int, suites: list[int], server_name: str | None, timeout: float) -> tuple[int, int] | None:
    if getattr(opener, "exchange", None):   # through a relay (1.121): the hello sent from there, its answer back
        data = await opener.exchange(hello(version, suites, server_name), timeout)
        return None if not data or data[0] == 0x15 else server_hello(data)
    reader, writer = await opener()
    try:
        writer.write(hello(version, suites, server_name))
        await writer.drain()
        data = b""
        end = time.monotonic() + timeout
        while len(data) < 5 or len(data) < 5 + struct.unpack(">H", data[3:5])[0]:
            left = end - time.monotonic()
            if left <= 0:
                break
            chunk = await asyncio.wait_for(reader.read(4096), left)
            if not chunk:
                break
            data += chunk
            if len(data) >= 5 and data[0] == 0x15:   # an alert: refused
                return None
        return server_hello(data)
    finally:
        writer.close()


async def scan(opener, server_name: str | None = None, timeout: float = 5.0) -> dict:
    """What the service accepts that it shouldn't: {"protocols": ["TLS 1.0"...], "weak": [{"kind", "suite"}]}.
    opener: an async function giving a fresh (reader, writer) at the point where TLS would start."""
    out = {"protocols": [], "weak": []}
    for name, v in OLD:
        try:
            got = await _ask(opener, v, COMMON, server_name if v > 0x0300 else None, timeout)
        except (OSError, asyncio.TimeoutError, ConnectionError):
            got = None
        if got and got[0] == v:
            out["protocols"].append(name)
    for kind, suites in WEAK.items():
        try:
            got = await _ask(opener, 0x0303, [i for i, _ in suites], server_name, timeout)
        except (OSError, asyncio.TimeoutError, ConnectionError):
            got = None
        if got and got[1] in NAMES:
            out["weak"].append({"kind": kind, "suite": NAMES[got[1]]})
    return out


async def cached(key, opener, server_name: str | None, timeout: float = 5.0, fresh_after: float = 0) -> dict:
    """The day's answer for a service; asked again when it's older than fresh_after (Check now pressed: 1.123)."""
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < KEEP and hit[0] >= fresh_after:
        return hit[1]
    res = await scan(opener, server_name, timeout)
    _cache[key] = (time.time(), res)
    return res


def summary(res: dict) -> str:
    """"accepts TLS 1.0 and 3DES (TLS_RSA_WITH_3DES_EDE_CBC_SHA)", or "" when nothing weak."""
    bits = list(res.get("protocols") or []) + [f"{w['kind']} ({w['suite']})" for w in res.get("weak") or []]
    if not bits:
        return ""
    return "still accepts " + (", ".join(bits[:-1]) + " and " + bits[-1] if len(bits) > 1 else bits[0])
