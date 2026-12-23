"""A small SNMP client (v1, v2c, and v3 with authentication and privacy; GET, and GETBULK or GETNEXT
walks over UDP), plus the readers Rollcall uses for switches, PoE, Buffalo TeraStation NAS units and UPSs."""
from __future__ import annotations

import asyncio
import re
import secrets
import time

import ilo as ilolib  # an iDRAC's sensors are judged as an iLO's are
import netvendor  # Cisco and Juniper readers (they use this module's SnmpError)

# --------------------------------------------------------------------------
# BER encoding
# --------------------------------------------------------------------------
END = object()  # noSuchObject / noSuchInstance / endOfMibView


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def _int(v: int) -> bytes:
    return _tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def _oid(oid: str) -> bytes:
    parts = [int(x) for x in oid.strip(".").split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(chunk)
    return _tlv(0x06, bytes(body))


def _request(community: str, pdu_tag: int, req_id: int, oids: list[str], a: int = 0, b: int = 0, version: int = 2) -> bytes:
    binds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(pdu_tag, _int(req_id) + _int(a) + _int(b) + _tlv(0x30, binds))
    return _tlv(0x30, _int(0 if version == 1 else 1) + _tlv(0x04, community.encode()) + pdu)


def _read(buf: bytes, i: int) -> tuple[int, bytes, int]:
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def _dec_oid(b: bytes) -> str:
    out = [b[0] // 40, b[0] % 40]
    v = 0
    for c in b[1:]:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            out.append(v)
            v = 0
    return ".".join(map(str, out))


def _value(tag: int, body: bytes):
    if tag == 0x02:
        return int.from_bytes(body, "big", signed=True) if body else 0
    if tag in (0x41, 0x42, 0x43, 0x46):  # Counter32, Gauge32, TimeTicks, Counter64
        return int.from_bytes(body, "big") if body else 0
    if tag == 0x04:
        try:
            return body.decode("utf-8")
        except UnicodeDecodeError:
            return body.hex(":")
    if tag == 0x06:
        return _dec_oid(body)
    if tag == 0x40:
        return ".".join(str(x) for x in body)
    if tag in (0x80, 0x81, 0x82):
        return END
    if tag == 0x05:
        return None
    return body.hex()


# --------------------------------------------------------------------------
# SNMP v3 security (USM: RFC 3414, AES RFC 3826, SHA-2 RFC 7860)
# --------------------------------------------------------------------------
import hashlib  # noqa: E402
import hmac  # noqa: E402

AUTH = {  # name: (hash, digest bytes sent)
    "MD5": ("md5", 12), "SHA": ("sha1", 12), "SHA-224": ("sha224", 16),
    "SHA-256": ("sha256", 24), "SHA-384": ("sha384", 32), "SHA-512": ("sha512", 48)}
PRIV = {"DES": 16, "AES-128": 16, "AES-192": 24, "AES-256": 32}  # localized key bytes needed
_USM_REPORTS = {
    "1.3.6.1.6.3.15.1.1.1.0": "the device doesn't allow this security level for that user",
    "1.3.6.1.6.3.15.1.1.3.0": "unknown SNMP v3 user name",
    "1.3.6.1.6.3.15.1.1.5.0": "wrong authentication password or protocol",
    "1.3.6.1.6.3.15.1.1.6.0": "wrong privacy password or protocol",
}
_NOT_IN_TIME = "1.3.6.1.6.3.15.1.1.2.0"
_UNKNOWN_ENGINE = "1.3.6.1.6.3.15.1.1.4.0"


def _password_key(password: str, hname: str) -> bytes:
    """RFC 3414 A.2: the password repeated to 1 MB, hashed."""
    pw = password.encode()
    return hashlib.new(hname, (pw * (1048576 // len(pw) + 1))[:1048576]).digest()


def _localize(key: bytes, engine: bytes, hname: str) -> bytes:
    return hashlib.new(hname, key + engine + key).digest()


def _priv_key(password: str, hname: str, engine: bytes, need: int) -> bytes:
    k = _localize(_password_key(password, hname), engine, hname)
    while len(k) < need:  # AES-192/256 with a short hash: extend as Net-SNMP does (Blumenthal)
        k += hashlib.new(hname, k).digest()
    return k[:need]


def _cipher(priv: str, key: bytes, iv: bytes):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    if priv == "DES":
        try:
            from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
        except ImportError:  # cryptography < 43
            TripleDES = algorithms.TripleDES  # noqa: N806
        k = key[:8]
        return Cipher(TripleDES(k + k + k), modes.CBC(iv))  # 3DES with K1=K2=K3 is single DES
    try:
        from cryptography.hazmat.decrepit.ciphers.modes import CFB
    except ImportError:  # cryptography < 47
        CFB = modes.CFB  # noqa: N806
    return Cipher(algorithms.AES(key), CFB(iv))


class V3:
    """User settings for SNMP v3."""

    def __init__(self, user: str, auth: str | None = None, auth_pass: str = "", priv: str | None = None,
                 priv_pass: str = "", context: str = ""):
        if auth and auth not in AUTH:
            raise ValueError(f"unknown authentication protocol {auth}")
        if priv and priv not in PRIV:
            raise ValueError(f"unknown privacy protocol {priv}")
        if priv and not auth:
            raise ValueError("privacy needs authentication too")
        self.user, self.auth, self.auth_pass, self.priv, self.priv_pass, self.context = \
            user, auth, auth_pass, priv, priv_pass, context
        self._keys: dict[bytes, tuple[bytes, bytes]] = {}

    def keys(self, engine: bytes) -> tuple[bytes, bytes]:
        if engine not in self._keys:
            hname = AUTH[self.auth][0] if self.auth else "sha1"
            ak = _localize(_password_key(self.auth_pass, hname), engine, hname) if self.auth else b""
            pk = _priv_key(self.priv_pass, hname, engine, PRIV[self.priv]) if self.priv else b""
            self._keys[engine] = (ak, pk)
        return self._keys[engine]


# --------------------------------------------------------------------------
# Transport
# --------------------------------------------------------------------------
_ERRSTAT = {6: "the device refused access (noAccess)",
            16: "the device doesn't allow this user or community at this security level (authorizationError)"}


class SnmpError(Exception):
    def __init__(self, msg: str, status: int | None = None, index: int = 0):
        super().__init__(msg)
        self.status = status  # SNMP error-status from the device; None for no reply; -1 for a security problem
        self.index = index    # which OID in the request it's about (1-based; 0 = the whole request)


class _Proto(asyncio.DatagramProtocol):
    def __init__(self):
        self.waiting: dict[int, asyncio.Future] = {}
        self.key = None  # datagram -> id it answers

    def datagram_received(self, data, addr):
        try:
            k = self.key(data)
        except Exception:  # noqa: BLE001 - ignore anything malformed
            return
        fut = self.waiting.pop(k, None)
        if fut and not fut.done():
            fut.set_result(data)

    def error_received(self, exc):
        for fut in self.waiting.values():
            if not fut.done():
                fut.set_exception(exc)
        self.waiting.clear()


def _err_index(pdu: bytes) -> int:
    j = 0
    _, _rid, j = _read(pdu, j)
    _, _err, j = _read(pdu, j)
    _, idx, _ = _read(pdu, j)
    return int.from_bytes(idx, "big") if idx else 0


def _binds(pdu: bytes) -> tuple[int, int, list[tuple[str, object]]]:
    j = 0
    _, rid, j = _read(pdu, j)
    _, err, j = _read(pdu, j)
    _, _idx, j = _read(pdu, j)
    _, bl, _ = _read(pdu, j)
    out, k = [], 0
    while k < len(bl):
        _, vb, k = _read(bl, k)
        _, ob, m = _read(vb, 0)
        vt, vv, _ = _read(vb, m)
        out.append((_dec_oid(ob), _value(vt, vv)))
    return int.from_bytes(rid, "big", signed=True), int.from_bytes(err, "big"), out


def _v3_header(data: bytes) -> dict:
    _, msg, _ = _read(data, 0)
    i = 0
    _, ver, i = _read(msg, i)
    if int.from_bytes(ver, "big") != 3:
        raise ValueError("not v3")
    _, glob, i = _read(msg, i)
    g = 0
    _, mid, g = _read(glob, g)
    _, _max, g = _read(glob, g)
    _, flags, g = _read(glob, g)
    _, sp, i = _read(msg, i)
    _, sec, _ = _read(sp, 0)
    q = 0
    _, eng, q = _read(sec, q)
    _, boots, q = _read(sec, q)
    _, etime, q = _read(sec, q)
    _, user, q = _read(sec, q)
    _, authp, q = _read(sec, q)
    _, privp, q = _read(sec, q)
    dtag, dbody, _ = _read(msg, i)
    return {"id": int.from_bytes(mid, "big"), "flags": flags[0] if flags else 0, "engine": eng,
            "boots": int.from_bytes(boots, "big") if boots else 0, "time": int.from_bytes(etime, "big") if etime else 0,
            "user": user, "authp": authp, "privp": privp, "dtag": dtag, "data": dbody}


class Session:
    """One device. Use as `async with Session(ip, community) as s:`, or pass v3=V3(...) for SNMP v3."""

    def __init__(self, host: str, community: str = "", timeout: float = 2.0, retries: int = 1, port: int = 161,
                 per: int = 25, v3: V3 | None = None, version: int = 2, relay=None):
        self.host, self.community, self.timeout, self.retries, self.port = host, community, timeout, retries, port
        self.version = 3 if v3 else (1 if version == 1 else 2)  # v1: old kit (e.g. APC AP9617 cards) ignores v2c
        self.requests = 0
        self.timeouts = 0
        self.per = per  # rows asked for at a time; lowered if the device can't keep up
        self.v3 = v3
        self.engine, self.boots, self.etime, self.etime_at = b"", 0, 0, 0.0
        self._salt = secrets.randbits(64)
        # Checked from a relay (main.py): each request goes to the relay, which sends it on its network and passes back
        # the reply. relay(packet, timeout) -> the reply, or None. Everything else here (v3 included) is unchanged.
        self.relay = relay

    async def __aenter__(self):
        if self.relay:
            self.transport, self.proto = None, _Proto()
        else:
            loop = asyncio.get_running_loop()
            self.transport, self.proto = await loop.create_datagram_endpoint(_Proto, remote_addr=(self.host, self.port))
        self.proto.key = (lambda d: _v3_header(d)["id"]) if self.v3 else self._v2_key
        return self

    @staticmethod
    def _v2_key(data: bytes) -> int:
        _, msg, _ = _read(data, 0)
        i = 0
        _, _ver, i = _read(msg, i)
        _, _comm, i = _read(msg, i)
        _, pdu, _ = _read(msg, i)
        return _binds(pdu)[0]

    async def __aexit__(self, *exc):
        if self.transport:
            self.transport.close()

    async def _send(self, key: int, packet: bytes, timeout: float) -> bytes | None:
        if self.relay:
            self.requests += 1
            data = await self.relay(packet, timeout)
            try:
                ok = data is not None and self.proto.key(data) == key  # a late answer to an earlier request: not this one
            except Exception:  # noqa: BLE001
                ok = False
            if not ok:
                self.timeouts += 1
                return None
            return data
        fut = asyncio.get_running_loop().create_future()
        self.proto.waiting[key] = fut
        self.transport.sendto(packet)
        self.requests += 1
        try:
            return await asyncio.wait_for(fut, timeout)
        except asyncio.TimeoutError:
            self.proto.waiting.pop(key, None)
            self.timeouts += 1
            return None
        except OSError as e:  # e.g. port unreachable
            self.proto.waiting.pop(key, None)
            raise SnmpError(f"no SNMP reply ({e.strerror or e})") from None

    async def _ask(self, tag: int, oids: list[str], a: int = 0, b: int = 0, timeout: float | None = None):
        if self.v3:
            return await self._ask_v3(tag, oids, a, b, timeout)
        for _attempt in range(self.retries + 1):
            rid = secrets.randbelow(2 ** 31 - 1) + 1
            data = await self._send(rid, _request(self.community, tag, rid, oids, a, b, self.version), timeout or self.timeout)
            if data is None:
                continue
            _, msg, _ = _read(data, 0)
            i = 0
            _, _ver, i = _read(msg, i)
            _, _comm, i = _read(msg, i)
            _, pdu, _ = _read(msg, i)
            _, err, binds = _binds(pdu)
            if err:
                raise SnmpError(_ERRSTAT.get(err, f"device returned SNMP error {err}"), err, _err_index(pdu))
            return binds
        raise SnmpError("no SNMP reply (check SNMP is on, the community name is right, the device allows this address"
                        + (", and that it speaks SNMP v2c: older kit may only answer v1)" if self.version == 2 else ")"))

    # ---- v3 ----
    def _v3_packet(self, msg_id: int, flags: int, scoped: bytes, user: bytes) -> bytes:
        v = self.v3
        authp = privp = b""
        data = _tlv(0x30, scoped)
        if flags & 2:  # privacy
            ak, pk = v.keys(self.engine)
            self._salt = (self._salt + 1) & (2 ** 64 - 1)
            if v.priv == "DES":
                privp = self.boots.to_bytes(4, "big") + (self._salt & 0xFFFFFFFF).to_bytes(4, "big")
                iv = bytes(x ^ y for x, y in zip(pk[8:16], privp))
                plain = data + b"\x00" * (-len(data) % 8)
            else:
                privp = self._salt.to_bytes(8, "big")
                iv = self.boots.to_bytes(4, "big") + self._engine_time().to_bytes(4, "big") + privp
                plain = data
            enc = _cipher(v.priv, pk, iv).encryptor()
            data = _tlv(0x04, enc.update(plain) + enc.finalize())
        if flags & 1:
            authp = b"\x00" * AUTH[v.auth][1]
        sec = _tlv(0x30, _tlv(0x04, self.engine) + _int(self.boots) + _int(self._engine_time() if self.engine else 0)
                   + _tlv(0x04, user) + _tlv(0x04, authp) + _tlv(0x04, privp))
        glob = _tlv(0x30, _int(msg_id) + _int(65507) + _tlv(0x04, bytes([flags])) + _int(3))
        packet = _tlv(0x30, _int(3) + glob + _tlv(0x04, sec) + data)
        if flags & 1:
            ak, _ = v.keys(self.engine)
            hname, n = AUTH[v.auth]
            digest = hmac.new(ak, packet, hname).digest()[:n]
            at = packet.index(_tlv(0x04, authp)) + 2
            packet = packet[:at] + digest + packet[at + n:]
        return packet

    def _engine_time(self) -> int:
        return int(self.etime + (time.monotonic() - self.etime_at))

    def _flags(self) -> int:
        return (1 if self.v3.auth else 0) | (2 if self.v3.priv else 0) | 4  # 4 = reportable

    async def _discover(self, timeout: float) -> None:
        """Learn the device's engine ID, boots and time (RFC 3414 4)."""
        for _attempt in range(self.retries + 1):
            mid = secrets.randbelow(2 ** 31 - 1) + 1
            scoped = _tlv(0x04, b"") + _tlv(0x04, b"") + _tlv(0xA0, _int(mid) + _int(0) + _int(0) + _tlv(0x30, b""))
            data = await self._send(mid, self._v3_packet(mid, 4, scoped, b""), timeout)
            if data is None:
                continue
            h = _v3_header(data)
            self.engine, self.boots, self.etime, self.etime_at = h["engine"], h["boots"], h["time"], time.monotonic()
            if not self.engine:
                raise SnmpError("the device didn't send its SNMP engine ID", -1)
            return
        raise SnmpError("no SNMP v3 reply (check SNMP v3 is on for this device)")

    def _open(self, h: dict, raw: bytes) -> bytes:
        """Check a reply's signature and decrypt it; returns the scoped PDU's contents."""
        v = self.v3
        if h["flags"] & 1:
            if not v.auth:
                raise SnmpError("the device's reply was signed, but no authentication protocol is set", -1)
            ak, _ = v.keys(self.engine)
            hname, n = AUTH[v.auth]
            if len(h["authp"]) != n:
                raise SnmpError("the device's reply wasn't signed as expected", -1)
            at = raw.find(h["authp"])
            zeroed = raw[:at] + b"\x00" * n + raw[at + n:]
            if not hmac.compare_digest(hmac.new(ak, zeroed, hname).digest()[:n], h["authp"]):
                raise SnmpError("the device's reply failed its signature check (wrong authentication password?)", -1)
        if h["flags"] & 2:
            if not v.priv:
                raise SnmpError("the device's reply was encrypted, but no privacy protocol is set", -1)
            _, pk = v.keys(self.engine)
            if v.priv == "DES":
                iv = bytes(x ^ y for x, y in zip(pk[8:16], h["privp"]))
            else:
                iv = h["boots"].to_bytes(4, "big") + h["time"].to_bytes(4, "big") + h["privp"]
            dec = _cipher(v.priv, pk, iv).decryptor()
            plain = dec.update(h["data"]) + dec.finalize()
            try:
                _, scoped, _ = _read(plain, 0)
            except IndexError:
                raise SnmpError("couldn't decrypt the reply (wrong privacy password or protocol)", -1) from None
            return scoped
        return h["data"]

    async def _ask_v3(self, tag: int, oids: list[str], a: int, b: int, timeout: float | None):
        timeout = timeout or self.timeout
        if not self.engine:
            await self._discover(timeout)
        user = self.v3.user.encode()
        for attempt in range(self.retries + 2):
            mid = secrets.randbelow(2 ** 31 - 1) + 1
            binds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
            pdu = _tlv(tag, _int(mid) + _int(a) + _int(b) + _tlv(0x30, binds))
            scoped = _tlv(0x04, self.engine) + _tlv(0x04, self.v3.context.encode()) + pdu
            data = await self._send(mid, self._v3_packet(mid, self._flags(), scoped, user), timeout)
            if data is None:
                continue
            h = _v3_header(data)
            body = self._open(h, data)
            i = 0
            _, _ceng, i = _read(body, i)
            _, _cname, i = _read(body, i)
            ptag, pbody, _ = _read(body, i)
            _, err, vbinds = _binds(pbody)
            if ptag == 0xA8:  # Report: a USM problem
                oid = vbinds[0][0] if vbinds else ""
                if oid in (_NOT_IN_TIME, _UNKNOWN_ENGINE) and attempt == 0:
                    self.engine, self.boots, self.etime, self.etime_at = h["engine"], h["boots"], h["time"], time.monotonic()
                    continue
                raise SnmpError(_USM_REPORTS.get(oid, f"the device refused the request ({oid})"), -1)
            if self.v3.auth and not h["flags"] & 1:
                raise SnmpError("the device's reply wasn't signed", -1)
            if err:
                raise SnmpError(_ERRSTAT.get(err, f"device returned SNMP error {err}"), err)
            return vbinds
        raise SnmpError("no SNMP v3 reply (check the privacy password and protocol: devices ignore requests they can't decrypt)")

    async def get(self, oids: list[str], timeout: float | None = None) -> dict[str, object]:
        if self.version != 1:
            return {o: v for o, v in await self._ask(0xA0, oids, timeout=timeout) if v is not END}
        # SNMP v1 has no "no such object" value: the device rejects the whole request and says which
        # OID it didn't have (noSuchName), so drop that one and ask again.
        oids = list(oids)
        while oids:
            try:
                return {o: v for o, v in await self._ask(0xA0, oids, timeout=timeout) if v is not END}
            except SnmpError as err:
                if err.status != 2:
                    raise
                if not 1 <= err.index <= len(oids):
                    return {}
                oids.pop(err.index - 1)
        return {}

    async def walk(self, root: str, limit: int = 3000, timeout: float | None = None, per: int | None = None) -> dict[str, object]:
        """Every value under root, keyed by the OID suffix after root (e.g. '3.1.2').
        Small switches often can't answer large GETBULK requests in time (or say tooBig):
        if that happens, ask for fewer rows at a time and carry on."""
        root = root.strip(".")
        out, cur = {}, root
        if self.version == 1:  # no GETBULK in v1: one GETNEXT per value; noSuchName marks the end
            while len(out) < limit:
                try:
                    binds = await self._ask(0xA1, [cur], timeout=timeout)
                except SnmpError as err:
                    if err.status == 2:
                        break
                    raise
                if not binds or binds[0][1] is END or binds[0][0] == cur or not binds[0][0].startswith(root + "."):
                    break
                cur = binds[0][0]
                out[cur[len(root) + 1:]] = binds[0][1]
            return out
        while len(out) < limit:
            n = min(per or self.per, self.per)
            try:
                binds = await self._ask(0xA5, [cur], 0, n, timeout)
            except SnmpError as err:
                if n > 1 and err.status in (None, 1, 5):  # no reply, tooBig, genErr
                    self.per = max(1, n // 3)
                    continue
                raise
            if not binds:
                break
            done = False
            for oid, val in binds:
                if val is END or not oid.startswith(root + "."):
                    done = True
                    break
                out[oid[len(root) + 1:]] = val
                cur = oid
            if done:
                break
        return out


def _cols(walked: dict[str, object]) -> dict[str, dict[str, object]]:
    """{'col.index': v} -> {index: {col: v}}"""
    rows: dict[str, dict[str, object]] = {}
    for k, v in walked.items():
        col, _, idx = k.partition(".")
        rows.setdefault(idx, {})[col] = v
    return rows


# --------------------------------------------------------------------------
# What Rollcall reads
# --------------------------------------------------------------------------
SYS = "1.3.6.1.2.1.1"
def _mac_text(v) -> str:
    """ifPhysAddress as aa:bb:cc:dd:ee:ff. Octet strings arrive decoded as text when they happen to be valid UTF-8,
    otherwise as hex with colons; either way six bytes."""
    if not isinstance(v, str) or not v:
        return ""
    if re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", v):
        return v
    b = v.encode("utf-8")
    return b.hex(":") if len(b) == 6 else ""


IF_TYPES_PHYSICAL = {6, 62, 69, 117}           # ethernetCsmacd, fastEther, fastEtherFX, gigabitEthernet
PSE_DETECT = {1: "disabled", 2: "searching", 3: "delivering power", 4: "fault", 5: "test", 6: "other fault"}
PSE_MAIN = {1: "on", 2: "off", 3: "faulty"}
PRIORITY = {1: "critical", 2: "high", 3: "low"}
BUFFALO = "1.3.6.1.4.1.5227.27.1"
NAS_DISK = {-1: "not supported", 1: "normal", 2: "OK, in array 1", 3: "OK, in array 2", 4: "hot spare", 5: "degraded",
            6: "removed", 7: "hot spare removed", 8: "degraded, removed", 9: "removed", 10: "OK, in array 3",
            11: "OK, in array 4", 12: "media cartridge", 13: "OK, in array 5", 14: "OK, in array 6"}
NAS_DISK_BAD = {5, 6, 8, 9}
NAS_RAID = {-1: "not supported", 1: "off", 2: "RAID 0", 3: "RAID 1", 4: "RAID 5", 5: "RAID 6", 6: "RAID 10",
            7: "RAID 50", 8: "RAID 51", 9: "RAID 60", 10: "RAID 61"}


# UPSs: APC's PowerNet-MIB (Network Management Cards), or the standard UPS-MIB (RFC 1628) that
# Eaton, CyberPower, Riello and most others' network cards also answer.
APC = "1.3.6.1.4.1.318.1.1.1"
APC_OUTPUT = {1: "unknown", 2: "on mains", 3: "on battery", 4: "on mains, boosting low voltage", 5: "sleeping (timed)",
              6: "bypassed (by software)", 7: "off", 8: "rebooting", 9: "bypassed (by switch)", 10: "bypassed: hardware failure",
              11: "sleeping until power returns", 12: "on mains, trimming high voltage", 13: "eco mode", 14: "hot standby",
              15: "on battery (test)", 16: "emergency static bypass", 17: "static bypass standby", 18: "power-saving mode",
              19: "spot mode", 20: "eConversion", 21: "charger spot mode", 22: "inverter spot mode", 23: "active load",
              24: "battery discharge spot mode", 25: "inverter standby", 26: "charger only", 27: "distributed energy reserve",
              28: "self-test"}
APC_ON_BATTERY, APC_BYPASS, APC_OFF = {3}, {6, 9, 16}, {5, 7, 10, 11}
APC_BATTERY = {1: "unknown", 2: "normal", 3: "low", 4: "fault", 5: "no battery"}
APC_TRANSFER = {1: "none", 2: "high input voltage", 3: "brownout", 4: "blackout (power cut)", 5: "small momentary sag",
                6: "deep momentary sag", 7: "small momentary spike", 8: "large momentary spike", 9: "self-test",
                10: "rapid change of input voltage"}
APC_DIAG = {1: "passed", 2: "failed", 3: "invalid test", 4: "in progress"}
APC_CAL = {1: "OK", 2: "invalid", 3: "in progress"}
APC_SCHEDULE = {1: "unknown", 2: "every 2 weeks", 3: "weekly", 4: "at turn on", 5: "never", 6: "every 4 weeks",
                7: "every 12 weeks", 8: "2 weeks after the last test", 9: "a week after the last test", 10: "every 8 weeks",
                11: "every 26 weeks", 12: "every 52 weeks"}
UPSMIB = "1.3.6.1.2.1.33.1"
UPS_SOURCE = {1: "other", 2: "none (output off)", 3: "on mains", 4: "bypassed", 5: "on battery", 6: "on mains, boosting low voltage",
              7: "on mains, trimming high voltage"}
UPS_BATTERY = {1: "unknown", 2: "normal", 3: "low", 4: "depleted"}
UPS_TEST = {1: "passed", 2: "passed with warnings", 3: "failed", 4: "aborted", 5: "in progress", 6: "never run"}
UPS_ALARMS = {1: "battery bad", 2: "on battery", 3: "low battery", 4: "battery depleted", 5: "temperature out of range",
              6: "input out of range", 7: "output out of range", 8: "output overloaded", 9: "on bypass", 10: "bypass out of range",
              11: "output off (as requested)", 12: "UPS off (as requested)", 13: "charger failed", 14: "output off",
              15: "UPS system off", 16: "fan failure", 17: "fuse failure", 18: "general fault", 19: "self-test failed",
              20: "lost contact with the UPS", 21: "awaiting power", 22: "shutdown pending", 23: "shutdown imminent",
              24: "test in progress"}
# Makers whose network cards answer UPS-MIB: Eaton/Powerware, MGE, CyberPower, Riello, Socomec, Vertiv/Liebert,
# Tripp Lite, Legrand, Salicru, Delta, Huawei. Others are asked if "UPS" appears in their description or name.
UPS_ENTERPRISES = {"534", "705", "3808", "5491", "4555", "476", "850", "13891", "19536", "2254", "2011", "935"}


# Sophos Firewall (SFOS, XG and XGS): SFOS-FIREWALL-MIB sfosIPSecVpnTunnelTable, one row per IPsec connection
SFOS_VPN = "1.3.6.1.4.1.2604.5.1.6.1.1.1.1"
SFOS_VPN_STATUS = {0: "down", 1: "up", 2: "partly up"}   # sfosIPSecVpnConnStatus
SFOS_VPN_TYPE = {1: "host to host", 2: "site to site", 3: "tunnel interface"}
# Dell iDRAC: overall health. iDRAC7 and later: IDRAC-MIB-SMIv2; iDRAC6: DELL-RAC-MIB (status only)
DELL_STATUS = {1: "other", 2: "unknown", 3: "OK", 4: "non-critical", 5: "critical", 6: "non-recoverable"}
DELL_POWER = {1: "other", 2: "unknown", 3: "off", 4: "on"}
IDRAC = "1.3.6.1.4.1.674.10892.5.2"     # .1 globalSystemStatus, .3 globalStorageStatus, .4 systemPowerState
DRAC6 = "1.3.6.1.4.1.674.10892.2.2.1.0"  # drsGlobalSystemStatus


# iDRAC 7 and later (IDRAC-MIB-SMIv2): its sensors and storage, as tables (column numbers per table below). Read at
# most every DELL_EVERY seconds (it's a few dozen requests); in between, the last reading is kept.
IDR = "1.3.6.1.4.1.674.10892.5"
DELL_EVERY = 300
DELL_SCALARS = {"tag": f"{IDR}.1.3.2.0", "model": f"{IDR}.1.3.12.0", "fqdn": f"{IDR}.1.3.1.0", "os": f"{IDR}.1.3.6.0",
                "firmware": f"{IDR}.1.1.8.0", "url": f"{IDR}.1.1.6.0"}
DELL_TABLES = {  # name: (table entry, {column: field})
    "temps": (f"{IDR}.4.700.20.1", {5: "status", 6: "reading", 8: "location", 10: "crit", 11: "warn"}),
    "fans": (f"{IDR}.4.700.12.1", {5: "status", 6: "reading", 8: "location"}),
    "psus": (f"{IDR}.4.600.12.1", {5: "status", 8: "location", 10: "volts"}),
    "amps": (f"{IDR}.4.600.30.1", {5: "status", 6: "reading", 8: "location"}),
    "memory": (f"{IDR}.4.1100.50.1", {5: "status", 8: "location"}),
    "ctl": (f"{IDR}.5.1.20.130.1.1", {2: "name", 8: "firmware", 38: "status"}),
    "pdisk": (f"{IDR}.5.1.20.130.4.1", {2: "name", 4: "state", 6: "model", 11: "mb", 24: "status", 35: "media", 55: "display"}),
    "vdisk": (f"{IDR}.5.1.20.140.1.1", {2: "name", 4: "state", 6: "mb", 13: "layout", 20: "status", 34: "display"}),
}
# ObjectStatusEnum, in words ilo.level_of reads (it'd take "non-critical" for critical)
DELL_OBJ = {1: "Other", 2: "Unknown", 3: "OK", 4: "Warning", 5: "Critical", 6: "Non-recoverable"}
DELL_PDISK = {1: "unknown", 2: "ready", 3: "online", 4: "foreign", 5: "offline", 6: "blocked", 7: "failed", 8: "non-RAID",
              9: "removed", 10: "read only"}
DELL_VDISK = {1: "unknown", 2: "online", 3: "failed", 4: "degraded"}
DELL_RAID = {2: "RAID 0", 3: "RAID 1", 4: "RAID 5", 5: "RAID 6", 6: "RAID 10", 7: "RAID 50", 8: "RAID 60", 9: "concatenated RAID 1",
             10: "concatenated RAID 5"}


async def read_dell_tables(s: "Session") -> dict:
    """The raw iDRAC tables: {name: {row index: {field: value}}}, and its identity (service tag, model)."""
    out: dict = {"scalars": {}}
    try:
        got = await s.get(list(DELL_SCALARS.values()))
        out["scalars"] = {k: got.get(o) for k, o in DELL_SCALARS.items() if got.get(o) not in (None, "")}
    except SnmpError:
        pass
    for name, (entry, cols) in DELL_TABLES.items():
        rows: dict = {}
        for col, field in cols.items():
            try:
                for idx, v in (await s.walk(f"{entry}.{col}", limit=400)).items():
                    rows.setdefault(idx, {})[field] = v
            except SnmpError:
                continue
        out[name] = rows
    return out


def _dtext(v) -> str:
    return re.sub(r"\s+", " ", _text(v)).strip()


def dell_hw(raw: dict, now: float | None = None) -> dict:
    """The iDRAC's tables in the shape ilo.py reads an iLO into (fans, temps, psus, controllers, glance,
    power_summary), so they're judged and shown the same way."""
    st = lambda v: DELL_OBJ.get(v, "") if isinstance(v, int) else ""  # noqa: E731
    label = lambda v: re.sub(r"^System Board\s+", "", _dtext(v))[:60]  # noqa: E731
    num = lambda v, div=1: round(v / div, 1) if isinstance(v, int) and v > 0 else None  # noqa: E731
    d: dict = {"fans": [], "temps": [], "psus": [], "controllers": [], "backplanes": [], "glance": [], "power_summary": {}}
    sc = raw.get("scalars") or {}
    for k in ("tag", "model", "firmware", "fqdn", "os", "url"):
        if sc.get(k) not in (None, ""):
            d[k] = _dtext(sc[k])[:100]
    for r in (raw.get("temps") or {}).values():
        if r.get("reading") is None and not st(r.get("status")):
            continue
        d["temps"].append({"label": label(r.get("location")), "location": "", "status": st(r.get("status")),
                           "reading": num(r.get("reading"), 10), "caution": num(r.get("warn"), 10), "critical": num(r.get("crit"), 10)})
    for r in (raw.get("fans") or {}).values():
        d["fans"].append({"label": label(r.get("location")), "zone": "", "status": st(r.get("status")),
                          "speed": str(r["reading"]) if isinstance(r.get("reading"), int) and r["reading"] > 0 else "", "unit": "RPM"})
    for r in (raw.get("psus") or {}).values():
        d["psus"].append({"label": label(r.get("location")), "present": "Yes", "status": st(r.get("status")), "model": "",
                          "capacity": f"{r['volts']} V in" if isinstance(r.get("volts"), int) and r["volts"] > 0 else ""})
    for r in (raw.get("amps") or {}).values():
        if re.search(r"pwr consumption|power consumption", _dtext(r.get("location")), re.I) and isinstance(r.get("reading"), int):
            d["watts"] = r["reading"]
            d["power_summary"]["reading"] = f"{r['reading']} Watts"
    bad_mem = [r for r in (raw.get("memory") or {}).values() if st(r.get("status")) not in ("OK", "Unknown", "Other", "")]
    d["memory"] = {"count": len(raw.get("memory") or {}), "problems": [{"label": label(r.get("location")), "status": st(r.get("status"))} for r in bad_mem]}
    pdisks = [{"label": _dtext(r.get("display") or r.get("name"))[:60], "status": st(r.get("status")) or DELL_PDISK.get(r.get("state"), "").capitalize(),
               "model": _dtext(r.get("model"))[:40], "capacity": f"{round(r['mb'] / 1024)} GB" if isinstance(r.get("mb"), int) and r["mb"] else "",
               "media": {2: "HDD", 3: "SSD"}.get(r.get("media"), ""), "config": DELL_PDISK.get(r.get("state"), "")}
              for r in (raw.get("pdisk") or {}).values()]
    vdisks = [{"label": _dtext(r.get("display") or r.get("name"))[:40], "status": st(r.get("status")) or DELL_VDISK.get(r.get("state"), "").capitalize(),
               "capacity": f"{round(r['mb'] / 1024)} GB" if isinstance(r.get("mb"), int) and r["mb"] else "",
               "raid": DELL_RAID.get(r.get("layout"), ""), "state": DELL_VDISK.get(r.get("state"), ""), "drives": []}
              for r in (raw.get("vdisk") or {}).values()]
    ctls = list((raw.get("ctl") or {}).values())
    if ctls or pdisks or vdisks:
        c0 = ctls[0] if ctls else {}
        d["controllers"].append({"label": _dtext(c0.get("name"))[:80] or "Storage", "model": _dtext(c0.get("name"))[:60], "status": st(c0.get("status")),
                                 "controller_status": "", "cache": "", "firmware": _dtext(c0.get("firmware"))[:20],
                                 "logical": vdisks, "drives": pdisks, "enclosures": []})
        for c in ctls[1:]:  # more controllers: their own status only (the disk tables don't say whose a disk is here)
            d["controllers"].append({"label": _dtext(c.get("name"))[:80], "model": _dtext(c.get("name"))[:60], "status": st(c.get("status")),
                                     "controller_status": "", "cache": "", "firmware": _dtext(c.get("firmware"))[:20], "logical": [], "drives": [], "enclosures": []})
    d["read"] = now or time.time()
    return d


async def read_dell(s: "Session", prev: dict | None = None) -> dict | None:
    # Asked separately: over SNMP v1 one unknown name fails the whole request
    try:
        got = await s.get([f"{IDRAC}.1.0", f"{IDRAC}.3.0", f"{IDRAC}.4.0"])
    except SnmpError:
        got = {}
    if not isinstance(got.get(f"{IDRAC}.1.0"), int):
        try:
            got = await s.get([DRAC6])
        except SnmpError:
            got = {}
    sysst = got.get(f"{IDRAC}.1.0")
    if isinstance(sysst, int):
        out = {"system": DELL_STATUS.get(sysst, str(sysst)), "storage": DELL_STATUS.get(got.get(f"{IDRAC}.3.0"), None),
               "power": DELL_POWER.get(got.get(f"{IDRAC}.4.0"), None), "mib": "idrac"}
        # Its sensors and storage (owner's request, 2 Dec): every DELL_EVERY seconds; the last reading in between
        old = (prev or {}).get("hw")
        if old and 0 <= time.time() - (old.get("read") or 0) < DELL_EVERY:
            out["hw"] = old
        else:
            try:
                hw = dell_hw(await read_dell_tables(s))
                if hw["temps"] or hw["fans"] or hw["psus"] or hw["controllers"]:
                    out["hw"] = hw
                elif old:
                    out["hw"] = old  # nothing came back this time (busy?): keep the last reading
            except SnmpError:
                if old:
                    out["hw"] = old
        if out.get("hw"):
            out["hw"]["power"] = {"on": "ON", "off": "OFF"}.get(out["power"] or "", "")
            out["hw"]["glance"] = [{"what": w, "kind": "status", "value": DELL_OBJ.get(v, "")} for w, v in
                                   (("SYSTEM", sysst), ("STORAGE", got.get(f"{IDRAC}.3.0"))) if isinstance(v, int)]
        return out
    old = got.get(DRAC6)
    if isinstance(old, int):
        return {"system": DELL_STATUS.get(old, str(old)), "storage": None, "power": None, "mib": "drac6"}
    return None


RED_PORT = re.compile(r"^reds\d+$", re.I)
RED_MIN_GAP = 45  # seconds between polls for a RED's keepalives (every 15 s) to have arrived


def red_activity(d: dict, prev: dict | None) -> None:
    """Mark each Sophos RED interface with whether it received anything since the previous comparison
    (rx_idle True: nothing, so the RED isn't connected). Each is compared with a reading at least
    RED_MIN_GAP seconds old (rx_ref, rx_ref_at), so frequent polls don't see a quiet gap between keepalives."""
    before = {p["index"]: p for p in (prev or {}).get("ports") or [] if p.get("red")}
    now = d.get("polled") or 0
    for p in d.get("ports") or []:
        if not p.get("red"):
            continue
        b, cur = before.get(p["index"]) or {}, p.get("in_octets")
        ref, ref_at = b.get("rx_ref"), b.get("rx_ref_at") or 0
        if cur is None:
            p["rx_idle"] = None
        elif ref is None:
            p["rx_idle"], p["rx_ref"], p["rx_ref_at"] = None, cur, now   # first reading since the add-on started
        elif now - ref_at < RED_MIN_GAP:
            p["rx_idle"], p["rx_ref"], p["rx_ref_at"] = b.get("rx_idle"), ref, ref_at  # too soon: keep the last answer
        else:
            # a counter that went backwards (the firewall restarted) counts as traffic
            p["rx_idle"], p["rx_ref"], p["rx_ref_at"] = cur == ref, cur, now


async def read_sophos_vpn(s: "Session") -> dict | None:
    """IPsec connections on a Sophos Firewall. active: switched on in the firewall (sfosIPSecVpnActivated);
    only those are expected to be up."""
    cols = {c: await s.walk(f"{SFOS_VPN}.{c}", limit=1000) for c in ("2", "3", "6", "9", "10")}
    if not cols["2"]:
        return None
    tunnels = []
    for idx, name in cols["2"].items():
        st = cols["9"].get(idx)
        tunnels.append({"index": int(idx) if str(idx).isdigit() else idx, "name": _text(name),
                        "descr": _text(cols["3"].get(idx)), "type": SFOS_VPN_TYPE.get(cols["6"].get(idx), ""),
                        "status": SFOS_VPN_STATUS.get(st, str(st) if st is not None else "unknown"),
                        "up": st == 1, "partial": st == 2, "active": cols["10"].get(idx) == 1})
    tunnels.sort(key=lambda x: x["name"].lower())
    return {"tunnels": tunnels}


# The rest of SFOS-FIREWALL-MIB (1.138.0-test.3, owner 20 Dec, from the MIB his XG serves): its model and firmware,
# disk, memory and swap, the state of its services, high availability, licences and subscriptions, and its health
# (temperatures, fans, power supplies, PoE). Each XG answers for what it has: older SFOS and smaller models lack some.
SFOS = "1.3.6.1.4.1.2604.5.1"
SFOS_SERVICES = {1: "POP3", 2: "IMAP4", 3: "SMTP", 4: "FTP", 5: "HTTP", 6: "Anti-virus", 7: "Anti-spam", 8: "DNS", 9: "HA",
                 10: "IPS", 11: "Apache", 12: "NTP", 13: "Tomcat", 14: "SSL VPN", 15: "IPsec VPN", 16: "Database",
                 17: "Network", 18: "Garner (logging)", 19: "Dynamic routing", 20: "SSH", 21: "DGD (gateways)"}
SFOS_SERVICE_STATE = {0: "untouched", 1: "stopped", 2: "starting", 3: "running", 4: "stopping", 5: "dead", 6: "frozen", 7: "unregistered"}
SFOS_LICENCES = {1: "Base firewall", 2: "Network protection", 3: "Web protection", 4: "Email protection",
                 5: "Web server protection", 6: "Sandstorm", 7: "Enhanced support", 8: "Enhanced Plus support",
                 9: "Central orchestration"}
SFOS_SUB = {0: "none", 1: "evaluating", 2: "not subscribed", 3: "subscribed", 4: "expired", 5: "deactivated"}
SFOS_HA_STATE = {0: "not applicable", 1: "auxiliary", 2: "standalone", 3: "primary", 4: "faulty", 5: "ready"}
SFOS_LICENCE_EVERY = 6 * 3600   # licences change rarely


def sfos_date(v) -> float | None:
    """A licence's expiry date as the XG gives it (text, e.g. "Dec 31 2027", "2027-12-31" or "31 Dec 2027"), as a
    timestamp at the end of that day (UTC). None if it isn't a date (e.g. "Unlimited", "-")."""
    import datetime as dt
    t = re.sub(r"\s+", " ", _text(v)).strip().rstrip(".")
    t = re.sub(r"(\d)(st|nd|rd|th)\b", r"\1", t)
    for f in ("%b %d %Y", "%b %d, %Y", "%Y-%m-%d", "%d %b %Y", "%d-%b-%Y", "%Y/%m/%d", "%B %d %Y", "%d %B %Y", "%a %b %d %Y",
              "%Y-%m-%d %H:%M:%S", "%a %b %d %H:%M:%S %Y"):
        try:
            d = dt.datetime.strptime(t, f)
            return dt.datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=dt.timezone.utc).timestamp()
        except ValueError:
            continue
    return None


async def read_sophos(s: "Session", prev: dict | None = None) -> dict | None:
    """Everything else Rollcall reads from a Sophos Firewall's own MIB. prev: the last reading, for the licences."""
    S = SFOS
    g = await get_many(s, [f"{S}.1.{i}.0" for i in (1, 2, 3, 5, 6)] + [f"{S}.2.4.{i}.0" for i in (1, 2)]
                       + [f"{S}.2.5.{i}.0" for i in (1, 2, 3, 4)] + [f"{S}.2.6.0"] + [f"{S}.3.{i}.0" for i in SFOS_SERVICES]
                       + [f"{S}.4.{i}.0" for i in (1, 4, 5, 7)] + [f"{S}.9.{i}.0" for i in (1, 2)])
    v = lambda o: None if g.get(o) is END else g.get(o)  # noqa: E731
    num = lambda o: v(o) if isinstance(v(o), int) else None  # noqa: E731
    out: dict = {}
    info = {k: _text(v(f"{S}.1.{i}.0")) for k, i in (("name", 1), ("model", 2), ("firmware", 3), ("webcat", 5), ("ips", 6))}
    if any(info.values()):
        out["info"] = {k: x for k, x in info.items() if x}
    res = {k: num(o) for k, o in (("disk_mb", f"{S}.2.4.1.0"), ("disk_pct", f"{S}.2.4.2.0"), ("mem_mb", f"{S}.2.5.1.0"),
                                  ("mem_pct", f"{S}.2.5.2.0"), ("swap_mb", f"{S}.2.5.3.0"), ("swap_pct", f"{S}.2.5.4.0"),
                                  ("live_users", f"{S}.2.6.0"))}
    if any(x is not None for x in res.values()):
        out["resources"] = {k: x for k, x in res.items() if x is not None}
    svc = [{"name": n, "state": SFOS_SERVICE_STATE.get(num(f"{S}.3.{i}.0"), str(num(f"{S}.3.{i}.0")))}
           for i, n in SFOS_SERVICES.items() if num(f"{S}.3.{i}.0") is not None]
    if svc:
        out["services"] = svc
    if num(f"{S}.4.1.0") is not None:
        out["ha"] = {"on": num(f"{S}.4.1.0") == 1, "state": SFOS_HA_STATE.get(num(f"{S}.4.4.0"), ""),
                     "peer": SFOS_HA_STATE.get(num(f"{S}.4.5.0"), ""),
                     "load_balancing": {1: "off", 2: "on"}.get(num(f"{S}.4.7.0"), "")}
    health: dict = {}
    for k, o in (("npu_c", f"{S}.9.1.0"), ("cpu_c", f"{S}.9.2.0")):
        if num(o) is not None and 0 < num(o) < 2000:
            health[k] = round(num(o) / 10, 1)
    fans = await s.walk(f"{S}.9.3.1.2", limit=100)
    if fans:
        health["fans"] = [{"index": int(i) if str(i).isdigit() else i, "rpm": x} for i, x in fans.items() if isinstance(x, int)]
    psus = await s.walk(f"{S}.9.4.1.2", limit=50)
    if psus:
        health["psus"] = [{"index": int(i) if str(i).isdigit() else i, "up": x == 1} for i, x in psus.items()]
    labels = await s.walk(f"{S}.9.5.1.2", limit=100)
    if labels:
        cols = {c: await s.walk(f"{S}.9.5.1.{c}", limit=100) for c in (3, 4, 5, 6, 7)}
        health["poe"] = [{"port": _text(lb), "on": cols[3].get(i) == 1, "limit_mw": cols[4].get(i), "mw": cols[5].get(i),
                          "mv": cols[6].get(i), "ma": cols[7].get(i)} for i, lb in labels.items()]
    if health:
        out["health"] = health
    old = (prev or {}).get("licences")
    if old is not None and time.time() - (prev or {}).get("licences_at", 0) < SFOS_LICENCE_EVERY:
        out["licences"], out["licences_at"] = old, prev["licences_at"]
    else:
        lg = await get_many(s, [f"{S}.5.{i}.{c}.0" for i in SFOS_LICENCES for c in (1, 2)])
        lic = []
        for i, name in SFOS_LICENCES.items():
            st, date = lg.get(f"{S}.5.{i}.1.0"), lg.get(f"{S}.5.{i}.2.0")
            if st is END or st is None:
                continue
            text = "" if date is END else _text(date)
            lic.append({"name": name, "status": SFOS_SUB.get(st, str(st)), "date": text, "expires": sfos_date(text)})
        out["licences"], out["licences_at"] = lic, time.time()
    return out if any(k in out for k in ("info", "resources", "services", "ha", "health")) or out.get("licences") else None


# Every interface's addresses (IP-MIB ipAddressTable, 1.138.0-test.3, owner 20 Dec), IPv4 and IPv6, e.g. a firewall's
# address on each internet line. Older devices only have ipAddrTable (IPv4). The index is <type>.<length>.<bytes>.
IP_ADDR = "1.3.6.1.2.1.4.34.1"
IP_ADDR_V4 = "1.3.6.1.2.1.4.20.1"
IP_ORIGIN = {1: "other", 2: "manual", 4: "DHCP", 5: "auto (SLAAC)", 6: "random"}
ADDR_EVERY = 300   # every 5 minutes: they change rarely, but a renumbered internet line should show soon


def _ip_from_index(idx: str) -> tuple[int, str] | None:
    """'1.4.192.168.1.1' -> (4, '192.168.1.1'); '2.16.<16 bytes>' -> (6, compressed IPv6). None for anything else."""
    import ipaddress
    p = str(idx).split(".")
    try:
        t, n, b = int(p[0]), int(p[1]), [int(x) for x in p[2:]]
    except (ValueError, IndexError):
        return None
    if t == 1 and n == 4 and len(b) == 4:
        return 4, str(ipaddress.IPv4Address(bytes(b)))
    if t == 2 and n == 16 and len(b) == 16:
        return 6, str(ipaddress.IPv6Address(bytes(b)))
    return None


# Documentation ranges stand in for public addresses (in examples and tests), so they're labelled public
_DOC_NETS = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")


def _kind(ver: int, addr: str) -> str:
    import ipaddress
    a = ipaddress.ip_address(addr)
    if a.is_loopback or a.is_link_local:
        return "skip"
    if ver == 4 and a in ipaddress.ip_network("100.64.0.0/10"):
        return "carrier NAT"
    if any(a in ipaddress.ip_network(n) for n in _DOC_NETS if ("." in n) == (ver == 4)):
        return "public"
    return "private" if a.is_private else "public"


async def read_addresses(s: "Session", prev: dict | None = None) -> list | None:
    """[{ifindex, name, address, version, prefix, origin, kind}] for each interface's unicast addresses; loopback and
    link-local left out. prev: the last poll, so it's only read every 5 minutes."""
    old = (prev or {}).get("addresses")
    if old is not None and time.time() - (prev or {}).get("addresses_at", 0) < ADDR_EVERY:
        return old
    out = []
    ifx = await s.walk(f"{IP_ADDR}.3", limit=2000)
    if ifx:
        typ = await s.walk(f"{IP_ADDR}.4", limit=2000)
        pre = await s.walk(f"{IP_ADDR}.5", limit=2000)
        org = await s.walk(f"{IP_ADDR}.6", limit=2000)
        for idx, ifi in ifx.items():
            ip = _ip_from_index(idx)
            if not ip or typ.get(idx, 1) != 1 or _kind(*ip) == "skip":   # 1 unicast (3 broadcast, 2 anycast)
                continue
            plen = str(pre.get(idx) or "").rsplit(".", 1)[-1]
            out.append({"ifindex": ifi, "address": ip[1], "version": ip[0], "prefix": int(plen) if plen.isdigit() else None,
                        "origin": IP_ORIGIN.get(org.get(idx), ""), "kind": _kind(*ip)})
    else:   # ipAddrTable: IPv4 only, indexed by the address
        import ipaddress
        ifx = await s.walk(f"{IP_ADDR_V4}.2", limit=2000)
        masks = await s.walk(f"{IP_ADDR_V4}.3", limit=2000) if ifx else {}
        for addr, ifi in ifx.items():
            try:
                ipaddress.IPv4Address(addr)
            except ValueError:
                continue
            if _kind(4, addr) == "skip":
                continue
            try:
                plen = ipaddress.IPv4Network(f"0.0.0.0/{masks.get(addr)}").prefixlen if masks.get(addr) else None
            except ValueError:
                plen = None
            out.append({"ifindex": ifi, "address": addr, "version": 4, "prefix": plen, "origin": "", "kind": _kind(4, addr)})
    if not out:
        return []
    names = await get_many(s, [f"1.3.6.1.2.1.31.1.1.1.1.{i}" for i in sorted({a["ifindex"] for a in out})]
                           + [f"1.3.6.1.2.1.2.2.1.2.{i}" for i in sorted({a["ifindex"] for a in out})])
    for a in out:
        n = names.get(f"1.3.6.1.2.1.31.1.1.1.1.{a['ifindex']}")
        n = n if n not in (None, END) else names.get(f"1.3.6.1.2.1.2.2.1.2.{a['ifindex']}")
        a["name"] = _text(n) if n not in (None, END) else str(a["ifindex"])
    out.sort(key=lambda a: (a["name"].lower(), a["version"], a["address"]))
    return out


def _apc_date(v) -> str:
    """APC cards give dates as mm/dd/yy or mm/dd/yyyy; returns yyyy-mm-dd ('' if unreadable)."""
    import re
    m = re.match(r"\s*(\d{1,2})/(\d{1,2})/(\d{2}|\d{4})\s*$", str(v or ""))
    if not m:
        return ""
    mo, d, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
    y += 2000 if y < 70 else 1900 if y < 100 else 0
    return f"{y:04d}-{mo:02d}-{d:02d}" if 1 <= mo <= 12 and 1 <= d <= 31 else ""


def _num(v):
    return v if isinstance(v, int) else None


async def read_apc(s: "Session") -> dict | None:
    A = APC
    g = await get_many(s, [f"{A}.{x}.0" for x in (
        "1.1.1", "1.1.2", "1.2.1", "1.2.2", "1.2.3", "2.1.1", "2.1.2", "2.1.3", "2.2.1", "2.2.2", "2.2.3", "2.2.4", "2.2.5",
        "2.2.6", "3.2.1", "3.2.4", "3.2.5", "4.1.1", "4.2.1", "4.2.2", "4.2.3", "4.2.4", "7.2.1", "7.2.3", "7.2.4", "7.2.6",
        "7.2.7")])
    if f"{A}.4.1.1.0" not in g and f"{A}.2.1.1.0" not in g:
        return None  # an APC card that isn't on a UPS (a PDU or environment monitor)
    v = lambda x: g.get(f"{A}.{x}.0")  # noqa: E731
    out_st, bat = _num(v("4.1.1")), _num(v("2.1.1"))
    runtime = _num(v("2.2.3"))
    return {
        "kind": "APC", "model": str(v("1.1.1") or "").strip(), "name": str(v("1.1.2") or "").strip(),
        "firmware": str(v("1.2.1") or "").strip(), "made": _apc_date(v("1.2.2")), "serial": str(v("1.2.3") or "").strip(),
        "output": APC_OUTPUT.get(out_st, str(out_st or "")) if out_st else "", "on_battery": out_st in APC_ON_BATTERY,
        "bypass": out_st in APC_BYPASS, "off": out_st in APC_OFF,
        "battery": APC_BATTERY.get(bat, str(bat or "")) if bat else "", "battery_low": bat == 3, "battery_fault": bat in (4, 5),
        "charge_pct": _num(v("2.2.1")), "battery_temp_c": _num(v("2.2.2")),
        "runtime_min": runtime // 6000 if runtime is not None else None,
        "on_battery_s": _num(v("2.1.2")) // 100 if _num(v("2.1.2")) is not None else None,
        "replace": v("2.2.4") == 2, "replaced": _apc_date(v("2.1.3")),
        "bad_packs": _num(v("2.2.6")) or 0, "packs": _num(v("2.2.5")),
        "input_v": _num(v("3.2.1")), "input_hz": _num(v("3.2.4")),
        "last_transfer": APC_TRANSFER.get(_num(v("3.2.5")), "") if v("3.2.5") is not None else "",
        "output_v": _num(v("4.2.1")), "output_hz": _num(v("4.2.2")), "load_pct": _num(v("4.2.3")), "output_a": _num(v("4.2.4")),
        "test_schedule": APC_SCHEDULE.get(_num(v("7.2.1")), "") if v("7.2.1") is not None else "",
        "self_test": APC_DIAG.get(_num(v("7.2.3")), "") if v("7.2.3") is not None else "",
        "self_test_failed": v("7.2.3") == 2, "self_test_date": _apc_date(v("7.2.4")),
        "calibration": APC_CAL.get(_num(v("7.2.6")), "") if v("7.2.6") is not None else "",
        "calibration_date": _apc_date(v("7.2.7")), "alarms": []}


async def read_upsmib(s: "Session") -> dict | None:
    U = UPSMIB
    g = await get_many(s, [f"{U}.{x}" for x in (
        "1.1.0", "1.2.0", "1.3.0", "1.5.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.7.0", "3.2.0", "3.3.1.2.1", "3.3.1.3.1",
        "4.1.0", "4.2.0", "4.4.1.2.1", "4.4.1.3.1", "4.4.1.5.1", "6.1.0", "7.3.0")])
    if f"{U}.2.1.0" not in g and f"{U}.4.1.0" not in g:
        return None  # not a UPS after all
    v = lambda x: g.get(f"{U}.{x}")  # noqa: E731
    src, bat = _num(v("4.1.0")), _num(v("2.1.0"))
    alarms = []
    if _num(v("6.1.0")):
        try:  # upsAlarmDescr: each present alarm's well-known OID
            for oid in (await s.walk(f"{U}.6.2.1.2", limit=40)).values():
                n = str(oid).rsplit(".", 1)[-1]
                alarms.append(UPS_ALARMS.get(int(n), f"alarm {n}") if str(oid).startswith(f"{U}.6.3.") and n.isdigit() else str(oid))
        except SnmpError:
            alarms.append(f"{v('6.1.0')} alarm(s)")
    tenth = lambda x: round(v(x) / 10, 1) if _num(v(x)) is not None else None  # noqa: E731
    test = _num(v("7.3.0"))
    return {
        "kind": "UPS-MIB", "model": " ".join(str(x).strip() for x in (v("1.1.0"), v("1.2.0")) if x).strip(),
        "name": str(v("1.5.0") or "").strip(), "firmware": str(v("1.3.0") or "").strip(), "made": "", "serial": "",
        "output": UPS_SOURCE.get(src, str(src or "")) if src else "", "on_battery": src == 5, "bypass": src == 4, "off": src == 2,
        "battery": UPS_BATTERY.get(bat, str(bat or "")) if bat else "", "battery_low": bat == 3, "battery_fault": bat == 4,
        "charge_pct": _num(v("2.4.0")), "battery_temp_c": _num(v("2.7.0")), "runtime_min": _num(v("2.3.0")),
        "on_battery_s": _num(v("2.2.0")), "replace": "battery bad" in alarms, "replaced": "", "bad_packs": 0, "packs": None,
        "input_v": _num(v("3.3.1.3.1")), "input_hz": tenth("3.3.1.2.1"), "last_transfer": "",
        "output_v": _num(v("4.4.1.2.1")), "output_hz": tenth("4.2.0"), "load_pct": _num(v("4.4.1.5.1")), "output_a": tenth("4.4.1.3.1"),
        "test_schedule": "", "self_test": UPS_TEST.get(test, "") if test else "", "self_test_failed": test == 3,
        "self_test_date": "", "calibration": "", "calibration_date": "", "alarms": alarms}


# Printer-MIB (RFC 3805) and the printer part of HOST-RESOURCES-MIB
PRT = "1.3.6.1.2.1.43"
PRINTER_ENTERPRISES = {"11", "2435", "1602", "1248", "1347", "641", "367", "253", "18334", "2385", "2001", "236", "1129", "2699", "10642"}
SUPPLY_TYPE = {3: "toner", 4: "waste toner", 5: "ink", 6: "ink cartridge", 7: "ink ribbon", 8: "waste ink", 9: "drum", 10: "developer",
               13: "fuser", 15: "transfer unit", 18: "staples", 20: "waste toner", 21: "toner cartridge", 22: "fuser oil",
               25: "transfer belt", 32: "toner"}
PRINTER_STATUS = {1: "other", 2: "unknown", 3: "idle", 4: "printing", 5: "warming up"}
# hrPrinterDetectedErrorState bits, first byte's high bit first
PRINTER_ERRORS = ["low paper", "no paper", "low toner", "no toner", "door open", "paper jam", "offline", "service requested",
                  "input tray missing", "output tray missing", "supply missing", "output nearly full", "output full",
                  "input tray empty", "maintenance overdue"]


def _octets(v) -> bytes:
    """An OCTET STRING as bytes, however it was decoded (text, or hex with colons)."""
    if v is None:
        return b""
    if isinstance(v, bytes):
        return v
    t = str(v)
    if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2})*", t):
        return bytes.fromhex(t.replace(":", ""))
    return bytes(ord(c) & 0xFF for c in t)


def _text(v) -> str:
    t = str(v or "")
    if re.fullmatch(r"[0-9a-f]{2}(:[0-9a-f]{2})+", t):  # undecodable as UTF-8: try Latin-1
        t = bytes.fromhex(t.replace(":", "")).decode("latin-1", "replace")
    return re.sub(r"[\x00-\x1f]+", " ", t).strip()


async def read_printer(s: "Session") -> dict | None:
    """Supplies (toner, ink, drums, waste), trays, status and error flags, page count, alerts and the
    front-panel display, from the standard Printer MIB. None if the device doesn't have it."""
    try:
        sup = _cols(await s.walk(f"{PRT}.11.1.1", limit=400))
    except SnmpError:
        return None
    if not sup:
        return None
    colours = {}
    try:
        for k, v in (await s.walk(f"{PRT}.12.1.1.4", limit=60)).items():
            colours[k.rsplit(".", 1)[-1]] = _text(v)
    except SnmpError:
        pass
    supplies = []
    for idx, r in sorted(sup.items(), key=lambda kv: [int(x) for x in kv[0].split(".") if x.isdigit()]):
        mx, lv = r.get("8"), r.get("9")
        mx = mx if isinstance(mx, int) else None
        lv = lv if isinstance(lv, int) else None
        pct = round(100 * lv / mx) if lv is not None and mx and mx > 0 and lv >= 0 else None
        kind = SUPPLY_TYPE.get(r.get("5"), "")
        supplies.append({"index": idx, "name": _text(r.get("6"))[:80], "type": kind,
                         "colour": colours.get(str(r.get("3") or ""), "") if r.get("3") else "",
                         "receptacle": r.get("4") == 4 or "waste" in kind, "level": lv, "max": mx,
                         "pct": max(0, min(100, pct)) if pct is not None else None,
                         "some_left": lv == -3, "unknown": lv in (-1, -2) or (lv is not None and lv >= 0 and not mx)})
    out = {"supplies": supplies[:40], "trays": [], "status": "", "errors": [], "pages": None, "display": [], "alerts": []}
    try:
        st = await s.walk("1.3.6.1.2.1.25.3.5.1.1", limit=4)
        v = next(iter(st.values()), None)
        out["status"] = PRINTER_STATUS.get(v, "") if isinstance(v, int) else ""
        es = await s.walk("1.3.6.1.2.1.25.3.5.1.2", limit=4)
        raw = _octets(next(iter(es.values()), None))
        out["errors"] = [name for i, name in enumerate(PRINTER_ERRORS) if i // 8 < len(raw) and raw[i // 8] & (0x80 >> (i % 8))]
    except SnmpError:
        pass
    try:
        lc = await s.walk(f"{PRT}.10.2.1.4", limit=4)
        v = next(iter(lc.values()), None)
        out["pages"] = v if isinstance(v, int) and v >= 0 else None
    except SnmpError:
        pass
    try:
        for idx, r in sorted(_cols(await s.walk(f"{PRT}.8.2.1", limit=300)).items()):
            mx, lv = r.get("9"), r.get("10")
            name = _text(r.get("13")) or _text(r.get("18")) or f"Tray {idx.rsplit('.', 1)[-1]}"
            out["trays"].append({"name": name[:60], "media": _text(r.get("12"))[:60], "max": mx if isinstance(mx, int) else None,
                                 "level": lv if isinstance(lv, int) else None,
                                 "pct": round(100 * lv / mx) if isinstance(lv, int) and isinstance(mx, int) and mx > 0 and lv >= 0 else None})
        out["trays"] = out["trays"][:12]
    except SnmpError:
        pass
    try:
        out["display"] = [t for t in (_text(v)[:80] for v in (await s.walk(f"{PRT}.16.5.1.2", limit=8)).values()) if t]
    except SnmpError:
        pass
    try:
        out["alerts"] = [t for t in (_text(v)[:160] for v in (await s.walk(f"{PRT}.18.1.1.8", limit=20)).values()) if t][:10]
    except SnmpError:
        pass
    return out


def _smart(v) -> str:
    """TeraStations report SMART as a number (1 = healthy) or, on some firmware, as text."""
    if v is None or v == "":
        return ""
    if isinstance(v, int):
        return {1: "OK", 0: "not checked", -1: "not supported"}.get(v, f"warning (code {v})")
    return str(v)


HR_CPU = "1.3.6.1.2.1.25.3.3.1.2"      # hrProcessorLoad: each processor's load over the last minute, %
HR_STORAGE = "1.3.6.1.2.1.25.2.3.1"     # hrStorageEntry: .2 type, .3 description, .4 unit size, .5 size, .6 used
HR_RAM = "1.3.6.1.2.1.25.2.1.2"         # hrStorageRam


async def read_hr_load(s: "Session", known: dict | None = None) -> dict:
    """CPU and memory from HOST-RESOURCES-MIB, for the device page's graphs (Linux-based kit such as NAS units, the
    Windows SNMP service, and others that have it). Memory is the RAM row's use less Linux's cache and buffers, which
    net-snmp lists as their own rows and counts as used; which rows those are is looked up every 6 hours."""
    out: dict = {}
    loads = [v for v in (await s.walk(HR_CPU, limit=256)).values() if isinstance(v, int) and 0 <= v <= 100]
    if loads:
        out["cpu_pct"] = round(sum(loads) / len(loads), 1)
    rows = known if known and time.time() - (known.get("at") or 0) < 6 * 3600 else None
    if rows is None:
        types = await s.walk(HR_STORAGE + ".2", limit=200)
        descr = await s.walk(HR_STORAGE + ".3", limit=200)
        ram = [i for i, v in types.items() if str(v).strip(".") == HR_RAM]
        named = lambda word: next((i for i, v in descr.items() if str(v).strip().lower() == word), None)  # noqa: E731
        rows = {"at": time.time(), "ram": ram[0] if ram else None, "cached": named("cached memory"), "buffers": named("memory buffers")}
    out["hr_mem"] = rows
    if rows.get("ram"):
        idx = [rows["ram"]] + [rows[k] for k in ("cached", "buffers") if rows.get(k)]
        vals = await s.get([f"{HR_STORAGE}.{c}.{i}" for i in idx for c in (4, 5, 6)])
        num = lambda c, i: vals.get(f"{HR_STORAGE}.{c}.{i}") if isinstance(vals.get(f"{HR_STORAGE}.{c}.{i}"), int) else None  # noqa: E731
        unit, size, used = num(4, rows["ram"]) or 1, num(5, rows["ram"]), num(6, rows["ram"])
        if size and used is not None:
            spare = sum((num(6, rows[k]) or 0) * (num(4, rows[k]) or 1) for k in ("cached", "buffers") if rows.get(k))
            out["mem_pct"] = round(max(0.0, min(100.0, 100 * (used * unit - spare) / (size * unit))), 1)
    return out


async def get_many(s: "Session", oids: list[str], batch: int = 10) -> dict[str, object]:
    """GET a list of OIDs, a batch per request. A batch that fails is retried an OID at a time
    (some devices reject a whole request if one OID is unknown)."""
    out: dict[str, object] = {}
    for n in range(0, len(oids), batch):
        chunk = oids[n:n + batch]
        try:
            out.update(await s.get(chunk))
        except SnmpError as err:
            if err.status is None and len(chunk) > 1 and s.timeouts > 6:
                raise  # the device has stopped answering
            if len(chunk) == 1:
                continue
            for o in chunk:
                try:
                    out.update(await s.get([o]))
                except SnmpError:
                    pass
    return out


async def poll(host: str, community: str, timeout: float = 2.0, port: int = 161, per: int = 25, v3: V3 | None = None,
               ask_hr: bool = True, discovery: dict | None = None, version: int = 2, prev: dict | None = None, relay=None) -> dict:
    """Everything Rollcall shows for an SNMP device. Raises SnmpError if it doesn't answer. relay: see Session."""
    t0 = time.monotonic()
    timing: dict[str, int] = {}
    missing: list[str] = []

    async def timed(name, coro, optional=True):
        t = time.monotonic()
        try:
            return await coro
        except SnmpError:
            if not optional:
                raise
            missing.append(name)
            return {}
        finally:
            timing[name] = timing.get(name, 0) + int((time.monotonic() - t) * 1000)

    async with Session(host, community, timeout, port=port, per=per, v3=v3, version=version, relay=relay) as s:
        sysv = await s.get([f"{SYS}.1.0", f"{SYS}.2.0", f"{SYS}.3.0", f"{SYS}.5.0", f"{SYS}.6.0"])
        if not sysv:
            raise SnmpError("the device answered but returned no system information")
        out = {"descr": str(sysv.get(f"{SYS}.1.0") or ""), "object_id": str(sysv.get(f"{SYS}.2.0") or ""),
               "uptime_s": (sysv.get(f"{SYS}.3.0") or 0) // 100 if isinstance(sysv.get(f"{SYS}.3.0"), int) else None,
               "name": str(sysv.get(f"{SYS}.5.0") or ""), "location": str(sysv.get(f"{SYS}.6.0") or ""),
               "ports": [], "poe": None, "nas": None, "ups": None, "printer": None, "vpn": None, "dell": None, "uptime_source": "snmp"}
        # sysUpTime is how long the SNMP service has been running, which on Linux-based kit (NAS units)
        # restarts with the network. HOST-RESOURCES-MIB's hrSystemUptime is the device's own uptime.
        # Asked once per device: some switches (e.g. Netgear smart switches) stall their SNMP service
        # when asked for something they don't have, so a device that doesn't answer isn't asked again.
        out["hr"] = False
        if ask_hr:
            t = time.monotonic()
            retries, s.retries = s.retries, 0
            try:
                hr = (await s.get(["1.3.6.1.2.1.25.1.1.0"], timeout=min(timeout, 1.5))).get("1.3.6.1.2.1.25.1.1.0")
                if isinstance(hr, int) and hr > 0:
                    out["uptime_s"], out["uptime_source"], out["hr"] = hr // 100, "system", True
            except SnmpError:
                pass
            finally:
                s.retries = retries
                timing["device uptime"] = int((time.monotonic() - t) * 1000)

        # CPU and memory for the device page's graphs: only from a device that answered for its own uptime just now,
        # since some switches stall when asked for what they haven't got
        if out["hr"]:
            got = await timed("CPU and memory", read_hr_load(s, (prev or {}).get("hr_mem")))
            if got:
                out.update(got)

        # Discovery (every 6 hours, or when there's none): which interfaces are physical ports, their
        # names and descriptions, and which are PoE ports. Each check then only fetches the live values
        # for those, a dozen per request: a few requests instead of walking every interface (VLANs,
        # LAGs...) column by column, which slow switches can't keep up with.
        IF, IFX, PSE, MAIN = "1.3.6.1.2.1.2.2.1", "1.3.6.1.2.1.31.1.1.1", "1.3.6.1.2.1.105.1.1.1", "1.3.6.1.2.1.105.1.3.1.1"
        disc = discovery if discovery and time.time() - discovery.get("at", 0) < 6 * 3600 and discovery.get("ports") is not None else None
        if disc is None:
            # A device that answers but has no interface table (e.g. a Dell iDRAC6, which only has
            # its system group and Dell's own MIB) just has no ports
            types = await timed("ports", s.walk(f"{IF}.3"), optional=False)
            opers = await timed("ports", s.walk(f"{IF}.8"))
            phys = [i for i, t in types.items() if t in IF_TYPES_PHYSICAL and opers.get(i) != 6]  # 6 = notPresent
            names = await timed("port names", get_many(s, [f"{IFX}.1.{i}" for i in phys] + [f"{IF}.2.{i}" for i in phys]))
            alias = await timed("port descriptions", get_many(s, [f"{IFX}.18.{i}" for i in phys]))
            # MAC addresses (1.133): to match a port to the same card in the device's agent report
            macs = await timed("port addresses", get_many(s, [f"{IF}.6.{i}" for i in phys]))
            poe_idx = list(await timed("PoE", s.walk(f"{PSE}.6", limit=200)))
            groups = sorted({i.split(".")[0] for i in poe_idx if "." in i}) or (["1"] if poe_idx else [])
            disc = {"at": time.time(), "poe": poe_idx, "poe_groups": groups,
                    "ports": {i: {"name": str(names.get(f"{IFX}.1.{i}") or names.get(f"{IF}.2.{i}") or i),
                                  "descr": str(names.get(f"{IF}.2.{i}") or ""), "alias": str(alias.get(f"{IFX}.18.{i}") or ""),
                                  "mac": _mac_text(macs.get(f"{IF}.6.{i}"))}
                              for i in phys}}
            if "port names" in missing or "port descriptions" in missing:
                disc["at"] = time.time() - 6 * 3600 + 600  # try again in 10 minutes rather than 6 hours
        out["discovery"] = disc

        # Sophos RED interfaces (reds1, reds2...) always read as up, even with the RED unplugged, so the
        # bytes they've received are read too: a connected RED sends a keepalive every 15 seconds.
        reds = [i for i, meta in disc["ports"].items() if RED_PORT.match(meta["name"])]
        live = await timed("ports", get_many(s, [f"{c}.{i}" for i in disc["ports"]
                                                   for c in (f"{IF}.7", f"{IF}.8", f"{IFX}.15", f"{IF}.14", f"{IF}.20")]
                                             + [f"{c}.{i}" for i in reds for c in (f"{IFX}.6", f"{IF}.10")]))
        if disc["ports"] and not any(k.startswith(f"{IF}.8.") for k in live):
            raise SnmpError("no SNMP reply for the port states")
        for i, meta in disc["ports"].items():
            out["ports"].append({
                "index": int(i), "name": meta["name"], "descr": meta["descr"], "alias": meta["alias"], "mac": meta.get("mac") or "",
                "admin_up": live.get(f"{IF}.7.{i}") == 1, "up": live.get(f"{IF}.8.{i}") == 1,
                "speed_mbps": live.get(f"{IFX}.15.{i}"),
                "in_errors": live.get(f"{IF}.14.{i}"), "out_errors": live.get(f"{IF}.20.{i}"),
                **({"red": True, "in_octets": live.get(f"{IFX}.6.{i}") if live.get(f"{IFX}.6.{i}") is not None else live.get(f"{IF}.10.{i}")}
                   if i in reds else {})})
        out["ports"].sort(key=lambda p: p["index"])

        # PoE (POWER-ETHERNET-MIB), if the switch has it: only the columns used
        if disc.get("poe"):
            got = await timed("PoE", get_many(s, [f"{PSE}.{c}.{i}" for i in disc["poe"] for c in ("3", "6", "7", "10", "12", "13", "14")]
                                               + [f"{MAIN}.{c}.{g}" for g in disc["poe_groups"] for c in ("2", "3", "4", "5")]))
            ports = {i: {c: got.get(f"{PSE}.{c}.{i}") for c in ("3", "6", "7", "10", "12", "13", "14")} for i in disc["poe"]}
            mains = {g: {c: got.get(f"{MAIN}.{c}.{g}") for c in ("2", "3", "4", "5")} for g in disc["poe_groups"]}
            if got:
                m = next(iter(mains.values()), {})
                out["poe"] = {
                    "power_w": m.get("2"), "status": PSE_MAIN.get(m.get("3"), str(m.get("3") or "")),
                    "used_w": m.get("4"), "threshold_pct": m.get("5"),
                    "ports": sorted(({"index": int(idx.split(".")[-1]), "group": int(idx.split(".")[0]),
                                      "enabled": r.get("3") == 1, "state": PSE_DETECT.get(r.get("6"), str(r.get("6"))),
                                      "fault": r.get("6") in (4, 6), "priority": PRIORITY.get(r.get("7"), ""),
                                      "class": (r.get("10") - 1) if isinstance(r.get("10"), int) and r.get("10") > 0 else None,
                                      "denied": r.get("12") or 0, "overload": r.get("13") or 0, "short": r.get("14") or 0}
                                     for idx, r in ports.items() if "." in idx), key=lambda p: (p["group"], p["index"]))}

        # Buffalo TeraStation (BUFFALO-NAS-MIB)
        if out["object_id"].startswith("1.3.6.1.4.1.5227") or "terastation" in out["descr"].lower():
            nas = {"disks": [], "arrays": [], "errors": [], "info": {}, "unavailable": []}
            try:
                for idx, r in sorted(_cols(await s.walk(f"{BUFFALO}.2.1", timeout=max(timeout, 5))).items(), key=lambda kv: int(kv[0] or 0)):
                    st = r.get("2")
                    nas["disks"].append({"index": int(idx), "status": NAS_DISK.get(st, str(st)), "bad": st in NAS_DISK_BAD,
                                         "spare_missing": st == 7, "smart": _smart(r.get("5")),
                                         "model": str(r.get("30") or "").strip(), "capacity_gib": r.get("24")})
                for idx, r in sorted(_cols(await s.walk(f"{BUFFALO}.3.1", timeout=max(timeout, 5))).items(), key=lambda kv: int(kv[0] or 0)):
                    cap, used = r.get("5"), r.get("8")
                    nas["arrays"].append({"index": int(idx), "raid": NAS_RAID.get(r.get("2"), str(r.get("2"))),
                                          "configured": r.get("2") not in (1, -1, None),
                                          "capacity_gib": cap if isinstance(cap, int) and cap >= 0 else None,
                                          "used_gib": used if isinstance(used, int) and used >= 0 else None})
            except SnmpError as err:
                nas["error"] = f"couldn't read the disks and arrays: {err}"
            # The NAS builds these on request, so they can be slow: give them longer, ask for
            # fewer rows at a time, and don't alert if they don't come back.
            s.retries = 0
            try:
                errs = _cols(await s.walk(f"{BUFFALO}.4.1", timeout=8, per=10))
                for idx, r in sorted(errs.items()):
                    text = " ".join(str(v) for k, v in sorted(r.items(), key=lambda kv: int(kv[0])) if k != "1" and v not in (None, ""))
                    if text.strip():
                        nas["errors"].append(text.strip()[:200])
            except SnmpError:
                nas["unavailable"].append("errors")
            # Model and firmware are already in sysDescr, so the NAS's slow system-information table isn't read.
            s.retries = 1
            out["nas"] = nas

        # UPS: APC cards by their sysObjectID; others only if they look like a UPS, since some
        # switches stall when asked for things they don't have.
        import re
        oid, text = out["object_id"], f'{out["descr"]} {out["name"]}'
        ent = oid.split(".")[6] if oid.startswith("1.3.6.1.4.1.") and oid.count(".") >= 6 else ""
        reader = read_apc if ent == "318" else read_upsmib if (
            oid.startswith("1.3.6.1.2.1.33") or ent in UPS_ENTERPRISES or re.search(r"\bups\b", text, re.I)) else None
        # Printers: by maker (sysObjectID) or description; the Printer MIB is only asked for then
        if ent in PRINTER_ENTERPRISES or re.search(r"printer|laserjet|officejet|deskjet|jetdirect|brother|kyocera|ecosys|ricoh|xerox|"
                                                   r"lexmark|canon|imagerunner|i-sensys|epson|konica|bizhub|sharp|oki|samsung|toshiba|e-studio", text, re.I):
            got = await timed("Printer", read_printer(s))
            if got:
                out["printer"] = got
        # Sophos Firewall (SFOS: XG and XGS); not the older Sophos UTM, which is end of life
        if (oid.startswith("1.3.6.1.4.1.2604.5") or ent == "2604" and re.search(r"sfos|xgs?\b|firewall", text, re.I)
                or re.search(r"\bsfos\b|sophos (?:xgs?|firewall)", text, re.I)):
            got = await timed("VPN", read_sophos_vpn(s))
            if got:
                out["vpn"] = got
            got = await timed("Sophos", read_sophos(s, (prev or {}).get("sophos")))
            if got:
                out["sophos"] = got
                if (got.get("resources") or {}).get("mem_pct") is not None and out.get("mem_pct") is None:
                    out["mem_pct"] = got["resources"]["mem_pct"]   # for the memory graph, where HOST-RESOURCES has none
        # Each interface's addresses (IPv4 and IPv6), every 5 minutes
        got = await timed("addresses", read_addresses(s, prev))
        if got is not None:
            out["addresses"] = got
            out["addresses_at"] = (prev or {}).get("addresses_at", 0) if got is (prev or {}).get("addresses") else time.time()
        if oid.startswith("1.3.6.1.4.1.674.") or re.search(r"idrac|\bdrac\b|remote access controller", text, re.I):
            got = await timed("server health", read_dell(s, (prev or {}).get("dell")))
            if got:
                out["dell"] = got
        # Cisco and Juniper: CPU, memory, environment, stack, alarms and routing neighbours from their own MIBs
        nvv = netvendor.vendor(oid)
        if nvv:
            try:
                got = await timed(nvv.capitalize(), (netvendor.read_cisco if nvv == "cisco" else netvendor.read_juniper)(s))
            except SnmpError:
                got = None
            if got and len(got) > 1:
                out["netvendor"] = got
                cpu, mem = netvendor.load(got)   # their own MIBs say more than HOST-RESOURCES, where both answer
                if cpu is not None:
                    out["cpu_pct"] = cpu
                if mem is not None:
                    out["mem_pct"] = mem
        if reader:
            got = await timed("UPS", reader(s))
            if got:
                out["ups"] = got
            elif got == {} and ent == "318":  # no answer for the UPS's values
                out["ups"] = {"error": "the card didn't answer for the UPS's status"}
        out["requests"] = s.requests
        out["per"] = s.per
        out["timeouts"] = s.timeouts
        out["timing"] = timing
        out["missing"] = sorted(set(missing))
    out["took_ms"] = int((time.monotonic() - t0) * 1000)
    out["polled"] = time.time()
    return out


UPS_LIMITS = {"runtime_warn": 15, "runtime_crit": 5, "load_warn": 80, "load_crit": 95, "temp_warn": 40, "supply_warn": 10}
# printer error flags that need someone (low paper and low toner are left to the supply levels and trays)
PRINTER_ALERT = {"paper jam": "crit", "no paper": "warn", "door open": "warn", "offline": "warn", "service requested": "warn",
                 "supply missing": "warn", "output full": "warn", "input tray missing": "warn", "output tray missing": "warn", "no toner": "warn"}


def boot_time(d: dict, now: float | None = None) -> float | None:
    """When the device (or its SNMP service) last started, from the uptime in a poll."""
    up = d.get("uptime_s")
    if not isinstance(up, int):
        return None
    return (d.get("polled") or now or time.time()) - up


def evaluate(d: dict, watch: set[int], prev: dict | None, limits: dict | None = None,
             restart_ack: float | None = None, vpn_ignore: set[str] | None = None) -> tuple[str, list[dict]]:
    """Problems in a poll. Returns (worst level, items) with level ok / warn / crit.
    restart_ack: the start time of a restart someone acknowledged; it's no longer flagged.
    vpn_ignore: names of VPN connections (lower case) that never alert."""
    lim = {**UPS_LIMITS, **(limits or {})}
    items: list[dict] = []
    add = lambda level, what, detail="": items.append({"level": level, "what": what, "detail": detail})  # noqa: E731
    up = d.get("uptime_s")
    booted = boot_time(d)
    acked = bool(restart_ack and booted and abs(booted - restart_ack) < 300)
    if isinstance(up, int) and up < 3600 and not acked:
        add("warn", "Restarted", f"{max(1, up // 60)} min ago" + ("" if d.get("uptime_source") == "system"
                                                               else " (or its SNMP service did)"))
        items[-1]["ack"] = "restart"
    for p in d.get("ports") or []:
        if p["index"] not in watch:
            continue
        label = f"Port {p['name']}" + (f" ({p['alias']})" if p["alias"] else "")
        if p.get("red"):
            label = f"RED {p['name']}" + (f" ({p['alias']})" if p["alias"] else "")
            if not p["admin_up"]:
                add("warn", label, "disabled")
            elif p.get("rx_idle"):
                add("crit", label, "disconnected (nothing received since the last check)")
            continue
        if not p["admin_up"]:
            add("warn", label, "disabled")
        elif not p["up"]:
            add("crit", label, "down")
    poe = d.get("poe")
    if poe:
        if poe.get("status") and poe["status"] != "on":
            add("crit", "PoE", f"power supply {poe['status']}")
        if poe.get("power_w") and poe.get("used_w") is not None and poe.get("threshold_pct"):
            pct = poe["used_w"] * 100 / poe["power_w"]
            if pct >= poe["threshold_pct"]:
                add("warn", "PoE budget", f"{poe['used_w']} of {poe['power_w']} W ({pct:.0f}%)")
        before = {p["index"]: p for p in ((prev or {}).get("poe") or {}).get("ports") or []}
        for p in poe.get("ports") or []:
            if p["fault"]:
                add("crit", f"PoE port {p['index']}", p["state"])
            b = before.get(p["index"])
            if b:
                for k, word in (("overload", "overload"), ("short", "short circuit"), ("denied", "power denied")):
                    if (p.get(k) or 0) > (b.get(k) or 0):
                        add("warn", f"PoE port {p['index']}", word)
    nas = d.get("nas")
    if nas:
        if nas.get("error"):
            add("warn", "NAS", nas["error"])
        for k in nas.get("disks") or []:
            if k["bad"]:
                add("crit", f"Disk {k['index']}", k["status"])
            elif k["spare_missing"]:
                add("warn", f"Disk {k['index']}", "hot spare removed")
            if any(w in k["smart"].lower() for w in ("fail", "bad", "caution", "warn", "error")) and not k["bad"]:
                add("warn", f"Disk {k['index']} SMART", k["smart"])
        for a in nas.get("arrays") or []:
            if a["configured"] and a["capacity_gib"] and a["used_gib"] is not None:
                pct = a["used_gib"] * 100 / a["capacity_gib"]
                if pct >= 97:
                    add("crit", f"Array {a['index']}", f"{pct:.0f}% full")
                elif pct >= 90:
                    add("warn", f"Array {a['index']}", f"{pct:.0f}% full")
        for e in nas.get("errors") or []:
            add("warn", "NAS reports", e)
    prn = d.get("printer")
    if prn:
        for e in prn.get("errors") or []:
            if e in PRINTER_ALERT:
                add(PRINTER_ALERT[e], "Printer", e)
        for x in prn.get("supplies") or []:
            pct = x.get("pct")
            name = x.get("name") or x.get("type") or "supply"
            if pct is None:
                continue
            if x.get("receptacle"):  # a waste box: its level is the space left
                if pct <= lim.get("supply_warn", 10):
                    add("warn", name, "nearly full" if pct > 0 else "full")
            elif pct <= lim.get("supply_warn", 10):
                add("warn", name, f"{pct}% left" if pct > 0 else "empty")
    ups = d.get("ups")
    if ups and ups.get("error"):
        add("warn", "UPS", ups["error"])
    elif ups:
        if ups.get("on_battery"):
            add("crit", "UPS", "on battery" + (f" for {ups['on_battery_s'] // 60} min" if ups.get("on_battery_s") else "")
                + (f", {ups['runtime_min']} min left" if ups.get("runtime_min") is not None else ""))
        elif ups.get("off"):
            add("crit", "UPS", ups["output"] or "output off")
        elif ups.get("bypass"):
            add("warn", "UPS", f"{ups['output']}: not protecting the load")
        if ups.get("battery_low"):
            add("crit", "UPS battery", "low")
        elif ups.get("battery_fault"):
            add("crit", "UPS battery", ups["battery"])
        if ups.get("replace") or ups.get("bad_packs"):
            add("crit", "UPS battery", "needs replacing" + (f" ({ups['bad_packs']} bad pack(s))" if ups.get("bad_packs") else ""))
        if ups.get("self_test_failed"):
            when = ""
            if ups.get("self_test_date"):
                import datetime as _dt
                try:
                    when = " on " + _dt.date.fromisoformat(ups["self_test_date"]).strftime("%d %b %Y").lstrip("0")
                except ValueError:
                    pass
            add("crit", "UPS self-test", "failed" + when)
        rt = ups.get("runtime_min")
        if rt is not None and not ups.get("on_battery") and not ups.get("off"):
            if rt < lim["runtime_crit"]:
                add("crit", "UPS runtime", f"only {rt} min on battery")
            elif rt < lim["runtime_warn"]:
                add("warn", "UPS runtime", f"only {rt} min on battery")
        ld = ups.get("load_pct")
        if ld is not None:
            if ld >= lim["load_crit"]:
                add("crit", "UPS load", f"{ld}%")
            elif ld >= lim["load_warn"]:
                add("warn", "UPS load", f"{ld}%")
        t = ups.get("battery_temp_c")
        if t is not None and t >= lim["temp_warn"]:
            add("warn", "UPS battery", f"{t} °C")
        shown = {"on battery", "low battery", "battery depleted", "battery bad", "self-test failed", "on bypass", "test in progress"}
        for a in ups.get("alarms") or []:
            if a not in shown:
                add("crit" if a in ("output overloaded", "shutdown pending", "shutdown imminent", "charger failed",
                                    "general fault", "fan failure", "fuse failure", "output off", "UPS system off") else "warn", "UPS", a)
    dell = d.get("dell")
    if dell and dell.get("hw"):
        # Each sensor, disk and power supply on its own (iDRAC 7 and later), judged as an iLO's are
        parts = [(i["level"], i["what"], i["detail"], i["group"]) for i in ilolib.evaluate(dell["hw"])]
        parts += [("crit" if m["status"] in ("Critical", "Non-recoverable") else "warn", f"Memory {m['label']}", m["status"], "memory")
                  for m in (dell["hw"].get("memory") or {}).get("problems") or []]
        # The overall "System" status only when nothing more particular says why
        if any(g != "system" for *_, g in parts):
            parts = [x for x in parts if x[3] != "system"]
        for level, what, detail, _g in parts:
            add(level, what, detail)
    elif dell:
        for part, what in (("system", "Server health"), ("storage", "Storage health")):
            st = dell.get(part)
            if st in ("critical", "non-recoverable"):
                add("crit", what, st)
            elif st == "non-critical":
                add("warn", what, st)
        if dell.get("power") == "off":
            add("warn", "Server", "powered off")
    if d.get("netvendor"):
        netvendor.evaluate(d["netvendor"], add, {k: lim[k] for k in ("mem_warn", "cpu_warn") if k in lim})
    vpn = d.get("vpn")
    if vpn:
        ign = {x.lower() for x in vpn_ignore or ()}
        for v in vpn.get("tunnels") or []:
            if not v.get("active") or v["name"].lower() in ign:
                continue  # switched off in the firewall, or ignored here
            if v.get("partial"):
                add("warn", f"VPN {v['name']}", "partly up (some of its networks are down)")
            elif not v.get("up"):
                add("crit", f"VPN {v['name']}", "down")
    sf = d.get("sophos")
    if sf:   # 1.138.0-test.3: only what's clearly wrong; a service that's stopped may simply not be used (POP3, FTP)
        for x in sf.get("services") or []:
            if x["state"] in ("dead", "frozen"):
                add("warn", f"Service {x['name']}", x["state"])
        for p in (sf.get("health") or {}).get("psus") or []:
            if not p["up"]:
                add("crit", f"Power supply {p['index']}", "down")
        ha = sf.get("ha") or {}
        if ha.get("on") and "faulty" in (ha.get("state"), ha.get("peer")):
            add("warn", "HA", "this unit is faulty" if ha.get("state") == "faulty" else "the peer is faulty")
        dp = (sf.get("resources") or {}).get("disk_pct")
        if isinstance(dp, int) and dp >= 90:
            add("crit" if dp >= 95 else "warn", "Firewall disk", f"{dp}% full")
    worst = "crit" if any(i["level"] == "crit" for i in items) else "warn" if items else "ok"
    return worst, items
