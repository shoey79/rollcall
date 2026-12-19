"""A tiny SNMP v2c responder for the docs' demo: answers GET, GET-NEXT and GET-BULK from a dict of OIDs, so
Rollcall's own SNMP reader can poll a made-up UPS, printer or firewall exactly as it would a real one."""
from __future__ import annotations

import asyncio


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _len(len(body)) + body


def enc_int(v: int, tag: int = 0x02) -> bytes:
    if tag == 0x02:
        b = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True)
    else:   # Counter32, Gauge32, TimeTicks, Counter64: unsigned
        b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
        if b[0] & 0x80:
            b = b"\x00" + b
    return tlv(tag, b)


def enc_oid(oid: str) -> bytes:
    p = [int(x) for x in oid.strip(".").split(".")]
    body = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.insert(0, 0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(chunk)
    return tlv(0x06, body)


def dec(buf: bytes, i: int):
    tag = buf[i]
    n = buf[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big")
        i += k
    return tag, buf[i:i + n], i + n


def dec_oid(b: bytes) -> str:
    out = [b[0] // 40, b[0] % 40]
    n = 0
    for x in b[1:]:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


def key(oid: str):
    return [int(x) for x in oid.split(".")]


def value(v) -> bytes:
    """A value: int (INTEGER), str/bytes (OCTET STRING), ("oid", "1.3..."), ("ticks"|"gauge"|"counter"|"counter64", n)."""
    if isinstance(v, tuple):
        kind, x = v
        if kind == "oid":
            return enc_oid(x)
        return enc_int(int(x), {"counter": 0x41, "gauge": 0x42, "ticks": 0x43, "counter64": 0x46}[kind])
    if isinstance(v, bool):
        return enc_int(int(v))
    if isinstance(v, int):
        return enc_int(v)
    return tlv(0x04, v if isinstance(v, bytes) else str(v).encode())


class Device(asyncio.DatagramProtocol):
    def __init__(self, oids: dict):
        self.oids = {k.strip("."): v for k, v in oids.items()}
        self.order = sorted(self.oids, key=key)

    def connection_made(self, transport):
        self.t = transport

    def next_after(self, oid: str):
        k = key(oid)
        for o in self.order:
            if key(o) > k:
                return o
        return None

    def datagram_received(self, data, addr):
        try:
            _, msg, _ = dec(data, 0)
            _, ver, i = dec(msg, 0)
            _, comm, i = dec(msg, i)
            ptag, pdu, _ = dec(msg, i)
            _, rid, j = dec(pdu, 0)
            _, a, j = dec(pdu, j)
            _, b, j = dec(pdu, j)
            _, vbl, _ = dec(pdu, j)
            names, k = [], 0
            while k < len(vbl):
                _, vb, k = dec(vbl, k)
                _, o, _ = dec(vb, 0)
                names.append(dec_oid(o))
            out = []
            if ptag == 0xA0:      # GET
                for n in names:
                    out.append((n, value(self.oids[n]) if n in self.oids else b"\x80\x00"))
            elif ptag == 0xA1:    # GET-NEXT
                for n in names:
                    nx = self.next_after(n)
                    out.append((nx or n, value(self.oids[nx]) if nx else b"\x82\x00"))
            elif ptag == 0xA5:    # GET-BULK
                nonrep = int.from_bytes(a, "big")
                reps = max(1, int.from_bytes(b, "big"))
                for n in names[:nonrep]:
                    nx = self.next_after(n)
                    out.append((nx or n, value(self.oids[nx]) if nx else b"\x82\x00"))
                cur = names[nonrep:]
                for _ in range(reps):
                    if not cur:
                        break
                    nxt = []
                    for n in cur:
                        nx = self.next_after(n)
                        out.append((nx or n, value(self.oids[nx]) if nx else b"\x82\x00"))
                        nxt.append(nx or n)
                    cur = nxt
                    if all(o[1] == b"\x82\x00" for o in out[-len(cur):]):
                        break
            else:
                return
            vbs = b"".join(tlv(0x30, enc_oid(n) + v) for n, v in out)
            resp = tlv(0xA2, tlv(0x02, rid) + enc_int(0) + enc_int(0) + tlv(0x30, vbs))
            self.t.sendto(tlv(0x30, tlv(0x02, ver) + tlv(0x04, comm) + resp), addr)
        except Exception:  # noqa: BLE001  (a demo: ignore what it can't parse)
            return


async def serve(oids: dict, port: int, host: str = "127.0.0.1"):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(lambda: Device(oids), local_addr=(host, port))
    return transport


class Sip(asyncio.DatagramProtocol):
    """Answers SIP OPTIONS the way a Cisco ATA line does: 404 (no such number), with its User-Agent."""

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        req = data.decode("latin-1", "replace").split("\r\n")
        keep = [h for h in req[1:] if h.split(":", 1)[0].lower() in ("via", "from", "to", "call-id", "cseq")]
        resp = "\r\n".join(["SIP/2.0 404 Not Found", *keep, "User-Agent: Cisco/SPA122-1.4.1(SR5)", "Content-Length: 0", "", ""])
        self.t.sendto(resp.encode(), addr)


async def serve_sip(port: int, host: str = "127.0.0.1"):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(Sip, local_addr=(host, port))
    return transport
