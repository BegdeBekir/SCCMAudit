"""DNS wire format (RFC 1035) for DNS, LLMNR (RFC 4795) and mDNS (RFC 6762): building queries, parsing messages with
name compression, and a small blocking UDP / TCP client."""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, OPT, AXFR, ANY = 1, 2, 5, 6, 12, 15, 16, 28, 33, 41, 252, 255
TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 41: "OPT", 252: "AXFR", 255: "ANY",
         250: "TSIG", 251: "IXFR", 48: "DNSKEY", 46: "RRSIG", 43: "DS", 47: "NSEC", 99: "SPF", 13: "HINFO"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "NOTAUTH"}


class DNSError(ValueError):
    pass


@dataclass
class RR:
    name: str
    type: int
    cls: int
    ttl: int
    data: object
    raw: bytes = b""

    @property
    def type_name(self) -> str:
        return TYPES.get(self.type, str(self.type))


@dataclass
class Message:
    id: int
    flags: int
    questions: list = field(default_factory=list)   # [(name, type, class)]
    answers: list = field(default_factory=list)
    authority: list = field(default_factory=list)
    additional: list = field(default_factory=list)

    @property
    def is_response(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def opcode(self) -> int:
        return (self.flags >> 11) & 0xF

    @property
    def rcode(self) -> int:
        return self.flags & 0xF

    @property
    def rcode_name(self) -> str:
        return RCODES.get(self.rcode, str(self.rcode))

    @property
    def aa(self) -> bool:
        return bool(self.flags & 0x0400)

    @property
    def tc(self) -> bool:
        return bool(self.flags & 0x0200)

    @property
    def ra(self) -> bool:
        return bool(self.flags & 0x0080)

    @property
    def records(self) -> list:
        return self.answers + self.authority + self.additional


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        if not label:
            continue
        b = label.encode("idna") if any(ord(ch) > 127 for ch in label) else label.encode()
        if len(b) > 63:
            raise DNSError("label too long")
        out += bytes([len(b)]) + b
    return out + b"\x00"


def read_name(data: bytes, p: int, depth: int = 0) -> tuple[str, int]:
    labels, jumped, end = [], False, p
    for _ in range(128):
        if p >= len(data):
            raise DNSError("truncated name")
        n = data[p]
        if n & 0xC0 == 0xC0:
            if p + 1 >= len(data) or depth > 16:
                raise DNSError("bad pointer")
            ptr = ((n & 0x3F) << 8) | data[p + 1]
            if not jumped:
                end = p + 2
            jumped = True
            if ptr >= len(data):
                raise DNSError("bad pointer")
            p = ptr
            depth += 1
            continue
        if n == 0:
            if not jumped:
                end = p + 1
            return ".".join(labels), end
        labels.append(data[p + 1:p + 1 + n].decode("latin-1"))
        p += 1 + n
    raise DNSError("name loop")


def query(name: str, qtype: int = A, tid: Optional[int] = None, rd: bool = True, qclass: int = 1, edns: int = 0) -> bytes:
    tid = tid if tid is not None else int.from_bytes(os.urandom(2), "big")
    flags = 0x0100 if rd else 0
    ar = 1 if edns else 0
    out = struct.pack(">HHHHHH", tid, flags, 1, 0, 0, ar) + encode_name(name) + struct.pack(">HH", qtype, qclass)
    if edns:
        out += b"\x00" + struct.pack(">HHIH", OPT, edns, 0, 0)
    return out


def _rdata(data: bytes, p: int, t: int, n: int):
    raw = data[p:p + n]
    try:
        if t == A and n == 4:
            return socket.inet_ntoa(raw)
        if t == AAAA and n == 16:
            return str(ipaddress.IPv6Address(raw))
        if t in (NS, CNAME, PTR):
            return read_name(data, p)[0]
        if t == MX:
            return (struct.unpack(">H", raw[:2])[0], read_name(data, p + 2)[0])
        if t == SRV:
            pr, w, port = struct.unpack(">HHH", raw[:6])
            return (pr, w, port, read_name(data, p + 6)[0])
        if t == SOA:
            mname, q = read_name(data, p)
            rname, q = read_name(data, q)
            return (mname, rname) + struct.unpack(">IIIII", data[q:q + 20])
        if t == TXT:
            out, q = [], 0
            while q < n:
                ln = raw[q]
                out.append(raw[q + 1:q + 1 + ln].decode("utf-8", "replace"))
                q += 1 + ln
            return out
    except (DNSError, struct.error, IndexError, ValueError):
        pass
    return raw


def parse(data: bytes) -> Message:
    if len(data) < 12:
        raise DNSError("short message")
    tid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", data[:12])
    m = Message(tid, flags)
    p = 12
    try:
        for _ in range(qd):
            name, p = read_name(data, p)
            t, c = struct.unpack(">HH", data[p:p + 4])
            p += 4
            m.questions.append((name, t, c))
        for count, bucket in ((an, m.answers), (ns, m.authority), (ar, m.additional)):
            for _ in range(count):
                name, p = read_name(data, p)
                t, c, ttl, n = struct.unpack(">HHIH", data[p:p + 10])
                p += 10
                if p + n > len(data):
                    raise DNSError("truncated record")
                bucket.append(RR(name, t, c, ttl, _rdata(data, p, t, n), data[p:p + n]))
                p += n
    except struct.error as e:
        raise DNSError("truncated message") from e
    return m


def udp(host: str, data: bytes, port: int = 53, timeout: float = 3.0, src_port: int = 0) -> Optional[bytes]:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        if src_port:
            s.bind(("", src_port))
        s.sendto(data, (host, port))
        while True:
            r, _ = s.recvfrom(65535)
            if r[:2] == data[:2]:
                return r
    except (OSError, socket.timeout):
        return None
    finally:
        s.close()


def tcp_messages(host: str, data: bytes, port: int = 53, timeout: float = 5.0, max_messages: int = 10000, max_bytes: int = 64 << 20):
    """Sends one length-prefixed query over TCP and yields every response message (several for AXFR)."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        s.sendall(struct.pack(">H", len(data)) + data)
        total = 0
        for _ in range(max_messages):
            hdr = _recv(s, 2)
            if not hdr:
                return
            n = struct.unpack(">H", hdr)[0]
            body = _recv(s, n)
            if body is None:
                return
            total += n
            yield body
            if total > max_bytes:
                return
    finally:
        s.close()


def _recv(s, n: int) -> Optional[bytes]:
    buf = b""
    while len(buf) < n:
        try:
            chunk = s.recv(n - len(buf))
        except (OSError, socket.timeout):
            return None
        if not chunk:
            return None
        buf += chunk
    return buf


def resolve(server: str, name: str, qtype: int = A, timeout: float = 3.0, port: int = 53) -> Optional[Message]:
    r = udp(server, query(name, qtype), port, timeout)
    try:
        return parse(r) if r else None
    except DNSError:
        return None


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer
