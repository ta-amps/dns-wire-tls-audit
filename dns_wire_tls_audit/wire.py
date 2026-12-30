"""Hardened RFC 1035 / RFC 6891 DNS wire-format binary encoder and decoder.

Protects against classic wire-format DoS vulnerabilities:
  - DNS_POINTER_LOOP: cyclic compression pointers (self or mutual loops)
  - DNS_POINTER_OOB: out-of-bounds compression pointer offsets
  - DNS_TRUNCATED_PACKET: short headers or truncated RR RDATA
  - DNS_INVALID_LABEL_TYPE: reserved 0x40/0x80 label prefix bits
  - DNS_NAME_TOO_LONG: decoded FQDN exceeding RFC 1035 255-octet cap
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

TYPE_A = 1
TYPE_NS = 2
TYPE_CNAME = 5
TYPE_MX = 15
TYPE_TXT = 16
TYPE_AAAA = 28
TYPE_OPT = 41  # RFC 6891 EDNS0

CLASS_IN = 1
EDNS0_SAFE_UDP_BYTES = 1232  # DNS Flag Day 2020 IPv6-safe UDP payload size

TYPE_NAMES: Dict[int, str] = {
    TYPE_A: "A",
    TYPE_NS: "NS",
    TYPE_CNAME: "CNAME",
    TYPE_MX: "MX",
    TYPE_TXT: "TXT",
    TYPE_AAAA: "AAAA",
    TYPE_OPT: "OPT",
}
NAME_TO_TYPE: Dict[str, int] = {v: k for k, v in TYPE_NAMES.items()}


class DNSWireError(ValueError):
    """Structured DNS wire-format decode/encode failure with machine-readable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


@dataclass(frozen=True)
class DNSQuestion:
    qname: str
    qtype: int = TYPE_A
    qclass: int = CLASS_IN


@dataclass(frozen=True)
class DNSRecord:
    name: str
    rtype: int
    rclass: int = CLASS_IN
    ttl: int = 300
    rdata: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "type": TYPE_NAMES.get(self.rtype, str(self.rtype)),
            "class": self.rclass,
            "ttl": self.ttl,
            "rdata": self.rdata,
        }


@dataclass(frozen=True)
class DNSPacket:
    txid: int
    is_response: bool = False
    opcode: int = 0
    aa: bool = False
    tc: bool = False
    rd: bool = True
    ra: bool = False
    rcode: int = 0
    questions: Tuple[DNSQuestion, ...] = ()
    answers: Tuple[DNSRecord, ...] = ()
    authorities: Tuple[DNSRecord, ...] = ()
    additionals: Tuple[DNSRecord, ...] = ()
    edns_udp_size: Optional[int] = None
    wire_bytes: int = 0


def _encode_name(name: str, buf: bytearray, compress_map: Optional[Dict[str, int]]) -> None:
    clean = name.strip(".")
    if not clean:
        buf.append(0)
        return
    labels = clean.split(".")
    total_octets = 1
    for lbl in labels:
        enc = lbl.encode("ascii")
        if not enc or len(enc) > 63:
            raise DNSWireError("DNS_INVALID_LABEL", f"label {lbl!r} length must be 1..63")
        total_octets += 1 + len(enc)
    if total_octets > 255:
        raise DNSWireError("DNS_NAME_TOO_LONG", f"domain name exceeds 255 octets: {name!r}")

    for idx in range(len(labels)):
        suffix = ".".join(labels[idx:]).lower()
        if compress_map is not None and suffix in compress_map:
            ptr = compress_map[suffix]
            if ptr < 0x3FFF:
                buf.extend(struct.pack("!H", 0xC000 | ptr))
                return
        if compress_map is not None and len(buf) < 0x3FFF:
            compress_map[suffix] = len(buf)
        raw_lbl = labels[idx].encode("ascii")
        buf.append(len(raw_lbl))
        buf.extend(raw_lbl)
    buf.append(0)


def _decode_name(data: bytes, offset: int, max_jumps: int = 32) -> Tuple[str, int]:
    """Decode RFC 1035 domain name with strict cycle, OOB, and length guards."""
    n = len(data)
    labels: List[str] = []
    pos = offset
    next_pos = offset
    jumped = False
    jumps = 0
    seen_offsets: Set[int] = set()
    wire_len = 0

    while True:
        if pos >= n:
            raise DNSWireError("DNS_TRUNCATED_PACKET", f"unexpected EOF while decoding name at offset {pos}")
        if pos in seen_offsets:
            raise DNSWireError("DNS_POINTER_LOOP", f"compression pointer cycle detected at offset {pos}")
        seen_offsets.add(pos)

        length = data[pos]
        if length == 0:
            if not jumped:
                next_pos = pos + 1
            break

        prefix = length & 0xC0
        if prefix == 0xC0:
            if pos + 1 >= n:
                raise DNSWireError("DNS_TRUNCATED_PACKET", f"truncated compression pointer at offset {pos}")
            ptr = ((length & 0x3F) << 8) | data[pos + 1]
            if ptr >= n:
                raise DNSWireError("DNS_POINTER_OOB", f"compression pointer {ptr} >= packet length {n}")
            if not jumped:
                next_pos = pos + 2
                jumped = True
            jumps += 1
            if jumps > max_jumps or ptr in seen_offsets:
                raise DNSWireError("DNS_POINTER_LOOP", f"compression pointer loop targeting offset {ptr}")
            pos = ptr
            continue

        if prefix != 0:
            raise DNSWireError("DNS_INVALID_LABEL_TYPE", f"reserved label bits 0x{prefix:02x} at offset {pos}")

        end = pos + 1 + length
        if end > n:
            raise DNSWireError("DNS_TRUNCATED_PACKET", f"label at offset {pos} extends past EOF ({end} > {n})")
        wire_len += 1 + length
        if wire_len + 1 > 255:
            raise DNSWireError("DNS_NAME_TOO_LONG", "decoded domain name exceeds 255 octets")

        try:
            labels.append(data[pos + 1 : end].decode("ascii"))
        except UnicodeDecodeError as exc:
            raise DNSWireError("DNS_INVALID_LABEL", f"non-ASCII label bytes at offset {pos}: {exc}") from exc
        pos = end

    return (".".join(labels) if labels else "."), next_pos


def _encode_rdata(rec: DNSRecord, buf: bytearray, compress_map: Optional[Dict[str, int]]) -> bytes:
    if rec.rtype == TYPE_A:
        return ipaddress.IPv4Address(rec.rdata).packed
    if rec.rtype == TYPE_AAAA:
        return ipaddress.IPv6Address(rec.rdata).packed
    if rec.rtype in (TYPE_CNAME, TYPE_NS):
        tmp = bytearray()
        # Encode domain name uncompressed inside RDATA or with direct suffix pointers
        _encode_name(rec.rdata, tmp, None)
        return bytes(tmp)
    if rec.rtype == TYPE_MX:
        pref_s, host = rec.rdata.split(None, 1)
        tmp = bytearray(struct.pack("!H", int(pref_s)))
        _encode_name(host, tmp, None)
        return bytes(tmp)
    if rec.rtype == TYPE_TXT:
        raw = rec.rdata.encode("utf-8")
        out = bytearray()
        for i in range(0, max(1, len(raw)), 255):
            chunk = raw[i : i + 255]
            out.append(len(chunk))
            out.extend(chunk)
        return bytes(out)
    if rec.rtype == TYPE_OPT:
        return b""
    return rec.rdata.encode("utf-8")


def _decode_rdata(data: bytes, rtype: int, rdata_start: int, rdlength: int) -> str:
    end = rdata_start + rdlength
    if end > len(data):
        raise DNSWireError("DNS_TRUNCATED_PACKET", f"RDATA truncated ({end} > {len(data)})")
    raw = data[rdata_start:end]
    if rtype == TYPE_A:
        if rdlength != 4:
            raise DNSWireError("DNS_INVALID_RDATA", f"A record requires 4 bytes, got {rdlength}")
        return str(ipaddress.IPv4Address(raw))
    if rtype == TYPE_AAAA:
        if rdlength != 16:
            raise DNSWireError("DNS_INVALID_RDATA", f"AAAA record requires 16 bytes, got {rdlength}")
        return str(ipaddress.IPv6Address(raw))
    if rtype in (TYPE_CNAME, TYPE_NS):
        target, _ = _decode_name(data, rdata_start)
        return target
    if rtype == TYPE_MX:
        if rdlength < 3:
            raise DNSWireError("DNS_INVALID_RDATA", "MX record RDATA too short")
        pref = struct.unpack("!H", raw[:2])[0]
        target, _ = _decode_name(data, rdata_start + 2)
        return f"{pref} {target}"
    if rtype == TYPE_TXT:
        parts: List[str] = []
        pos = 0
        while pos < rdlength:
            tlen = raw[pos]
            pos += 1
            if pos + tlen > rdlength:
                raise DNSWireError("DNS_TRUNCATED_PACKET", "TXT string chunk extends past RDLENGTH")
            parts.append(raw[pos : pos + tlen].decode("utf-8", errors="replace"))
            pos += tlen
        return "".join(parts)
    if rtype == TYPE_OPT:
        return f"edns0-opt({rdlength}B)"
    return raw.hex()


def encode_dns_packet(pkt: DNSPacket, *, compress: bool = True) -> bytes:
    """Serialize a DNSPacket into RFC 1035 / RFC 6891 binary wire bytes."""
    flags = (
        ((1 if pkt.is_response else 0) << 15)
        | ((pkt.opcode & 0xF) << 11)
        | ((1 if pkt.aa else 0) << 10)
        | ((1 if pkt.tc else 0) << 9)
        | ((1 if pkt.rd else 0) << 8)
        | ((1 if pkt.ra else 0) << 7)
        | (pkt.rcode & 0xF)
    )
    additionals = list(pkt.additionals)
    if pkt.edns_udp_size is not None and not any(r.rtype == TYPE_OPT for r in additionals):
        additionals.append(DNSRecord(name=".", rtype=TYPE_OPT, rclass=pkt.edns_udp_size, ttl=0, rdata=""))

    buf = bytearray(
        struct.pack(
            "!HHHHHH",
            pkt.txid & 0xFFFF,
            flags,
            len(pkt.questions),
            len(pkt.answers),
            len(pkt.authorities),
            len(additionals),
        )
    )
    cmap: Optional[Dict[str, int]] = {} if compress else None

    for q in pkt.questions:
        _encode_name(q.qname, buf, cmap)
        buf.extend(struct.pack("!HH", q.qtype, q.qclass))

    for section in (pkt.answers, pkt.authorities, additionals):
        for rec in section:
            if rec.rtype == TYPE_OPT:
                buf.append(0)
                buf.extend(struct.pack("!HHIH", TYPE_OPT, rec.rclass & 0xFFFF, rec.ttl & 0xFFFFFFFF, 0))
                continue
            _encode_name(rec.name, buf, cmap)
            rd = _encode_rdata(rec, buf, cmap)
            buf.extend(struct.pack("!HHIH", rec.rtype, rec.rclass, rec.ttl & 0xFFFFFFFF, len(rd)))
            buf.extend(rd)

    return bytes(buf)


def decode_dns_packet(data: bytes) -> DNSPacket:
    """Decode RFC 1035 / RFC 6891 binary wire bytes with strict DoS protection."""
    if len(data) < 12:
        raise DNSWireError("DNS_TRUNCATED_PACKET", f"packet too short for 12-byte header ({len(data)} bytes)")

    txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    pos = 12
    questions: List[DNSQuestion] = []
    for _ in range(qdcount):
        qname, pos = _decode_name(data, pos)
        if pos + 4 > len(data):
            raise DNSWireError("DNS_TRUNCATED_PACKET", "truncated question QTYPE/QCLASS")
        qtype, qclass = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        questions.append(DNSQuestion(qname=qname, qtype=qtype, qclass=qclass))

    def _read_rrs(count: int) -> Tuple[List[DNSRecord], Optional[int]]:
        nonlocal pos
        out: List[DNSRecord] = []
        edns_size: Optional[int] = None
        for _ in range(count):
            name, pos = _decode_name(data, pos)
            if pos + 10 > len(data):
                raise DNSWireError("DNS_TRUNCATED_PACKET", "truncated resource record fixed fields")
            rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", data[pos : pos + 10])
            pos += 10
            if pos + rdlength > len(data):
                raise DNSWireError("DNS_TRUNCATED_PACKET", f"RR RDATA extends past EOF ({pos + rdlength} > {len(data)})")
            rdata = _decode_rdata(data, rtype, pos, rdlength)
            pos += rdlength
            if rtype == TYPE_OPT:
                edns_size = rclass
            out.append(DNSRecord(name=name, rtype=rtype, rclass=rclass, ttl=ttl, rdata=rdata))
        return out, edns_size

    answers, _ = _read_rrs(ancount)
    authorities, _ = _read_rrs(nscount)
    additionals, edns_udp = _read_rrs(arcount)

    return DNSPacket(
        txid=txid,
        is_response=bool((flags >> 15) & 1),
        opcode=(flags >> 11) & 0xF,
        aa=bool((flags >> 10) & 1),
        tc=bool((flags >> 9) & 1),
        rd=bool((flags >> 8) & 1),
        ra=bool((flags >> 7) & 1),
        rcode=flags & 0xF,
        questions=tuple(questions),
        answers=tuple(answers),
        authorities=tuple(authorities),
        additionals=tuple(additionals),
        edns_udp_size=edns_udp,
        wire_bytes=len(data),
    )
