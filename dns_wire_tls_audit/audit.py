"""DNS resolution/EDNS0/TTL policy auditor, loopback UDP mock server & RFC 6125 TLS policy checker."""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .wire import (
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    DNSWireError,
    EDNS0_SAFE_UDP_BYTES,
    TYPE_CNAME,
    TYPE_OPT,
    decode_dns_packet,
    encode_dns_packet,
)

ALLOWED_TLS_VERSIONS = {"TLSv1.2", "TLSv1.3"}
WEAK_CIPHER_SUBSTRINGS = ("RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "ADH", "AECDH")


@dataclass(frozen=True)
class PolicyFinding:
    code: str
    severity: str
    subject: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "subject": self.subject,
            "detail": self.detail,
        }


def audit_dns_packet_and_zone(
    raw_packet: Optional[bytes] = None,
    *,
    records: Optional[Sequence[DNSRecord]] = None,
    min_ttl: int = 30,
    max_ttl: int = 86_400,
    max_udp_bytes: int = EDNS0_SAFE_UDP_BYTES,
    max_cname_hops: int = 8,
) -> List[PolicyFinding]:
    """Audit a raw DNS wire packet and/or RR set for DoS pointers, EDNS0 fragmentation, CNAME loops & TTL bounds."""
    findings: List[PolicyFinding] = []
    all_records: List[DNSRecord] = list(records or [])

    if raw_packet is not None:
        try:
            pkt = decode_dns_packet(raw_packet)
        except DNSWireError as exc:
            return [PolicyFinding(exc.code, "critical", "<wire-packet>", exc.detail)]

        eff_limit = min(max_udp_bytes, pkt.edns_udp_size) if pkt.edns_udp_size else max_udp_bytes
        if len(raw_packet) > eff_limit and not pkt.tc:
            findings.append(
                PolicyFinding(
                    "EDNS0_UDP_TRUNCATION_RISK",
                    "high",
                    "<wire-packet>",
                    f"UDP payload {len(raw_packet)} bytes exceeds safe limit {eff_limit} bytes without TC=1",
                )
            )
        all_records.extend(pkt.answers)
        all_records.extend(pkt.authorities)

    # Check TTL bounds on non-OPT resource records
    cname_map: Dict[str, str] = {}
    for rec in all_records:
        if rec.rtype == TYPE_OPT:
            continue
        if rec.ttl < min_ttl or rec.ttl > max_ttl:
            findings.append(
                PolicyFinding(
                    "TTL_OUT_OF_BOUNDS",
                    "medium",
                    rec.name,
                    f"TTL {rec.ttl}s outside policy range [{min_ttl}s, {max_ttl}s]",
                )
            )
        if rec.rtype == TYPE_CNAME:
            cname_map[rec.name.lower().rstrip(".")] = rec.rdata.lower().rstrip(".")

    # Detect CNAME loops & excessive chain depth deterministically
    reported_loops: set = set()
    for start in sorted(cname_map):
        visited: List[str] = []
        visited_set: set = set()
        cur: Optional[str] = start
        while cur is not None and cur in cname_map:
            if cur in visited_set:
                cycle_start = visited.index(cur)
                cycle_nodes = tuple(sorted(visited[cycle_start:]))
                if cycle_nodes not in reported_loops:
                    reported_loops.add(cycle_nodes)
                    findings.append(
                        PolicyFinding(
                            "CNAME_LOOP",
                            "high",
                            start,
                            f"cyclic CNAME chain detected: {' -> '.join(visited[cycle_start:] + [cur])}",
                        )
                    )
                break
            visited.append(cur)
            visited_set.add(cur)
            if len(visited) > max_cname_hops:
                findings.append(
                    PolicyFinding(
                        "CNAME_CHAIN_TOO_DEEP",
                        "medium",
                        start,
                        f"CNAME chain depth exceeds {max_cname_hops} hops",
                    )
                )
                break
            cur = cname_map[cur]

    return findings


def matches_rfc6125_san(hostname: str, san_pattern: str) -> bool:
    """Strict RFC 6125 DNS-ID / single-label leftmost wildcard matching.

    - Exact case-insensitive match passes.
    - `*.example.org` matches `api.example.org`, NEVER `example.org` (apex) and
      NEVER `a.b.example.org` (multi-level subdomain).
    - Rejects partial wildcards (`a*.example.org`) and multi-wildcards (`*.*.example.org`).
    """
    host = hostname.strip().lower().rstrip(".")
    pat = san_pattern.strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if "*" not in pat:
        return host == pat

    pat_labels = pat.split(".")
    host_labels = host.split(".")
    # RFC 6125 §6.4.3: wildcard must be exact leftmost label '*' and at least 3 labels total (*.domain.tld)
    if len(pat_labels) < 3 or pat_labels[0] != "*":
        return False
    if any("*" in lbl for lbl in pat_labels[1:]):
        return False
    if len(host_labels) != len(pat_labels):
        return False
    return host_labels[1:] == pat_labels[1:]


@dataclass(frozen=True)
class TLSPolicyTarget:
    hostname: str
    san_dns_names: Tuple[str, ...]
    not_before_iso: str
    not_after_iso: str
    tls_version: str
    cipher_suite: str


def _parse_utc(iso_str: str) -> datetime:
    s = iso_str.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def audit_tls_policy(
    target: TLSPolicyTarget,
    *,
    now_iso: str = "2026-12-30T00:00:00Z",
    min_days_remaining: int = 14,
) -> List[PolicyFinding]:
    """Audit TLS protocol version, cipher suite, leaf cert validity, and RFC 6125 SAN matching."""
    findings: List[PolicyFinding] = []
    now_dt = _parse_utc(now_iso)
    nb_dt = _parse_utc(target.not_before_iso)
    na_dt = _parse_utc(target.not_after_iso)

    if not any(matches_rfc6125_san(target.hostname, san) for san in target.san_dns_names):
        findings.append(
            PolicyFinding(
                "TLS_SAN_WILDCARD_MISMATCH",
                "critical",
                target.hostname,
                f"hostname {target.hostname!r} not covered by SANs {list(target.san_dns_names)!r}",
            )
        )

    if now_dt < nb_dt:
        findings.append(
            PolicyFinding(
                "TLS_CERT_NOT_YET_VALID",
                "high",
                target.hostname,
                f"leaf cert not valid until {target.not_before_iso}",
            )
        )
    elif now_dt > na_dt:
        findings.append(
            PolicyFinding(
                "TLS_CERT_EXPIRED",
                "critical",
                target.hostname,
                f"leaf cert expired at {target.not_after_iso}",
            )
        )
    else:
        rem_days = (na_dt - now_dt).total_seconds() / 86400.0
        if rem_days < float(min_days_remaining):
            findings.append(
                PolicyFinding(
                    "TLS_CERT_EXPIRING_SOON",
                    "medium",
                    target.hostname,
                    f"leaf cert expires in {rem_days:.1f} days (< {min_days_remaining}d threshold)",
                )
            )

    if target.tls_version not in ALLOWED_TLS_VERSIONS:
        findings.append(
            PolicyFinding(
                "WEAK_TLS_VERSION",
                "critical",
                target.hostname,
                f"negotiated {target.tls_version!r} violates minimum TLSv1.2 policy",
            )
        )

    upper_cipher = target.cipher_suite.upper()
    if any(tok in upper_cipher for tok in WEAK_CIPHER_SUBSTRINGS) or upper_cipher.endswith("-SHA"):
        findings.append(
            PolicyFinding(
                "WEAK_TLS_CIPHER",
                "high",
                target.hostname,
                f"deprecated cipher suite {target.cipher_suite!r}",
            )
        )

    return findings


class LoopbackMockDNSServer:
    """Real local loopback (127.0.0.1:0) UDP DNS wire server for offline integration tests."""

    def __init__(self, zone: Dict[Tuple[str, int], List[DNSRecord]]) -> None:
        self._zone = {(k[0].lower().rstrip("."), k[1]): list(v) for k, v in zone.items()}
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.1)
        self.host, self.port = self._sock.getsockname()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self.queries_served = 0

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()

    def __enter__(self) -> "LoopbackMockDNSServer":
        self.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.stop()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                req = decode_dns_packet(raw)
            except DNSWireError:
                continue
            self.queries_served += 1
            ans: List[DNSRecord] = []
            rcode = 0
            if req.questions:
                q = req.questions[0]
                key = (q.qname.lower().rstrip("."), q.qtype)
                ans = list(self._zone.get(key, []))
                if not ans:
                    rcode = 3  # NXDOMAIN
            resp = DNSPacket(
                txid=req.txid,
                is_response=True,
                aa=True,
                rd=req.rd,
                ra=True,
                rcode=rcode,
                questions=req.questions,
                answers=tuple(ans),
                edns_udp_size=EDNS0_SAFE_UDP_BYTES if req.edns_udp_size is not None else None,
            )
            self._sock.sendto(encode_dns_packet(resp), addr)


def query_udp_dns(
    host: str,
    port: int,
    qname: str,
    qtype: int,
    *,
    txid: int = 0x1234,
    edns_udp_size: Optional[int] = EDNS0_SAFE_UDP_BYTES,
    timeout: float = 2.0,
) -> DNSPacket:
    """Send a real RFC 1035/6891 UDP wire query to a local loopback server and decode response."""
    pkt = DNSPacket(
        txid=txid,
        is_response=False,
        rd=True,
        questions=(DNSQuestion(qname=qname, qtype=qtype),),
        edns_udp_size=edns_udp_size,
    )
    wire = encode_dns_packet(pkt)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(wire, (host, port))
        resp_raw, _ = sock.recvfrom(4096)
    finally:
        sock.close()
    return decode_dns_packet(resp_raw)
