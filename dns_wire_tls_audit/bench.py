"""Live 50,000-packet DNS wire benchmark, loopback UDP check & 8/8 security defect matrix."""

from __future__ import annotations

import struct
import time
from typing import Any, Dict, List

from .audit import (
    LoopbackMockDNSServer,
    TLSPolicyTarget,
    audit_dns_packet_and_zone,
    audit_tls_policy,
    query_udp_dns,
)
from .wire import (
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    EDNS0_SAFE_UDP_BYTES,
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_TXT,
    decode_dns_packet,
    encode_dns_packet,
)


def _pct(sorted_vals: List[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = int(round((p / 100.0) * (len(sorted_vals) - 1)))
    return sorted_vals[max(0, min(len(sorted_vals) - 1, idx))]


def run_planted_8_security_matrix() -> Dict[str, Any]:
    """Verify 8/8 (100.0%) detection across planted DNS wire, zone & TLS policy defects."""
    checks: Dict[str, bool] = {}

    # 1. DNS compression pointer cycle (offset 12 points back to 12: 0xC00C)
    loop_pkt = struct.pack("!HHHHHH", 0xBEEF, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    f1 = audit_dns_packet_and_zone(loop_pkt)
    checks["dns_compression_pointer_loop"] = any(f.code == "DNS_POINTER_LOOP" for f in f1)

    # 2. Out-of-bounds compression pointer (points to offset 999 inside 18-byte packet)
    oob_pkt = struct.pack("!HHHHHH", 0xCAFE, 0x8180, 1, 0, 0, 0) + struct.pack("!H", 0xC000 | 999) + b"\x00\x01\x00\x01"
    f2 = audit_dns_packet_and_zone(oob_pkt)
    checks["dns_pointer_out_of_bounds"] = any(f.code == "DNS_POINTER_OOB" for f in f2)

    # 3. EDNS0 UDP response > 1,232 bytes without TC=1 truncation flag
    big_txts = tuple(
        DNSRecord("blob.example.org", TYPE_TXT, ttl=300, rdata=("A" * 220)) for _ in range(7)
    )
    big_pkt = encode_dns_packet(
        DNSPacket(
            txid=0x4444,
            is_response=True,
            tc=False,
            questions=(DNSQuestion("blob.example.org", TYPE_TXT),),
            answers=big_txts,
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        )
    )
    f3 = audit_dns_packet_and_zone(big_pkt)
    checks["edns0_udp_truncation_gt_1232b"] = len(big_pkt) > EDNS0_SAFE_UDP_BYTES and any(
        f.code == "EDNS0_UDP_TRUNCATION_RISK" for f in f3
    )

    # 4. CNAME resolution loop (a -> b -> c -> a)
    cname_loop = [
        DNSRecord("a.example.org", TYPE_CNAME, ttl=300, rdata="b.example.org"),
        DNSRecord("b.example.org", TYPE_CNAME, ttl=300, rdata="c.example.org"),
        DNSRecord("c.example.org", TYPE_CNAME, ttl=300, rdata="a.example.org"),
    ]
    f4 = audit_dns_packet_and_zone(records=cname_loop)
    checks["cname_resolution_loop"] = any(f.code == "CNAME_LOOP" for f in f4)

    # 5. TTL clamping violations (TTL=5s < 30s and TTL=604800s > 86400s)
    ttl_bad = [
        DNSRecord("short.example.org", TYPE_A, ttl=5, rdata="198.51.100.10"),
        DNSRecord("stale.example.org", TYPE_A, ttl=604800, rdata="198.51.100.11"),
    ]
    f5 = audit_dns_packet_and_zone(records=ttl_bad)
    checks["ttl_clamping_violation"] = sum(1 for f in f5 if f.code == "TTL_OUT_OF_BOUNDS") == 2

    # 6. RFC 6125 TLS SAN wildcard mismatch (multi-level a.b.api.example.org vs *.api.example.org)
    f6 = audit_tls_policy(
        TLSPolicyTarget(
            hostname="a.b.api.example.org",
            san_dns_names=("*.api.example.org",),
            not_before_iso="2026-01-01T00:00:00Z",
            not_after_iso="2027-06-01T00:00:00Z",
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
        ),
        now_iso="2026-12-30T00:00:00Z",
    )
    checks["tls_san_wildcard_mismatch"] = any(f.code == "TLS_SAN_WILDCARD_MISMATCH" for f in f6)

    # 7. Expired leaf certificate
    f7 = audit_tls_policy(
        TLSPolicyTarget(
            hostname="v1.api.example.org",
            san_dns_names=("*.api.example.org",),
            not_before_iso="2025-01-01T00:00:00Z",
            not_after_iso="2026-11-01T00:00:00Z",
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
        ),
        now_iso="2026-12-30T00:00:00Z",
    )
    checks["tls_leaf_cert_expired"] = any(f.code == "TLS_CERT_EXPIRED" for f in f7)

    # 8. Weak TLS protocol version (< TLSv1.2)
    f8 = audit_tls_policy(
        TLSPolicyTarget(
            hostname="v1.api.example.org",
            san_dns_names=("*.api.example.org",),
            not_before_iso="2026-01-01T00:00:00Z",
            not_after_iso="2027-06-01T00:00:00Z",
            tls_version="TLSv1.1",
            cipher_suite="TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        now_iso="2026-12-30T00:00:00Z",
    )
    checks["weak_tls_protocol_lt_1_2"] = any(f.code == "WEAK_TLS_VERSION" for f in f8) and any(
        f.code == "WEAK_TLS_CIPHER" for f in f8
    )

    # Clean control check: 0 false positives on valid DNS + TLSv1.3 policy
    clean_dns = encode_dns_packet(
        DNSPacket(
            txid=0x1001,
            is_response=True,
            questions=(DNSQuestion("v1.api.example.org", TYPE_A),),
            answers=(DNSRecord("v1.api.example.org", TYPE_A, ttl=300, rdata="198.51.100.20"),),
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        )
    )
    clean_tls = audit_tls_policy(
        TLSPolicyTarget(
            hostname="v1.api.example.org",
            san_dns_names=("*.api.example.org",),
            not_before_iso="2026-01-01T00:00:00Z",
            not_after_iso="2027-06-01T00:00:00Z",
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
        ),
        now_iso="2026-12-30T00:00:00Z",
    )
    clean_fp = len(audit_dns_packet_and_zone(clean_dns)) + len(clean_tls)

    caught = sum(1 for v in checks.values() if v)
    return {
        "caught": caught,
        "total": len(checks),
        "catch_rate_pct": round((caught / len(checks)) * 100.0, 2),
        "clean_false_positives": clean_fp,
        "checks": checks,
    }


def run_benchmark(packets: int = 50_000, loopback_queries: int = 100) -> Dict[str, Any]:
    """Benchmark 50,000 RFC 1035/6891 wire encode+decode cycles, loopback UDP & 8/8 defect matrix."""
    templates = [
        DNSPacket(
            txid=0x1000,
            is_response=True,
            aa=True,
            ra=True,
            questions=(DNSQuestion("api.edge.example.org", TYPE_A),),
            answers=(
                DNSRecord("api.edge.example.org", TYPE_CNAME, ttl=300, rdata="lb01.edge.example.org"),
                DNSRecord("lb01.edge.example.org", TYPE_A, ttl=300, rdata="198.51.100.42"),
            ),
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        ),
        DNSPacket(
            txid=0x2000,
            is_response=True,
            aa=True,
            ra=True,
            questions=(DNSQuestion("cdn.edge.example.org", TYPE_AAAA),),
            answers=(
                DNSRecord("cdn.edge.example.org", TYPE_AAAA, ttl=600, rdata="2001:db8::42"),
            ),
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        ),
        DNSPacket(
            txid=0x3000,
            is_response=True,
            aa=True,
            ra=True,
            questions=(DNSQuestion("spf.edge.example.org", TYPE_TXT),),
            answers=(
                DNSRecord("spf.edge.example.org", TYPE_TXT, ttl=900, rdata="v=policy1 edge-region=us-east"),
            ),
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        ),
    ]
    pre_encoded = [encode_dns_packet(p, compress=True) for p in templates]
    n_tpl = len(templates)

    # 1. Wire encode throughput (50,000 packets)
    t_enc0 = time.perf_counter()
    enc_bytes = 0
    for i in range(packets):
        wire = encode_dns_packet(templates[i % n_tpl], compress=True)
        enc_bytes += len(wire)
    enc_ms = (time.perf_counter() - t_enc0) * 1000.0

    # 2. Hardened wire decode throughput + latency samples (50,000 packets)
    sample_stride = max(1, packets // 5000)
    lat_us: List[float] = []
    t_dec0 = time.perf_counter()
    decoded_answers = 0
    for i in range(packets):
        raw = pre_encoded[i % n_tpl]
        if i % sample_stride == 0:
            c0 = time.perf_counter_ns()
            pkt = decode_dns_packet(raw)
            lat_us.append((time.perf_counter_ns() - c0) / 1000.0)
        else:
            pkt = decode_dns_packet(raw)
        decoded_answers += len(pkt.answers)
    dec_ms = (time.perf_counter() - t_dec0) * 1000.0
    lat_us.sort()

    # 3. Live local loopback 127.0.0.1 UDP mock DNS round-trip test
    zone = {
        ("api.edge.example.org", TYPE_A): [
            DNSRecord("api.edge.example.org", TYPE_A, ttl=300, rdata="198.51.100.42")
        ],
        ("cdn.edge.example.org", TYPE_AAAA): [
            DNSRecord("cdn.edge.example.org", TYPE_AAAA, ttl=600, rdata="2001:db8::42")
        ],
    }
    loopback_ok = 0
    t_udp0 = time.perf_counter()
    with LoopbackMockDNSServer(zone) as srv:
        for i in range(loopback_queries):
            if (i & 1) == 0:
                resp = query_udp_dns(srv.host, srv.port, "api.edge.example.org", TYPE_A, txid=0x5000 + i)
                if resp.rcode == 0 and resp.answers and resp.answers[0].rdata == "198.51.100.42":
                    loopback_ok += 1
            else:
                resp = query_udp_dns(srv.host, srv.port, "cdn.edge.example.org", TYPE_AAAA, txid=0x5000 + i)
                if resp.rcode == 0 and resp.answers and resp.answers[0].rdata == "2001:db8::42":
                    loopback_ok += 1
    udp_ms = (time.perf_counter() - t_udp0) * 1000.0

    # 4. Planted 8/8 security defect matrix
    matrix = run_planted_8_security_matrix()

    return {
        "packets": packets,
        "wire_encode": {
            "total_ms": round(enc_ms, 3),
            "packets_per_sec": round(packets / (enc_ms / 1000.0), 1),
            "total_wire_bytes": enc_bytes,
        },
        "wire_decode": {
            "total_ms": round(dec_ms, 3),
            "packets_per_sec": round(packets / (dec_ms / 1000.0), 1),
            "decoded_answers": decoded_answers,
            "p50_us": round(_pct(lat_us, 50.0), 3),
            "p99_us": round(_pct(lat_us, 99.0), 3),
        },
        "loopback_udp_verification": {
            "queries": loopback_queries,
            "passed": loopback_ok,
            "elapsed_ms": round(udp_ms, 3),
        },
        "planted_security_matrix": matrix,
    }
