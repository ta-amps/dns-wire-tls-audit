"""Command-line interface for dns-wire-tls-audit."""

from __future__ import annotations

import argparse
import json
from typing import List, Optional

from .audit import TLSPolicyTarget, audit_dns_packet_and_zone, audit_tls_policy
from .bench import run_benchmark
from .wire import decode_dns_packet


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dns-wire-tls-audit",
        description="RFC 1035/6891 DNS wire-format encoder/decoder and DNS/TLS security policy auditor.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_dec = sub.add_parser("decode", help="Decode and audit a hex-encoded DNS wire packet")
    p_dec.add_argument("--hex", required=True, dest="hex_payload")
    p_dec.add_argument("--json", action="store_true", dest="as_json")

    p_tls = sub.add_parser("audit-tls", help="Audit a TLS certificate & handshake policy JSON")
    p_tls.add_argument("--hostname", required=True)
    p_tls.add_argument("--san", action="append", required=True)
    p_tls.add_argument("--not-before", required=True)
    p_tls.add_argument("--not-after", required=True)
    p_tls.add_argument("--tls-version", default="TLSv1.3")
    p_tls.add_argument("--cipher", default="TLS_AES_256_GCM_SHA384")
    p_tls.add_argument("--now", default="2026-12-30T00:00:00Z")
    p_tls.add_argument("--json", action="store_true", dest="as_json")

    p_ben = sub.add_parser("bench", help="Run live 50,000-packet DNS wire & 8/8 security matrix benchmark")
    p_ben.add_argument("--packets", type=int, default=50_000)
    p_ben.add_argument("--loopback-queries", type=int, default=100)
    p_ben.add_argument("--json", action="store_true", dest="as_json")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "decode":
        raw = bytes.fromhex(args.hex_payload.strip())
        findings = audit_dns_packet_and_zone(raw)
        out = {"ok": len(findings) == 0, "findings": [f.to_dict() for f in findings]}
        if not findings:
            pkt = decode_dns_packet(raw)
            out["txid"] = pkt.txid
            out["answers"] = [r.to_dict() for r in pkt.answers]
            out["edns_udp_size"] = pkt.edns_udp_size
        print(json.dumps(out, indent=2) if args.as_json else f"decode: ok={out['ok']} findings={len(findings)}")
        return 0 if out["ok"] else 2

    if args.command == "audit-tls":
        target = TLSPolicyTarget(
            hostname=args.hostname,
            san_dns_names=tuple(args.san),
            not_before_iso=args.not_before,
            not_after_iso=args.not_after,
            tls_version=args.tls_version,
            cipher_suite=args.cipher,
        )
        findings = audit_tls_policy(target, now_iso=args.now)
        out = {"ok": len(findings) == 0, "findings": [f.to_dict() for f in findings]}
        print(json.dumps(out, indent=2) if args.as_json else f"audit-tls: ok={out['ok']} findings={len(findings)}")
        return 0 if out["ok"] else 2

    if args.command == "bench":
        res = run_benchmark(packets=args.packets, loopback_queries=args.loopback_queries)
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            enc = res["wire_encode"]
            dec = res["wire_decode"]
            udp = res["loopback_udp_verification"]
            sm = res["planted_security_matrix"]
            print(
                f"Packets: {res['packets']}\n"
                f"  wire encode: {enc['packets_per_sec']} pkt/s ({enc['total_ms']} ms)\n"
                f"  wire decode: {dec['packets_per_sec']} pkt/s ({dec['total_ms']} ms, p50={dec['p50_us']} us, p99={dec['p99_us']} us)\n"
                f"  loopback UDP:{udp['passed']}/{udp['queries']} ok ({udp['elapsed_ms']} ms)\n"
                f"  matrix:      {sm['caught']}/{sm['total']} ({sm['catch_rate_pct']}%), clean_fp={sm['clean_false_positives']}"
            )
        return 0

    return 2
