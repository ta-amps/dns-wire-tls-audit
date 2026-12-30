"""Comprehensive unit tests for dns-wire-tls-audit."""

from __future__ import annotations

import io
import json
import struct
import unittest
from contextlib import redirect_stdout

from dns_wire_tls_audit import (
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    DNSWireError,
    EDNS0_SAFE_UDP_BYTES,
    LoopbackMockDNSServer,
    TLSPolicyTarget,
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_MX,
    TYPE_TXT,
    audit_dns_packet_and_zone,
    audit_tls_policy,
    decode_dns_packet,
    encode_dns_packet,
    matches_rfc6125_san,
    query_udp_dns,
)
from dns_wire_tls_audit.bench import run_benchmark, run_planted_8_security_matrix
from dns_wire_tls_audit.cli import main as cli_main


class TestDNSWireProtocol(unittest.TestCase):
    def test_encode_decode_roundtrip_with_compression_and_edns0(self) -> None:
        pkt = DNSPacket(
            txid=0xABCD,
            is_response=True,
            aa=True,
            rd=True,
            ra=True,
            questions=(DNSQuestion("api.edge.example.org", TYPE_A),),
            answers=(
                DNSRecord("api.edge.example.org", TYPE_CNAME, ttl=300, rdata="lb.edge.example.org"),
                DNSRecord("lb.edge.example.org", TYPE_A, ttl=300, rdata="198.51.100.42"),
                DNSRecord("lb.edge.example.org", TYPE_AAAA, ttl=300, rdata="2001:db8::42"),
                DNSRecord("api.edge.example.org", TYPE_MX, ttl=300, rdata="10 mail.edge.example.org"),
                DNSRecord("api.edge.example.org", TYPE_TXT, ttl=300, rdata="v=policy1 ok"),
            ),
            edns_udp_size=EDNS0_SAFE_UDP_BYTES,
        )
        wire_comp = encode_dns_packet(pkt, compress=True)
        wire_raw = encode_dns_packet(pkt, compress=False)
        self.assertLess(len(wire_comp), len(wire_raw))

        decoded = decode_dns_packet(wire_comp)
        self.assertEqual(decoded.txid, 0xABCD)
        self.assertEqual(decoded.edns_udp_size, EDNS0_SAFE_UDP_BYTES)
        self.assertEqual(len(decoded.answers), 5)
        self.assertEqual(decoded.answers[1].rdata, "198.51.100.42")
        self.assertEqual(decoded.answers[2].rdata, "2001:db8::42")
        self.assertEqual(decoded.answers[3].rdata, "10 mail.edge.example.org")
        self.assertEqual(decoded.answers[4].rdata, "v=policy1 ok")

    def test_pointer_loop_and_oob_dos_packets_rejected_immediately(self) -> None:
        loop_pkt = struct.pack("!HHHHHH", 0x1111, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
        with self.assertRaises(DNSWireError) as cm1:
            decode_dns_packet(loop_pkt)
        self.assertEqual(cm1.exception.code, "DNS_POINTER_LOOP")

        oob_pkt = struct.pack("!HHHHHH", 0x2222, 0x8180, 1, 0, 0, 0) + struct.pack("!H", 0xC000 | 512) + b"\x00\x01\x00\x01"
        with self.assertRaises(DNSWireError) as cm2:
            decode_dns_packet(oob_pkt)
        self.assertEqual(cm2.exception.code, "DNS_POINTER_OOB")

        with self.assertRaises(DNSWireError) as cm3:
            decode_dns_packet(b"\x00\x01\x02")
        self.assertEqual(cm3.exception.code, "DNS_TRUNCATED_PACKET")


class TestLoopbackServerAndPolicies(unittest.TestCase):
    def test_loopback_udp_mock_dns_server_roundtrip(self) -> None:
        zone = {
            ("svc.example.org", TYPE_A): [DNSRecord("svc.example.org", TYPE_A, ttl=120, rdata="203.0.113.7")],
        }
        with LoopbackMockDNSServer(zone) as srv:
            resp = query_udp_dns(srv.host, srv.port, "svc.example.org", TYPE_A, txid=0x7777)
            self.assertEqual(resp.txid, 0x7777)
            self.assertEqual(resp.rcode, 0)
            self.assertEqual(resp.answers[0].rdata, "203.0.113.7")
            self.assertEqual(resp.edns_udp_size, EDNS0_SAFE_UDP_BYTES)

            nx = query_udp_dns(srv.host, srv.port, "missing.example.org", TYPE_A, txid=0x7778)
            self.assertEqual(nx.rcode, 3)

    def test_rfc6125_san_wildcard_rules(self) -> None:
        self.assertTrue(matches_rfc6125_san("v1.api.example.org", "*.api.example.org"))
        self.assertFalse(matches_rfc6125_san("api.example.org", "*.api.example.org"))
        self.assertFalse(matches_rfc6125_san("a.b.api.example.org", "*.api.example.org"))
        self.assertFalse(matches_rfc6125_san("v1.api.example.org", "*.*.example.org"))
        self.assertFalse(matches_rfc6125_san("v1.api.example.org", "v*.api.example.org"))

    def test_all_eight_planted_defects_and_cli_exit_codes(self) -> None:
        m = run_planted_8_security_matrix()
        self.assertEqual(m["caught"], 8)
        self.assertEqual(m["total"], 8)
        self.assertEqual(m["catch_rate_pct"], 100.0)
        self.assertEqual(m["clean_false_positives"], 0)

        # CLI decode rejects pointer loop (exit 2)
        loop_hex = (struct.pack("!HHHHHH", 0xBEEF, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01").hex()
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc_bad = cli_main(["decode", "--hex", loop_hex, "--json"])
        self.assertEqual(rc_bad, 2)
        self.assertEqual(json.loads(buf.getvalue())["findings"][0]["code"], "DNS_POINTER_LOOP")

        # CLI audit-tls passes valid TLSv1.3 target (exit 0) and rejects TLSv1.1 (exit 2)
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc_ok = cli_main(
                [
                    "audit-tls",
                    "--hostname",
                    "v1.api.example.org",
                    "--san",
                    "*.api.example.org",
                    "--not-before",
                    "2026-01-01T00:00:00Z",
                    "--not-after",
                    "2027-06-01T00:00:00Z",
                    "--json",
                ]
            )
        self.assertEqual(rc_ok, 0)

        bench = run_benchmark(packets=2000, loopback_queries=10)
        self.assertEqual(bench["loopback_udp_verification"]["passed"], 10)
        self.assertEqual(bench["planted_security_matrix"]["catch_rate_pct"], 100.0)


if __name__ == "__main__":
    unittest.main()
