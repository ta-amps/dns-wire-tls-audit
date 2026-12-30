"""Zero-dependency RFC 1035/6891 DNS wire encoder/decoder and DNS/TLS policy auditor."""

from .audit import (
    LoopbackMockDNSServer,
    PolicyFinding,
    TLSPolicyTarget,
    audit_dns_packet_and_zone,
    audit_tls_policy,
    matches_rfc6125_san,
    query_udp_dns,
)
from .wire import (
    DNSPacket,
    DNSQuestion,
    DNSRecord,
    DNSWireError,
    EDNS0_SAFE_UDP_BYTES,
    TYPE_A,
    TYPE_AAAA,
    TYPE_CNAME,
    TYPE_MX,
    TYPE_NS,
    TYPE_OPT,
    TYPE_TXT,
    decode_dns_packet,
    encode_dns_packet,
)

__all__ = [
    "TYPE_A",
    "TYPE_NS",
    "TYPE_CNAME",
    "TYPE_MX",
    "TYPE_TXT",
    "TYPE_AAAA",
    "TYPE_OPT",
    "EDNS0_SAFE_UDP_BYTES",
    "DNSWireError",
    "DNSQuestion",
    "DNSRecord",
    "DNSPacket",
    "encode_dns_packet",
    "decode_dns_packet",
    "PolicyFinding",
    "TLSPolicyTarget",
    "matches_rfc6125_san",
    "audit_dns_packet_and_zone",
    "audit_tls_policy",
    "LoopbackMockDNSServer",
    "query_udp_dns",
]
__version__ = "0.1.0"
