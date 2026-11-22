"""Unit tests for network_protocol_auditor individual tools."""

import struct
import socket
import pytest
from network_protocol_auditor.tools.smtp_deliverability_checker import (
    execute_smtp_deliverability_checker,
    resolve_mx_records,
)
from network_protocol_auditor.tools.dnsbl_reputation_scanner import (
    execute_dnsbl_reputation_scanner,
    reverse_ip_octets,
)
from network_protocol_auditor.tools.dns_resolver_benchmark import (
    execute_dns_resolver_benchmark,
    benchmark_single_resolver,
)
from network_protocol_auditor.tools.http_latency_sla_monitor import (
    execute_http_latency_sla_monitor,
)
from network_protocol_auditor.tools.socks5_proxy_rotator_probe import (
    execute_socks5_proxy_rotator_probe,
)
from network_protocol_auditor.tools.tcp_socket_health_prober import (
    execute_tcp_socket_health_prober,
    probe_bind_port,
)
from network_protocol_auditor.tools.smtp_banner_hunter import (
    execute_smtp_banner_hunter,
    harvest_single_banner,
)
from network_protocol_auditor.tools.icmp_jitter_profiler import (
    execute_icmp_jitter_profiler,
    calculate_jitter_rfc3550,
)
from network_protocol_auditor.tools.network_adapter_bandwidth_meter import (
    execute_network_adapter_bandwidth_meter,
)
from network_protocol_auditor.tools.packet_pcap_analyzer import (
    execute_packet_pcap_analyzer,
    parse_pcap_stream,
)


def test_smtp_deliverability_skip_connect():
    """Verify SMTP deliverability posture check with skip_connect flag."""
    res = execute_smtp_deliverability_checker(
        domain="example.com",
        skip_connect=True,
        timeout=1.0,
    )
    assert res["domain"] == "example.com"
    assert "details" in res
    assert res["smtp_reachable"] is False


def test_dnsbl_octets_reversal():
    """Verify IPv4 octet reversal for DNSBL queries."""
    rev = reverse_ip_octets("192.0.2.1")
    assert rev == "1.2.0.192"

    with pytest.raises(ValueError):
        reverse_ip_octets("invalid-ip")


def test_dnsbl_scanner_execution():
    """Verify DNSBL scanner runs against dummy zone with short timeout."""
    res = execute_dnsbl_reputation_scanner(
        ip="127.0.0.1",
        blocklists=["dummy.local"],
        timeout=0.1,
        max_workers=1,
    )
    assert res["target_ip"] == "127.0.0.1"
    assert res["total_checked"] == 1
    assert res["reputation_status"] in ("CLEAN", "LISTED")


def test_dns_benchmark_execution():
    """Verify DNS resolver benchmark logic and ranking."""
    dummy_resolvers = {"Local": "127.0.0.1"}
    res = execute_dns_resolver_benchmark(
        domain="localhost",
        resolvers=dummy_resolvers,
        iterations=1,
        timeout=0.1,
    )
    assert res["resolvers_tested"] == 1
    assert len(res["rankings"]) == 1


def test_http_latency_sla_monitor():
    """Verify HTTP latency breakdown returns valid dictionary structure."""
    res = execute_http_latency_sla_monitor(
        url="http://127.0.0.1:9",
        sla_total_ms=500.0,
        timeout=0.2,
    )
    assert "total_latency_ms" in res
    assert "sla_met" in res
    assert res["port"] == 9


def test_socks5_probe_unreachable():
    """Verify SOCKS5 probe handles connection refusal gracefully."""
    res = execute_socks5_proxy_rotator_probe(
        proxy_host="127.0.0.1",
        proxy_port=1,
        timeout=0.2,
    )
    assert res["handshake_success"] is False
    assert res["tunnel_established"] is False
    assert res["error"] is not None


def test_tcp_socket_health_bind():
    """Verify TCP socket bind probe detects available port."""
    # Find free port dynamically
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    free_port = s.getsockname()[1]
    s.close()

    res = probe_bind_port("127.0.0.1", free_port)
    assert res["bindable"] is True
    assert res["status"] == "AVAILABLE"


def test_smtp_banner_hunter_unreachable():
    """Verify SMTP banner hunter handles closed port gracefully."""
    res = harvest_single_banner("127.0.0.1", port=1, timeout=0.2)
    assert res["success"] is False
    assert res["mta_type"] == "None"


def test_icmp_jitter_calculation():
    """Verify RFC 3550 jitter calculation logic."""
    latencies = [10.0, 15.0, 12.0, 14.0]
    # diffs: |15-10|=5, |12-15|=3, |14-12|=2. sum=10, len=3 => 3.333
    jitter = calculate_jitter_rfc3550(latencies)
    assert jitter == 3.333

    assert calculate_jitter_rfc3550([10.0]) == 0.0


def test_icmp_jitter_profiler_run():
    """Verify ICMP jitter profiler runs without crashing."""
    res = execute_icmp_jitter_profiler(target="127.0.0.1", count=1, timeout=0.5)
    assert res["target"] == "127.0.0.1"
    assert "jitter_ms" in res


def test_network_bandwidth_meter():
    """Verify bandwidth meter samples delta counters."""
    res = execute_network_adapter_bandwidth_meter(interval=0.01)
    assert "adapters_sampled" in res
    assert "total_throughput_kb_sec" in res


def test_pcap_analyzer_synthetic():
    """Verify PCAP analyzer decodes synthetic Ethernet/IPv4/TCP packet."""
    # Build 24-byte PCAP global header (signature 0xd4c3b2a1, v2.4, snaplen 65535, linktype 1)
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)

    # Build 14-byte Ethernet header (dst mac 6, src mac 6, proto 0x0800 IPv4)
    eth_hdr = b"\x00" * 6 + b"\x01" * 6 + struct.pack("!H", 0x0800)

    # Build 20-byte IPv4 header (version 4, IHL 5, proto 6 TCP, src 192.0.2.1, dst 198.51.100.1)
    ip_hdr = (
        b"\x45\x00\x00\x28"  # ver/IHL, tos, total len (40)
        + b"\x00\x01\x00\x00"  # id, flags/frag
        + b"\x40\x06\x00\x00"  # ttl (64), proto (6=TCP), checksum
        + socket.inet_aton("192.0.2.1")
        + socket.inet_aton("198.51.100.1")
    )

    # Build 20-byte TCP header (sport 12345, dport 80)
    tcp_hdr = struct.pack("!HHIIBBHHH", 12345, 80, 0, 0, 0x50, 0x02, 8192, 0, 0)

    pkt_data = eth_hdr + ip_hdr + tcp_hdr
    pkt_len = len(pkt_data)

    # Build 16-byte packet header (ts_sec, ts_usec, incl_len, orig_len) matching little-endian global header
    pkt_hdr = struct.pack("<IIII", 1700000000, 0, pkt_len, pkt_len)

    raw_pcap = global_hdr + pkt_hdr + pkt_data
    parsed = parse_pcap_stream(raw_pcap)

    assert parsed["total_packets"] == 1
    assert parsed["total_wire_bytes"] == pkt_len
    assert parsed["protocols"].get("TCP") == 1
    assert "192.0.2.1" in parsed["top_source_talkers"]
    assert 80 in parsed["top_destination_ports"]
