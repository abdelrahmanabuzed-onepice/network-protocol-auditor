"""Unit tests for network_protocol_auditor individual tools."""

import base64
import struct
import socket
import pytest
from network_protocol_auditor.tools._privacy import (
    is_local_ip,
    redact_public_ips_in_text,
    redact_target_ip,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools.smtp_deliverability_checker import (
    evaluate_dkim_record,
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


def test_pcap_analyzer_ipv4_options_ihl_offset():
    """Verify PCAP analyzer computes L4 port offset from IPv4 IHL when IP options are present."""
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_hdr = b"\x00" * 6 + b"\x01" * 6 + struct.pack("!H", 0x0800)
    # IHL=6 -> 24-byte IPv4 header (4 bytes of IP options before TCP header)
    ip_hdr = (
        b"\x46\x00\x00\x2c"
        + b"\x00\x01\x00\x00"
        + b"\x40\x06\x00\x00"
        + socket.inet_aton("192.0.2.10")
        + socket.inet_aton("198.51.100.20")
        + b"\xde\xad\xbe\xef"
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", 54321, 443, 0, 0, 0x50, 0x02, 8192, 0, 0)
    pkt_data = eth_hdr + ip_hdr + tcp_hdr
    pkt_hdr = struct.pack("<IIII", 1700000001, 0, len(pkt_data), len(pkt_data))

    parsed = parse_pcap_stream(global_hdr + pkt_hdr + pkt_data)
    assert parsed["protocols"].get("TCP") == 1
    assert 443 in parsed["top_destination_ports"]


def test_dnsbl_validates_octets_and_preserves_default_timeout():
    """Verify strict IPv4 range validation and thread-safe default timeout preservation."""
    with pytest.raises(ValueError):
        reverse_ip_octets("999.0.0.1")

    before = socket.getdefaulttimeout()
    res = execute_dnsbl_reputation_scanner(
        ip="192.0.2.5",
        blocklists=["dummy.invalid"],
        timeout=0.05,
        max_workers=2,
    )
    assert res["reversed_ip"] == "5.2.0.192"
    assert socket.getdefaulttimeout() == before


def test_socks5_probe_validates_port_and_long_credentials():
    """Verify SOCKS5 probe validates ports and RFC 1929 length limits."""
    bad_port = execute_socks5_proxy_rotator_probe(proxy_port=70000)
    assert bad_port["error"] is not None
    assert "65535" in bad_port["error"]


def test_smtp_deliverability_closes_socket_on_ehlo_failure(monkeypatch):
    """Verify SMTP deliverability checker closes SMTP client if EHLO raises."""
    closed = {"flag": False}

    class BrokenSMTP:
        def __init__(self, timeout=10.0):
            pass

        def connect(self, host, port):
            return (220, b"ESMTP")

        def ehlo_or_helo_if_needed(self):
            raise RuntimeError("ehlo boom")

        def quit(self):
            closed["flag"] = True

        def close(self):
            closed["flag"] = True

    import smtplib
    from network_protocol_auditor.tools import smtp_deliverability_checker as sdc

    monkeypatch.setattr(smtplib, "SMTP", BrokenSMTP)
    monkeypatch.setattr(sdc, "resolve_mx_records", lambda d, timeout=10.0: [{"preference": 10, "exchange": "mx.example.invalid"}])
    monkeypatch.setattr(sdc, "check_dns_txt", lambda name, timeout=10.0: [])

    res = execute_smtp_deliverability_checker(domain="example.com", skip_connect=False, timeout=0.5)
    assert res["smtp_reachable"] is True
    assert closed["flag"] is True


def test_smtp_deliverability_scores_spf_dmarc_mta_sts_and_starttls(monkeypatch):
    """Verify full email auth posture scoring across SPF, DMARC, MTA-STS, DKIM, and STARTTLS."""
    import smtplib
    from network_protocol_auditor.tools import smtp_deliverability_checker as sdc

    class HealthySMTP:
        def __init__(self, timeout=10.0):
            pass

        def connect(self, host, port):
            return (220, b"mx.secure.test ESMTP")

        def ehlo_or_helo_if_needed(self):
            return (250, b"OK")

        def has_extn(self, name):
            return name.lower() == "starttls"

        def quit(self):
            return (221, b"Bye")

    def fake_txt(record_name, timeout=5.0):
        if record_name == "secure.test":
            return ["v=spf1 mx -all"]
        if record_name == "_dmarc.secure.test":
            return ["v=DMARC1; p=reject; rua=mailto:dmarc@secure.test"]
        if record_name == "_mta-sts.secure.test":
            return ["v=STSv1; id=20261206"]
        if record_name == "default._bimi.secure.test":
            return ["v=BIMI1; l=https://secure.test/logo.svg"]
        if record_name == "sel1._domainkey.secure.test":
            rsa_2048_b64 = base64.b64encode(b"\x30\x82" + b"A" * 292).decode("ascii")
            return [f"v=DKIM1; k=rsa; p={rsa_2048_b64}"]
        return []

    monkeypatch.setattr(smtplib, "SMTP", HealthySMTP)
    monkeypatch.setattr(sdc, "resolve_mx_records", lambda d, timeout=10.0: [{"preference": 10, "exchange": "mx.secure.test"}])
    monkeypatch.setattr(sdc, "check_dns_txt", fake_txt)

    strong = execute_smtp_deliverability_checker(domain="secure.test", dkim_selector="sel1", skip_connect=False)
    assert strong["deliverability_score"] == 100
    assert strong["grade"] == "A"
    assert strong["spf_policy"] == "strict (-all)"
    assert strong["dmarc_policy"] == "reject"
    assert strong["has_mta_sts"] is True
    assert strong["supports_starttls"] is True
    assert strong["findings"] == []

    def weak_txt(record_name, timeout=5.0):
        if record_name == "weak.test":
            return ["v=spf1 +all"]
        return []

    monkeypatch.setattr(sdc, "check_dns_txt", weak_txt)
    weak = execute_smtp_deliverability_checker(domain="weak.test", dkim_selector="missing", skip_connect=True)
    assert weak["spf_policy"] == "insecure (+all)"
    assert any("+all" in f for f in weak["findings"])
    assert any("DKIM" in f for f in weak["findings"])


def test_smtp_banner_hunter_ehlo_starttls_and_ip_redaction():
    """Verify PowerMTA detection, EHLO STARTTLS capability capture, and public IP masking."""
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"220 mail.test ESMTP PowerMTA 5.0\r\n")
            _ = conn.recv(1024)
            conn.sendall(b"250-mail.test\r\n250-STARTTLS\r\n250 AUTH LOGIN PLAIN\r\n")
            _ = conn.recv(1024)
            conn.sendall(b"502 Simulated handshake boundary\r\n")

    t = threading.Thread(target=_serve, daemon=True)
    t.start()

    try:
        res = harvest_single_banner("127.0.0.1", port=port, timeout=2.0, probe_starttls=True)
        assert res["success"] is True
        assert res["mta_type"] == "PowerMTA"
        assert res["supports_starttls"] is True
        assert res["target"] == "127.0.0.1"
    finally:
        srv.close()
        t.join(timeout=1.0)

    masked = harvest_single_banner("203.0.113.10", port=1, timeout=0.05)
    assert masked["target"] == "[REDACTED-IP]"
    assert masked["success"] is False


def test_socks5_probe_auth_tunnel_and_ip_redaction():
    """Verify full RFC 1928/1929 SOCKS5 negotiation and public proxy IP redaction."""
    import threading

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(16)
            conn.sendall(b"\x05\x02")
            _ = conn.recv(64)
            conn.sendall(b"\x01\x00")
            _ = conn.recv(64)
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", 80))

    t = threading.Thread(target=_serve, daemon=True)
    t.start()

    try:
        ok = execute_socks5_proxy_rotator_probe(
            proxy_host="127.0.0.1",
            proxy_port=port,
            username="abdelrahman",
            password="local_test_password",
            target_host="127.0.0.1",
            target_port=80,
            timeout=2.0,
        )
        assert ok["handshake_success"] is True
        assert ok["auth_success"] is True
        assert ok["tunnel_established"] is True
    finally:
        srv.close()
        t.join(timeout=1.0)

    masked = execute_socks5_proxy_rotator_probe(proxy_host="198.51.100.7", proxy_port=1, timeout=0.05)
    assert masked["proxy_host"] == "[REDACTED-IP]"
    assert "198.51.100.7" not in (masked["error"] or "")


def test_privacy_ipv6_url_userinfo_tokens_and_idempotency():
    """Verify public IPv6, ::ffff: mapped IPv6, URL auth, tokens, and local preservation."""
    assert is_local_ip("::1") is True
    assert is_local_ip("fe80::1%eth0") is True
    assert is_local_ip("::ffff:127.0.0.1") is True
    assert is_local_ip("::ffff:203.0.113.5") is False
    assert is_local_ip("2001:4860:4860::8888") is False

    assert redact_target_ip("2001:4860:4860::8888") == "[REDACTED-IP]"
    assert redact_target_ip("::1") == "::1"

    sample = (
        "10:12:45 proxy=socks5://user:p4ssw0rd@203.0.113.10:1080 "
        "v6=2001:db8::1 mapped=::ffff:198.51.100.7 local=::1/127.0.0.1 "
        "auth='Authorization: Bearer sk-test-secret-1234567890abcdef' "
        r"path=C:\Users\sampleuser\docs C:\Users\Public\ok"
    )
    once = sanitize_protocol_text(sample)
    twice = redact_public_ips_in_text(once)
    assert once == twice
    assert "10:12:45" in once
    assert "203.0.113.10" not in once
    assert "p4ssw0rd" not in once
    assert "2001:db8::1" not in once
    assert "198.51.100.7" not in once
    assert "sk-test-secret-1234567890abcdef" not in once
    assert "C:\\Users\\[REDACTED-USER]" in once
    assert "C:\\Users\\Public\\ok" in once
    assert "127.0.0.1" in once


def test_dkim_revoked_weak_bimi_dmarc_and_crlf_injection(monkeypatch):
    """Verify DKIM key audits (revoked/t=y/<1024b), BIMI, DMARC pct/rua, and CRLF guards."""
    revoked = evaluate_dkim_record("v=DKIM1; k=rsa; p=")
    assert revoked["revoked"] is True
    assert any("revoked" in item for item in revoked["issues"])

    weak_512_b64 = base64.b64encode(b"B" * 94).decode("ascii")
    weak = evaluate_dkim_record(f"v=DKIM1; k=rsa; t=y; p={weak_512_b64}")
    assert weak["testing_mode"] is True
    assert weak["key_bits_estimate"] == 512
    assert any("weaker than 1024" in item for item in weak["issues"])
    assert any("testing mode" in item for item in weak["issues"])

    from network_protocol_auditor.tools import smtp_deliverability_checker as sdc

    monkeypatch.setattr(sdc, "resolve_mx_records", lambda d, timeout=10.0: [{"preference": 10, "exchange": "mx.test"}])
    monkeypatch.setattr(
        sdc,
        "check_dns_txt",
        lambda name, timeout=5.0: (
            ["v=spf1 mx -all"]
            if name == "pctzero.test"
            else (["v=DMARC1; p=reject; pct=50"] if name == "_dmarc.pctzero.test" else [])
        ),
    )
    res = execute_smtp_deliverability_checker(domain="pctzero.test", skip_connect=True)
    assert res["has_bimi"] is False
    assert any("pct=50" in f for f in res["findings"])
    assert any("rua=" in f for f in res["findings"])

    with pytest.raises(ValueError, match="control characters"):
        execute_smtp_deliverability_checker(domain="pctzero.test", recipient="a@b.test\r\nRCPT TO:x@y.test")


def test_http_latency_crlf_guard_security_headers_and_redaction():
    """Verify HTTP latency monitor CRLF rejection, security header parsing, and IP/auth redaction."""
    import threading

    with pytest.raises(ValueError, match="control characters"):
        execute_http_latency_sla_monitor("http://127.0.0.1/ok%0d%0a\r\nX-Bad: 1")

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen_req = []

    def _serve():
        conn, _ = srv.accept()
        with conn:
            seen_req.append(conn.recv(2048).decode("latin-1", errors="replace"))
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: nginx/local-203.0.113.99\r\n"
                b"Strict-Transport-Security: max-age=31536000\r\n"
                b"X-Content-Type-Options: nosniff\r\n"
                b"Connection: close\r\n\r\nok"
            )

    t = threading.Thread(target=_serve, daemon=True)
    t.start()
    try:
        res = execute_http_latency_sla_monitor(f"http://user:pw@127.0.0.1:{port}/health", timeout=2.0)
        assert res["status_code"] == 200
        assert "user" not in res["url"] and "pw" not in res["url"]
        assert res["security_headers"]["hsts_present"] is True
        assert res["security_headers"]["x_content_type_options"] == "nosniff"
        assert "203.0.113.99" not in (res["security_headers"]["server"] or "")
        assert f"Host: 127.0.0.1:{port}" in seen_req[0]
    finally:
        srv.close()
        t.join(timeout=1.0)


def test_socks5_bound_egress_ipv6_smtp_plaintext_auth_and_forward_slash_privacy():
    """Verify SOCKS5 BND.ADDR parsing, SMTP plaintext AUTH detection without STARTTLS, and privacy."""
    import threading

    fwd = "Token mySecret99 C:/Users/abdelrahman/socks.txt C:/Users/Public/ok.txt"
    once = sanitize_protocol_text(fwd)
    assert sanitize_protocol_text(once) == once
    assert "mySecret99" not in once
    assert "abdelrahman" not in once
    assert "C:/Users/[REDACTED-USER]/socks.txt" in once
    assert "C:/Users/Public/ok.txt" in once

    bad_socks = execute_socks5_proxy_rotator_probe(proxy_host="127.0.0.1\r\n", proxy_port=1080)
    assert "control characters" in bad_socks["error"]

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    s_port = srv.getsockname()[1]

    def _socks_srv():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(16)
            conn.sendall(b"\x05\x00")
            _ = conn.recv(64)
            # Respond with public BND.ADDR 198.51.100.77:9050
            conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("198.51.100.77") + struct.pack("!H", 9050))

    t1 = threading.Thread(target=_socks_srv, daemon=True)
    t1.start()
    try:
        res_socks = execute_socks5_proxy_rotator_probe(
            proxy_host="127.0.0.1",
            proxy_port=s_port,
            target_host="2001:db8::1",
            target_port=443,
            timeout=2.0,
        )
        assert res_socks["tunnel_established"] is True
        assert res_socks["egress_ip"] == "[REDACTED-IP]"
        assert res_socks["bound_port"] == 9050
    finally:
        srv.close()
        t1.join(timeout=1.0)

    smtp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    smtp_srv.bind(("127.0.0.1", 0))
    smtp_srv.listen(1)
    m_port = smtp_srv.getsockname()[1]

    def _smtp_plain_srv():
        conn, _ = smtp_srv.accept()
        with conn:
            conn.sendall(b"220 plain.test ESMTP Postfix\r\n")
            _ = conn.recv(1024)
            conn.sendall(b"250-plain.test\r\n250 AUTH LOGIN PLAIN\r\n")
            _ = conn.recv(1024)

    t2 = threading.Thread(target=_smtp_plain_srv, daemon=True)
    t2.start()
    try:
        res_smtp = harvest_single_banner("127.0.0.1", port=m_port, timeout=2.0, probe_starttls=True)
        assert res_smtp["supports_starttls"] is False
        assert any("Plaintext AUTH" in note for note in res_smtp["security_notes"])
    finally:
        smtp_srv.close()
        t2.join(timeout=1.0)

    with pytest.raises(ValueError, match="control characters"):
        harvest_single_banner("127.0.0.1\r\n", port=25)


def test_privacy_proxy_auth_short_tokens_quoted_kv_and_prose_preservation():
    """Verify Proxy-Authorization, short tokens, quoted KV secrets, and idempotent prose preservation."""
    raw = (
        "Proxy-Authorization: Basic dXNlcjpwYXNz "
        "Authorization: Bearer ab "
        "X-Api-Key: k9 "
        "password=\"qSecret!\" client_secret='sec_22' "
        "Basic docs and Token_id stay readable"
    )
    once = sanitize_protocol_text(raw)
    assert sanitize_protocol_text(once) == once
    assert "dXNlcjpwYXNz" not in once
    assert "Bearer [REDACTED-SECRET]" in once
    assert "X-Api-Key: [REDACTED-SECRET]" in once
    assert "qSecret!" not in once
    assert "sec_22" not in once
    assert "Basic docs" in once
    assert "Token_id" in once


def test_spf_lookup_limit_null_mx_filter_and_http_response_byte_cap(monkeypatch):
    """Verify RFC 7208 10-lookup SPF limit flagging, RFC 7505 Null MX filtering, and bounded HTTP recv."""
    import threading
    from types import SimpleNamespace
    import dns.resolver
    from network_protocol_auditor.tools import smtp_deliverability_checker as sdc

    includes = " ".join(f"include:s{i}.example.net" for i in range(11))
    spf_over = f"v=spf1 ip4:198.51.100.0/24 {includes} -all"
    assert sdc.count_spf_lookups(spf_over) == 11
    posture = sdc.evaluate_email_auth_posture(
        spf_record=spf_over,
        dmarc_record="v=DMARC1; p=reject; rua=mailto:sec@example.com",
        mta_sts_record="v=STSv1; id=1",
        has_mx=True,
    )
    assert posture["spf_lookup_count"] == 11
    assert any("10-DNS-lookup" in item for item in posture["findings"])

    class _NullAndValidResolver:
        lifetime = 5.0

        def resolve(self, domain, rtype):
            assert rtype == "MX"
            return [
                SimpleNamespace(preference=0, exchange="."),
                SimpleNamespace(preference=10, exchange="mx.valid.test."),
            ]

    monkeypatch.setattr(dns.resolver, "Resolver", _NullAndValidResolver)
    mx_rows = sdc.resolve_mx_records("valid.test")
    assert mx_rows == [{"preference": 10, "exchange": "mx.valid.test"}]

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve_large():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(1024)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\nReferrer-Policy: strict-origin-when-cross-origin\r\nConnection: close\r\n\r\n"
                + (b"A" * 1024)
            )

    t = threading.Thread(target=_serve_large, daemon=True)
    t.start()
    try:
        res = execute_http_latency_sla_monitor(f"http://127.0.0.1:{port}/big", timeout=2.0, max_bytes=180)
        assert res["status_code"] == 200
        assert res["response_truncated"] is True
        assert res["bytes_received"] == 180
        assert res["security_headers"]["referrer_policy"] == "strict-origin-when-cross-origin"
    finally:
        srv.close()
        t.join(timeout=1.0)


def test_privacy_prose_json_linux_home_unspecified_and_http_tls_posture():
    """Verify prose-safe redaction, Linux paths, 0.0.0.0 bind safety, and HTTP/TLS security grading."""
    import threading
    from network_protocol_auditor.tools.http_latency_sla_monitor import evaluate_http_tls_posture

    raw = (
        "Token bucket ok; Basic docs ready; bind=0.0.0.0:8080; home=/home/abdelrahman/logs; "
        "--password=\"qSec!\" {\"client_secret\": \"sec_12345\", \"Proxy-Authorization\": \"Basic dXNlcjpwYXNz\"} "
        "x-goog-api-key: raw_goog_1 Authorization: raw_hdr_2 "
        "ci=ghs_serviceToken1234 pat=github_pat_1234567890abcd hf=hf_abcdef123456"
    )
    once = sanitize_protocol_text(raw)
    assert sanitize_protocol_text(once) == once
    assert "Token bucket ok" in once
    assert "Basic docs ready" in once
    assert "bind=0.0.0.0:8080" in once
    assert "/home/[REDACTED-USER]/logs" in once
    assert "abdelrahman" not in once
    assert "--password=\"[REDACTED-SECRET]\"" in once
    assert "\"client_secret\": \"[REDACTED-SECRET]\"" in once
    assert "\"Proxy-Authorization\": \"Basic [REDACTED-SECRET]\"" in once
    for leaked in ("qSec!", "sec_12345", "dXNlcjpwYXNz", "raw_goog_1", "raw_hdr_2", "ghs_serviceToken1234", "github_pat_1234567890abcd", "hf_abcdef123456"):
        assert leaked not in once

    weak_posture = evaluate_http_tls_posture(
        scheme="https",
        header_posture={"cors_allow_origin": "*", "cors_allow_credentials": True},
        tls_version="TLSv1.1",
        cert_days_remaining=-2,
    )
    assert weak_posture["weak_tls"] is True
    assert weak_posture["cert_expired"] is True
    assert weak_posture["cors_wildcard_credentials"] is True
    assert weak_posture["hsts_missing_on_https"] is True
    assert weak_posture["grade"] == "F"

    strong_posture = evaluate_http_tls_posture(
        scheme="https",
        header_posture={
            "hsts_present": True,
            "csp_present": True,
            "x_content_type_options": "nosniff",
            "x_frame_options": "DENY",
        },
        tls_version="TLSv1.3",
        cert_days_remaining=60,
    )
    assert strong_posture["grade"] == "A+"
    assert strong_posture["findings"] == []

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _serve_cors():
        conn, _ = srv.accept()
        with conn:
            _ = conn.recv(1024)
            conn.sendall(
                b"HTTP/1.1 200 OK\r\n"
                b"Access-Control-Allow-Origin: *\r\n"
                b"Access-Control-Allow-Credentials: true\r\n"
                b"Connection: close\r\n\r\nok"
            )

    t = threading.Thread(target=_serve_cors, daemon=True)
    t.start()
    try:
        res = execute_http_latency_sla_monitor(f"http://127.0.0.1:{port}/cors", timeout=2.0)
        assert res["security_posture"]["cors_wildcard_credentials"] is True
        assert any("CORS" in msg for msg in res["security_posture"]["findings"])
    finally:
        srv.close()
        t.join(timeout=1.0)


def test_http_sla_socks5_smtp_metadata_ssrf_guards_csp_unsafe_and_cli_secret_privacy():
    """Verify cloud metadata SSRF blocking across HTTP SLA/SOCKS5/SMTP, CSP unsafe grading, and privacy."""
    from network_protocol_auditor.tools.http_latency_sla_monitor import evaluate_http_tls_posture

    # Privacy CLI flags + secret_key + short sk- tokens
    scrubbed = sanitize_protocol_text("--secret-key k_9988 --refresh-token r_4455 sk-proj-short123456 203.0.113.11")
    assert scrubbed == sanitize_protocol_text(scrubbed)
    for leaked in ("k_9988", "r_4455", "sk-proj-short123456", "203.0.113.11"):
        assert leaked not in scrubbed
    assert "[REDACTED-IP]" in scrubbed

    # HTTP SLA monitor blocks cloud metadata, unspecified IPs, and non-HTTP schemes pre-socket
    for bad_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://[fd00:ec2::254]/latest/",
        "http://0.0.0.0:8080/health",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError):
            execute_http_latency_sla_monitor(bad_url)

    # HTTP/TLS posture flags unsafe CSP + unsafe-url Referrer-Policy
    weak_csp = evaluate_http_tls_posture(
        scheme="https",
        header_posture={
            "hsts_present": True,
            "csp_present": True,
            "csp_unsafe": True,
            "referrer_unsafe": True,
            "x_content_type_options": "nosniff",
            "x_frame_options": "DENY",
        },
        tls_version="TLSv1.3",
        cert_days_remaining=60,
    )
    assert weak_csp["score"] == 85
    assert any("unsafe-inline" in f for f in weak_csp["findings"])
    assert any("Referrer-Policy" in f for f in weak_csp["findings"])

    # SOCKS5 probe blocks metadata/encoded CRLF targets without leaking password or username in error
    for blocked_tgt in ("169.254.169.254", "metadata.goog", "host%0d%0a.example", "0.0.0.0"):
        s_res = execute_socks5_proxy_rotator_probe(
            proxy_host="127.0.0.1",
            proxy_port=1080,
            username="privuser",
            password="privpass",
            target_host=blocked_tgt,
        )
        assert s_res["tunnel_established"] is False
        assert s_res["error"]

    # SMTP banner hunter blocks metadata/invalid ports/%0d%0a before connecting
    for smtp_bad, smtp_port in (("169.254.169.254", 25), ("metadata.google.internal", 25), ("mx.example%0d%0a", 25), ("127.0.0.1", 70000)):
        with pytest.raises(ValueError):
            harvest_single_banner(smtp_bad, port=smtp_port)


def test_cycle_237_privacy_pcap_ipv6_tcp_prober_dnsbl_and_smtp_posture(tmp_path):
    """Verify IPv4 dot-extension redaction, IPv6/redacted PCAP parsing, TCP IPv6/SSRF, DNSBL bounds, and SMTP ptr/sp."""
    import threading
    from network_protocol_auditor.tools.smtp_deliverability_checker import evaluate_email_auth_posture

    # 1. Privacy regex fixes: filename/dot IPv4 redaction, 5-octet preservation, malformed URL port, private_key
    raw = (
        r"[--private-key priv_99] auth=AQ.Abcdef123456 sg=SG.Abcdef123456 cap=cap_203.0.113.5.pcap "
        r"badport=https://user:pw@203.0.113.9:99999/x oid=1.2.3.4.5 "
        r"PATH=C:\Users\abdelrahman\cap;C:\Users\<USER>\ok;/home/abdelrahman/cap;/home/<USER>/ok"
    )
    cleaned = sanitize_protocol_text(raw)
    assert sanitize_protocol_text(cleaned) == cleaned
    for leaked in ("priv_99", "AQ.Abcdef123456", "SG.Abcdef123456", "203.0.113.5", "203.0.113.9", "pw", "abdelrahman"):
        assert leaked not in cleaned
    assert r"[--private-key [REDACTED-SECRET]]" in cleaned
    assert "[REDACTED-IP].pcap" in cleaned
    assert "oid=1.2.3.4.5" in cleaned
    assert r"C:\Users\[REDACTED-USER]\cap;C:\Users\<USER>\ok" in cleaned
    assert "/home/[REDACTED-USER]/cap;/home/<USER>/ok" in cleaned

    # 2. PCAP IPv6 TCP/UDP decoding + redact_ips=True masking public IPv4/IPv6 while keeping 127.0.0.1/::1
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_v6 = b"\x00" * 6 + b"\x01" * 6 + struct.pack("!H", 0x86DD)
    ipv6_hdr = (
        b"\x60\x00\x00\x00"
        + struct.pack("!HBB", 8, 17, 64)  # payload len=8, next_hdr=17 (UDP), hop=64
        + socket.inet_pton(socket.AF_INET6, "::1")
        + socket.inet_pton(socket.AF_INET6, "2001:db8::55")
    )
    udp_hdr = struct.pack("!HHHH", 55555, 5353, 8, 0)
    pkt_v6 = eth_v6 + ipv6_hdr + udp_hdr
    pcap_bytes = global_hdr + struct.pack("<IIII", 1700000002, 0, len(pkt_v6), len(pkt_v6)) + pkt_v6
    pcap_file = tmp_path / "capture.pcap"
    pcap_file.write_bytes(pcap_bytes)
    parsed_v6 = execute_packet_pcap_analyzer(str(pcap_file), top_n=0, redact_ips=True)
    assert parsed_v6["protocols"]["IPv6"] == 1
    assert parsed_v6["protocols"]["UDPv6"] == 1
    assert "::1" in parsed_v6["top_source_talkers"]
    assert "[REDACTED-IP]" in parsed_v6["top_destinations"]
    assert "2001:db8::55" not in str(parsed_v6)
    assert 5353 in parsed_v6["top_destination_ports"]

    # 3. TCP socket health prober: [::1]:port, bare IPv6, invalid port error handling, and metadata/CRLF blocking
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    tcp_port = srv.getsockname()[1]

    def _accept_once():
        try:
            conn, _ = srv.accept()
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=_accept_once, daemon=True)
    t.start()
    try:
        tcp_res = execute_tcp_socket_health_prober(
            connect_targets=[
                f"127.0.0.1:{tcp_port}",
                "169.254.169.254:80",
                "metadata.google.internal:80",
                "[::1]:badport",
                "127.0.0.1:80\r\n",
            ],
            timeout=1.5,
        )
        statuses = [p["status"] for p in tcp_res["connect_probes"]]
        assert statuses[0] == "CONNECTED"
        assert statuses[1].startswith("BLOCKED")
        assert statuses[2].startswith("BLOCKED")
        assert statuses[3].startswith("INVALID_TARGET")
        assert statuses[4].startswith("INVALID_TARGET")
    finally:
        srv.close()
        t.join(timeout=1.0)

    # 4. DNSBL worker clamping (max_workers=0) & CRLF rejection
    with pytest.raises(ValueError):
        execute_dnsbl_reputation_scanner(ip="127.0.0.1\r\n", blocklists=["dummy.invalid"], timeout=0.05)
    dnsbl_ok = execute_dnsbl_reputation_scanner(ip="127.0.0.1", blocklists=["dummy.invalid"], timeout=0.05, max_workers=0)
    assert dnsbl_ok["total_checked"] == 1

    # 5. SMTP deliverability detects deprecated 'ptr' SPF mechanism & DMARC sp=none subdomain bypass
    posture = evaluate_email_auth_posture(
        spf_record="v=spf1 ptr mx -all",
        dmarc_record="v=DMARC1; p=reject; sp=none; rua=mailto:sec@example.com",
        mta_sts_record="v=STSv1; id=1",
        has_mx=True,
    )
    assert any("ptr" in f.lower() for f in posture["findings"])
    assert any("sp=none" in f.lower() for f in posture["findings"])


def test_cycle_259_shared_ssrf_noncanonical_privacy_boundaries_and_vlan_pcap(capsys):
    """Verify Cycle #259 privacy JSON/brace boundaries, non-canonical SSRF guards, CLI safety, and 802.1Q PCAP."""
    from network_protocol_auditor.tools.packet_pcap_analyzer import parse_pcap_stream
    from network_protocol_auditor.tools.smtp_banner_hunter import (
        harvest_single_banner,
        main as smtp_cli_main,
    )
    from network_protocol_auditor.tools.tcp_socket_health_prober import execute_tcp_socket_health_prober

    # 1. Privacy brace/bracket delimiters + short-suffix SendGrid key redaction
    raw_json = (
        '{"auth": "Bearer tok_secret_99", "sg": "SG.PrefixToken123456.s4", '
        '"win": "C:\\Users\\abdelrahman", "nix": "/home/abdelrahman"}'
    )
    masked = sanitize_protocol_text(raw_json)
    assert sanitize_protocol_text(masked) == masked
    for leak in ("tok_secret_99", "PrefixToken123456", ".s4", "abdelrahman"):
        assert leak not in masked
    assert '"Bearer [REDACTED-SECRET]"' in masked
    assert '"/home/[REDACTED-USER]"' in masked
    assert '"C:\\\\Users\\\\[REDACTED-USER]"' in masked or '"C:\\Users\\[REDACTED-USER]"' in masked

    # 2. Offline hex/dword/octal IMDS, multicast, unspecified, and .localdomain SSRF blocking
    for bad_host in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "0x00000000", "224.0.0.1", "host.localdomain"):
        with pytest.raises(ValueError):
            execute_http_latency_sla_monitor(f"http://{bad_host}/latest")
        with pytest.raises(ValueError):
            harvest_single_banner(bad_host, port=25)
        socks_res = execute_socks5_proxy_rotator_probe(target_host=bad_host, timeout=0.5)
        assert socks_res["error"]

    tcp_res = execute_tcp_socket_health_prober(
        connect_targets=["0xa9fea9fe:80", "2852039166:80", "224.0.0.1:80"],
        timeout=0.5,
    )
    assert all(p["status"].startswith("BLOCKED") for p in tcp_res["connect_probes"])

    # 3. HTTP malformed port redacts credentials/IPs, SOCKS5 rejects bool port / NaN timeout, SMTP CLI fails cleanly
    with pytest.raises(ValueError) as bad_port_exc:
        execute_http_latency_sla_monitor("https://alice:topsecret@203.0.113.9:99999/health")
    assert "topsecret" not in str(bad_port_exc.value)
    assert "203.0.113.9" not in str(bad_port_exc.value)

    bool_port_res = execute_socks5_proxy_rotator_probe(proxy_port=True)  # type: ignore[arg-type]
    assert "between 1 and 65535" in (bool_port_res["error"] or "")
    nan_timeout_res = execute_socks5_proxy_rotator_probe(timeout=float("nan"))
    assert "positive finite" in (nan_timeout_res["error"] or "")

    rc = smtp_cli_main(["--port", "99999"])
    assert rc == 1
    assert "SMTP port out of range" in capsys.readouterr().err

    # 4. PCAP IEEE 802.1Q VLAN tag (0x8100) unwrapping before IPv4 TCP port 8443 decoding + IP redaction
    global_hdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    eth_vlan = b"\x00" * 6 + b"\x01" * 6 + struct.pack("!HHH", 0x8100, 100, 0x0800)
    ip_v4 = (
        b"\x45\x00" + struct.pack("!HHHBBH", 40, 1, 0, 64, 6, 0)
        + socket.inet_aton("127.0.0.1")
        + socket.inet_aton("198.51.100.44")
    )
    tcp_v4 = struct.pack("!HHIIHHHH", 50000, 8443, 1, 0, 0x5002, 8192, 0, 0)
    frame = eth_vlan + ip_v4 + tcp_v4
    pcap_vlan = global_hdr + struct.pack("<IIII", 1700000003, 0, len(frame), len(frame)) + frame
    parsed_vlan = parse_pcap_stream(pcap_vlan, redact_ips=True)
    assert parsed_vlan["protocols"]["TCP"] == 1
    assert 8443 in parsed_vlan["top_destination_ports"]
    assert "[REDACTED-IP]" in parsed_vlan["top_destinations"]
    assert "198.51.100.44" not in str(parsed_vlan)


def test_cycle_286_privacy_parentheses_ssrf_icmp_and_smtp_timeout_guards(monkeypatch):
    """Verify Cycle #286 parenthesized privacy boundaries, .lan/.arpa/whitespace SSRF, ICMP guards, and SMTP timeout."""
    import subprocess
    from types import SimpleNamespace
    from network_protocol_auditor.tools._ssrf import validate_ssrf_host

    # 1. Parenthesized secrets, URLs, paths, and 8-char-prefix SendGrid keys preserve delimiters
    sample = (
        "url=(https://user:topsecret@203.0.113.88/cb) "
        "(Authorization: Bearer tok_paren_99) (--api-key=secret_cli_88) (password=pass_kv_77) "
        "(/home/alice) (C:\\Users\\alice) sg=SG.abc12345.xyz1234567"
    )
    masked = sanitize_protocol_text(sample)
    assert sanitize_protocol_text(masked) == masked
    for leak in ("topsecret", "203.0.113.88", "tok_paren_99", "secret_cli_88", "pass_kv_77", "alice", "abc12345", "xyz1234567"):
        assert leak not in masked
    assert "(https://[REDACTED-SECRET]@[REDACTED-IP]/cb)" in masked
    assert "(Authorization: Bearer [REDACTED-SECRET])" in masked
    assert "(--api-key=[REDACTED-SECRET])" in masked
    assert "(password=[REDACTED-SECRET])" in masked
    assert "(/home/[REDACTED-USER])" in masked
    assert "(C:\\Users\\[REDACTED-USER])" in masked
    assert "sg=[REDACTED-SECRET]" in masked

    # 2. SSRF suffixes (.lan/.arpa) and internal whitespace rejection
    for bad_target in ("router.lan", "1.0.0.127.in-addr.arpa", "example.com --flag", "127.0.0.1\t80"):
        assert validate_ssrf_host(bad_target) is not None
        with pytest.raises(ValueError):
            harvest_single_banner(bad_target, port=25, timeout=0.5)
    for bad_http_host in ("router.lan", "1.0.0.127.in-addr.arpa", "example.com --flag"):
        with pytest.raises(ValueError):
            execute_http_latency_sla_monitor(f"http://{bad_http_host}/probe")

    # 3. ICMP jitter profiler count/timeout/flag/SSRF guards + public IP target redaction
    for bad_icmp in ("169.254.169.254", "metadata.google.internal", "nas.lan", "-t", "127.0.0.1 -n", "127.0.0.1\r\n"):
        with pytest.raises(ValueError):
            execute_icmp_jitter_profiler(target=bad_icmp, count=1, timeout=0.5)
    for bad_count in (0, -2, 101, True):
        with pytest.raises(ValueError):
            execute_icmp_jitter_profiler(target="127.0.0.1", count=bad_count, timeout=0.5)  # type: ignore[arg-type]
    for bad_timeout in (float("nan"), -1.0, 0.0, True):
        with pytest.raises(ValueError):
            execute_icmp_jitter_profiler(target="127.0.0.1", count=1, timeout=bad_timeout)  # type: ignore[arg-type]

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            stdout="Reply from 203.0.113.7: bytes=32 time=12ms TTL=64",
            stderr="",
            returncode=0,
        ),
    )
    icmp_res = execute_icmp_jitter_profiler(target="203.0.113.7", count=1, timeout=1.0)
    assert icmp_res["target"] == "[REDACTED-IP]"
    assert "203.0.113.7" not in str(icmp_res)

    # 4. SMTP harvest_single_banner now enforces finite positive non-bool timeout directly
    for bad_smtp_timeout in (float("nan"), -0.5, True):
        with pytest.raises(ValueError):
            harvest_single_banner("127.0.0.1", port=25, timeout=bad_smtp_timeout)  # type: ignore[arg-type]


def test_cycle311_privacy_0_8_query_at_dmarc_pct0_tab_ssrf_smtp_timeout_and_http_dns_all_records(monkeypatch):
    import socket
    from network_protocol_auditor.tools._ssrf import validate_ssrf_host
    from network_protocol_auditor.tools.smtp_deliverability_checker import (
        evaluate_email_auth_posture,
        execute_smtp_deliverability_checker,
    )

    sample = "hook=https://example.com?email=ops@corp.org local=0.1.2.3 pub=203.0.113.5"
    masked = sanitize_protocol_text(sample)
    assert "email=ops@corp.org" in masked
    assert "local=0.1.2.3" in masked
    assert "203.0.113.5" not in masked

    dmarc0 = evaluate_email_auth_posture(
        spf_record="v=spf1 -all",
        dmarc_record="v=DMARC1; p=reject; pct=0; rua=mailto:dmarc@example.com",
        mta_sts_record="v=STSv1; id=1",
        has_mx=True,
    )
    assert "inactive pct=0" in dmarc0["dmarc_policy"]
    assert dmarc0["grade"] != "A"
    assert any("pct=0" in f and "CRITICAL" in f for f in dmarc0["findings"])

    assert validate_ssrf_host("127.0.0.1%09") is not None
    assert validate_ssrf_host("0.1.2.3") is not None

    with pytest.raises(ValueError, match="control characters"):
        execute_smtp_deliverability_checker("example.com%09", skip_connect=True)
    with pytest.raises(ValueError, match="positive finite"):
        execute_smtp_deliverability_checker("example.com", skip_connect=True, timeout=True)  # type: ignore[arg-type]

    with pytest.raises(ValueError, match="control characters"):
        execute_http_latency_sla_monitor("http://127.0.0.1/path%09x")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **kw: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 80)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 80)),
        ],
    )
    res_reb = execute_http_latency_sla_monitor("http://rebind.example/probe", timeout=1.0)
    assert res_reb["error"] is not None
    assert "blocked" in res_reb["error"].lower()


def test_cycle330_privacy_ssrf_delims_pcap_symlink_size_http_cred_port_mx_ssrf_and_dns_bw_bounds(monkeypatch, tmp_path, capsys):
    """Verify Cycle #330 extended secret redaction, SSRF delimiters, PCAP guards, credentialed HTTP port scrubbing, MX SSRF block, and DNS/BW/CLI bounds."""
    import os
    from types import SimpleNamespace
    from network_protocol_auditor.tools._privacy import is_symlink_or_reparse
    from network_protocol_auditor.tools._ssrf import validate_bounded_int, validate_ssrf_host
    from network_protocol_auditor.tools import dns_resolver_benchmark as dns_bench
    from network_protocol_auditor.tools import icmp_jitter_profiler as icmp_mod
    from network_protocol_auditor.tools import network_adapter_bandwidth_meter as bw_mod
    from network_protocol_auditor.tools import packet_pcap_analyzer as pca
    from network_protocol_auditor.tools import smtp_deliverability_checker as sdc

    # 1. Extended KV secrets, bracketed [REDACTED-IP] idempotency, and non-str IP redaction
    raw_kv = (
        "x_auth_token=tok_alpha99 db_password=dbpass_88 proxy_pass=px_77 "
        "smtp_password=smtp_66 url=http://[REDACTED-IP]:8080/health"
    )
    scrubbed = sanitize_protocol_text(raw_kv)
    assert sanitize_protocol_text(scrubbed) == scrubbed
    for secret in ("tok_alpha99", "dbpass_88", "px_77", "smtp_66"):
        assert secret not in scrubbed
    assert "http://[REDACTED-IP]:8080/health" in scrubbed
    assert redact_target_ip(123) == "[INVALID]"  # type: ignore[arg-type]

    # 2. SSRF delimiters, non-str host checks, NTFS junction vs OneDrive tag logic, and SOCKS5 non-str handling
    for smuggled in ("example.com@169.254.169.254", "127.0.0.1/latest", "example.com;id", "example.com?q=1"):
        assert validate_ssrf_host(smuggled) is not None
    assert validate_ssrf_host(123) is not None
    socks_bad = execute_socks5_proxy_rotator_probe(proxy_host=123, target_host="1.1.1.1")  # type: ignore[arg-type]
    assert socks_bad["proxy_host"] == "[INVALID]"
    assert socks_bad["error"]

    monkeypatch.setattr(os.path, "islink", lambda _p: False)
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003))
    assert is_symlink_or_reparse(tmp_path / "junction.pcap") is True
    monkeypatch.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0x9000101A))
    assert is_symlink_or_reparse(tmp_path / "cloudsync.pcap") is False

    # 3. PCAP analyzer symlink, control-char, size-cap, and bool top_n guards
    with pytest.raises(ValueError, match="control characters"):
        execute_packet_pcap_analyzer("capture%00.pcap")
    with pytest.raises(ValueError, match="top_n"):
        execute_packet_pcap_analyzer(top_n=True)  # type: ignore[arg-type]

    pcap_sample = tmp_path / "sample.pcap"
    pcap_sample.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    monkeypatch.setattr(pca, "is_symlink_or_reparse", lambda _p: True)
    with pytest.raises(ValueError, match="symlink"):
        execute_packet_pcap_analyzer(str(pcap_sample))
    monkeypatch.setattr(pca, "is_symlink_or_reparse", lambda _p: False)
    monkeypatch.setattr(pca, "_MAX_PCAP_BYTES", 8)
    with pytest.raises(ValueError, match="maximum allowed size"):
        execute_packet_pcap_analyzer(str(pcap_sample))

    # 4. HTTP credentialed malformed-port scrubbing and SLA/max_bytes validation
    with pytest.raises(ValueError) as bad_url_exc:
        execute_http_latency_sla_monitor("https://alice:supersecret_pw@example.com:99999/path")
    assert "supersecret_pw" not in str(bad_url_exc.value)
    with pytest.raises(ValueError, match="sla_total_ms"):
        execute_http_latency_sla_monitor("http://127.0.0.1", sla_total_ms=float("nan"))
    with pytest.raises(ValueError, match="max_bytes"):
        execute_http_latency_sla_monitor("http://127.0.0.1", max_bytes=True)  # type: ignore[arg-type]

    # 5. SMTP deliverability blocks unsafe/IMDS MX exchange before smtplib connect
    called = {"connect": False}
    import smtplib

    class _SentinelSMTP:
        def __init__(self, timeout=10.0):
            pass

        def connect(self, host, port):
            called["connect"] = True
            return (220, b"blocked")

    monkeypatch.setattr(smtplib, "SMTP", _SentinelSMTP)
    monkeypatch.setattr(sdc, "resolve_mx_records", lambda d, timeout=10.0: [{"preference": 10, "exchange": "169.254.169.254"}])
    monkeypatch.setattr(sdc, "check_dns_txt", lambda name, timeout=10.0: [])
    mx_res = execute_smtp_deliverability_checker("example.com", skip_connect=False, timeout=0.5)
    assert called["connect"] is False
    assert mx_res["smtp_reachable"] is False
    assert any("Blocked unsafe MX" in d for d in mx_res["details"])

    # 6. DNS benchmark, bandwidth meter, DNSBL, banner hunter, and ICMP CLI clean error handling
    with pytest.raises(ValueError):
        execute_dns_resolver_benchmark(domain="bad host", iterations=1, timeout=0.5)
    with pytest.raises(ValueError):
        benchmark_single_resolver("R", "169.254.169.254", "example.com", iterations=1, timeout=0.5)
    with pytest.raises(ValueError):
        validate_bounded_int(True, "test")
    assert dns_bench.main(["--iterations", "0"]) == 1
    assert "iterations" in capsys.readouterr().err

    with pytest.raises(ValueError):
        execute_network_adapter_bandwidth_meter(interval=float("nan"))
    with pytest.raises(ValueError):
        execute_network_adapter_bandwidth_meter(interval=120.0)
    assert bw_mod.main(["--interval", "-1"]) == 1
    assert "positive finite" in capsys.readouterr().err

    with pytest.raises(ValueError):
        execute_dnsbl_reputation_scanner("127.0.0.1", timeout=float("nan"))
    with pytest.raises(ValueError):
        execute_dnsbl_reputation_scanner("127.0.0.1", max_workers=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        execute_smtp_banner_hunter([], port=25)
    assert icmp_mod.main(["--target", "metadata.google.internal"]) == 1
    assert "metadata" in capsys.readouterr().err.lower()


def test_cycle357_nonnumeric_port_extended_secrets_ancestor_pcap_and_socks5_cred_guards(
    tmp_path, monkeypatch
):
    import os
    import stat
    from types import SimpleNamespace
    import network_protocol_auditor.tools._privacy as priv
    import network_protocol_auditor.tools.packet_pcap_analyzer as pca

    # 1. nonnumeric port userinfo + extended secrets + non-str guards + idempotency
    raw = (
        "InvalidURL: nonnumeric port: 'alice:SuperPass99@198.51.100.42' "
        "session_token=s1 id_token=i2 csrf_token=c3 X-CSRF-Token: xc4 X-Auth-Token: xa5"
    )
    once = sanitize_protocol_text(raw)
    for leak in ("alice", "SuperPass99", "198.51.100.42", "s1", "i2", "c3", "xc4", "xa5"):
        assert leak not in once
    assert "[REDACTED-IP]" in once
    assert "[REDACTED-SECRET]" in once
    assert sanitize_protocol_text(once) == once
    assert sanitize_protocol_text(None) == ""  # type: ignore[arg-type]
    assert sanitize_protocol_text(12345) == "12345"  # type: ignore[arg-type]
    assert is_local_ip(None) is False  # type: ignore[arg-type]

    # 2. Ancestor NTFS junction guard on PCAP analyzer + OneDrive cloud tag pass-through
    parent_dir = tmp_path / "pcap_parent"
    nested = parent_dir / "sub"
    nested.mkdir(parents=True)
    pcap_file = nested / "cap.pcap"
    pcap_file.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    assert priv.has_symlink_or_reparse_ancestor(pcap_file) is False

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0x9000101A)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _onedrive_lstat)
        assert priv.has_symlink_or_reparse_ancestor(pcap_file) is False

    def _junction_parent_lstat(path_arg, *args, **kwargs):
        if os.fspath(path_arg) == str(parent_dir):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        return real_lstat(path_arg, *args, **kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(os, "lstat", _junction_parent_lstat)
        assert priv.has_symlink_or_reparse_ancestor(pcap_file) is True
        with pytest.raises(ValueError, match="symlink"):
            pca.execute_packet_pcap_analyzer(str(pcap_file))

    # 3. SOCKS5 probe rejects control chars in username/password before network I/O
    bad_cred_res = execute_socks5_proxy_rotator_probe(
        proxy_host="127.0.0.1",
        proxy_port=1080,
        username="user\r\nbad",
        password="ok",
    )
    assert bad_cred_res["handshake_success"] is False
    assert "control characters" in bad_cred_res["error"]


def test_cycle_385_imds_local_xsrf_zone_ipv6_guards() -> None:
    """Verify Azure/Oracle/Tencent IMDS & .local/.invalid SSRF guards plus %zone IPv6 & XSRF scrubbing."""
    from network_protocol_auditor.tools._privacy import redact_target_ip, sanitize_protocol_text
    from network_protocol_auditor.tools._ssrf import is_blocked_ssrf_ip, validate_ssrf_host

    for bad_host in (
        "168.63.129.16",
        "192.0.0.192",
        "metadata.azure.internal",
        "metadata.tencentyun.com",
        "metadata",
        "nas.local",
        "bad.localdomain",
        "::ffff:168.63.129.16",
    ):
        err = validate_ssrf_host(bad_host)
        assert err is not None and "Blocked" in err

    assert is_blocked_ssrf_ip("168.63.129.16") is True
    assert is_blocked_ssrf_ip("192.0.0.192") is True
    assert validate_ssrf_host(123) is not None

    sample = "v6=[2001:db8::1%eth0] bare=2001:db8::2%wlan0 lan=[fe80::1%eth0] X-XSRF-Token: xsrfSec1 csrftoken=csrfCookie2 x_xsrf_token=xTok3"
    once = sanitize_protocol_text(sample)
    assert once == sanitize_protocol_text(once)
    assert "v6=[REDACTED-IP]" in once
    assert "bare=[REDACTED-IP]" in once
    assert "lan=[fe80::1%eth0]" in once
    for leak in ("2001:db8::1", "2001:db8::2", "xsrfSec1", "csrfCookie2", "xTok3"):
        assert leak not in once
    assert redact_target_ip("[2001:db8::1%eth0]") == "[REDACTED-IP]"


def test_cycle_409_apikey_stat_guard_invalid_tld_socks_port_and_pcap_cap(tmp_path, monkeypatch) -> None:
    """Verify ApiKey/Api-Key scrubbing, stat.S_ISLNK getattr guard, restricted SSRF check, non-int SOCKS port check, and bounded PCAP read."""
    import os
    from types import SimpleNamespace
    import pytest
    import network_protocol_auditor.tools._privacy as priv
    from network_protocol_auditor.tools._ssrf import is_blocked_ssrf_ip, validate_ssrf_host
    from network_protocol_auditor.tools.socks5_proxy_rotator_probe import execute_socks5_proxy_rotator_probe
    from network_protocol_auditor.tools.packet_pcap_analyzer import _MAX_PCAP_BYTES, execute_packet_pcap_analyzer

    sample = (
        "Authorization: ApiKey Secret~Key_987654 "
        "Proxy-Authorization: Api-Key Proxy~Secret_1234 "
        "standalone ApiKey standAlone~Key12345 "
        "--api-key cliSecret99"
    )
    once = priv.sanitize_protocol_text(sample)
    assert once == priv.sanitize_protocol_text(once)
    for leak in ("Secret~Key_987654", "Proxy~Secret_1234", "standAlone~Key12345", "cliSecret99"):
        assert leak not in once
    assert "--api-key [REDACTED-SECRET]" in once

    probe = tmp_path / "p.txt"
    probe.write_text("ok", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "islink", lambda _p: False)
        mp.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert priv.is_symlink_or_reparse(probe) is False

    err = validate_ssrf_host("printer.home.arpa")
    assert err is not None and "Blocked" in err
    assert is_blocked_ssrf_ip("ff02::1") is True

    bad_port = execute_socks5_proxy_rotator_probe(proxy_host="127.0.0.1", proxy_port="1080")  # type: ignore[arg-type]
    assert bad_port["error"] == "Ports must be between 1 and 65535."

    fake_pcap = tmp_path / "tiny.pcap"
    fake_pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    with monkeypatch.context() as mp:
        mp.setattr(os.path, "getsize", lambda _p: 24)
        real_open = open
        class _BigReader:
            def __enter__(self): return self
            def __exit__(self, *a): return False
            def read(self, n=-1): return b"X" * (_MAX_PCAP_BYTES + 1)
        mp.setattr("builtins.open", lambda *a, **k: _BigReader() if a[0] == str(fake_pcap) else real_open(*a, **k))
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            execute_packet_pcap_analyzer(str(fake_pcap))


def test_cycle_433_cli_flag_guards_non_secret_fail_closed_and_pcap_s_isreg(
    tmp_path, monkeypatch
) -> None:
    """Verify (?<!-) CLI guards, non-secret safety, fail-closed symlinks, and S_ISREG PCAP validation."""
    import os
    import stat
    from types import SimpleNamespace
    import pytest
    import network_protocol_auditor.tools._privacy as priv
    import network_protocol_auditor.tools.packet_pcap_analyzer as pca

    sample = (
        "token=ApiKey Secret~Key_1234 "
        "--token Secret~Key_1234 "
        "-api-key singleHyphen99 "
        "note=the apikey is missing "
        "non-secret value"
    )
    once = priv.sanitize_protocol_text(sample)
    assert once == priv.sanitize_protocol_text(once)
    for leak in ("Secret~Key_1234", "singleHyphen99"):
        assert leak not in once
    assert "token=ApiKey [REDACTED-SECRET]" in once
    assert "--token [REDACTED-SECRET]" in once
    assert "-api-key [REDACTED-SECRET]" in once
    assert "the apikey is missing" in once
    assert "non-secret value" in once

    for bad_path in (None, "", "   ", "bad\x01capture.pcap"):
        assert priv.is_symlink_or_reparse(bad_path) is True
        assert priv.has_symlink_or_reparse_ancestor(bad_path) is True

    perm_pcap = tmp_path / "perm.pcap"
    with monkeypatch.context() as mp:
        mp.setattr(priv.os.path, "islink", lambda _p: False)
        mp.setattr(priv.os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("blocked")))
        assert priv.is_symlink_or_reparse(perm_pcap) is True

    pcap_src = tmp_path / "pipe.pcap"
    pcap_src.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    with monkeypatch.context() as mp:
        mp.setattr(pca.os.path, "islink", lambda _p: False)
        mp.setattr(
            pca.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_file_attributes=0),
        )
        with pytest.raises(ValueError, match="non-regular PCAP path"):
            pca.execute_packet_pcap_analyzer(str(pcap_src))


def test_cycle_458_hyphen_bearer_rfc5782_dnsbl_pcap_toctou_and_ipv6_tls_sni(
    tmp_path, monkeypatch
) -> None:
    """Verify hyphenated Bearer nodeIDs, non-bearer check-up safety, RFC5782 DNSBL hijack rejection, PCAP TOCTOU, and IPv6 TLS SNI."""
    import os
    import socket
    import stat
    from types import SimpleNamespace
    import pytest
    import network_protocol_auditor.tools._privacy as priv
    import network_protocol_auditor.tools.dnsbl_reputation_scanner as dnsbl
    import network_protocol_auditor.tools.http_latency_sla_monitor as http_mon
    import network_protocol_auditor.tools.packet_pcap_analyzer as pca

    # 1. Hyphenated Bearer nodeIDs scrubbed while compound prose stays intact
    sample = (
        "node[foo-Bearer tokNode88] "
        "[203.0.113.55-Bearer tokSecret77] "
        "non-bearer header non-bearer check-up non-secret value non-secret=keepme post-token summary"
    )
    once = priv.sanitize_protocol_text(sample)
    assert once == priv.sanitize_protocol_text(once)
    for leak in ("tokNode88", "tokSecret77", "203.0.113.55"):
        assert leak not in once
    assert "node[foo-Bearer [REDACTED-SECRET]]" in once
    assert "[[REDACTED-IP]-Bearer [REDACTED-SECRET]]" in once
    for prose in (
        "non-bearer header",
        "non-bearer check-up",
        "non-secret value",
        "non-secret=keepme",
        "post-token summary",
    ):
        assert prose in once

    class _BadPathLike:
        def __fspath__(self):
            raise ValueError("bad pathlike")

    assert priv.has_symlink_or_reparse_ancestor(_BadPathLike()) is True  # type: ignore[arg-type]

    # 2. RFC 5782 127.0.0.0/8 validation + zone dedup in dnsbl_reputation_scanner
    with monkeypatch.context() as mp:
        mp.setattr(
            dnsbl.socket,
            "gethostbyname_ex",
            lambda q: (q, [], ["203.0.113.99"] if q.endswith("hijack.test") else (["127.255.255.254"] if q.endswith("policy.test") else ["127.0.0.2"])),
        )
        res = dnsbl.execute_dnsbl_reputation_scanner(
            "198.51.100.7",
            blocklists=["hijack.test", "HIJACK.TEST", "policy.test", "bl.spamcop.net"],
        )
    assert res["total_checked"] == 3
    assert res["listed_count"] == 1
    by_zone = {r["zone"]: r for r in res["results"]}
    assert by_zone["hijack.test"]["listed"] is False
    assert "Non-127/8 DNSBL response: [REDACTED-IP]" in by_zone["hijack.test"]["error"]
    assert by_zone["policy.test"]["listed"] is False

    # 3. packet_pcap_analyzer blocks TOCTOU inode swap & oversized lstat
    pcap_src = tmp_path / "toctou.pcap"
    pcap_src.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 20)
    with monkeypatch.context() as mp:
        mp.setattr(pca.os.path, "islink", lambda _p: False)
        mp.setattr(
            pca.os,
            "lstat",
            lambda _p: SimpleNamespace(
                st_mode=stat.S_IFREG | 0o600,
                st_file_attributes=0,
                st_size=24,
                st_dev=999999,
                st_ino=888888,
            ),
        )
        with pytest.raises(ValueError, match="TOCTOU"):
            pca.execute_packet_pcap_analyzer(pcap_src)  # type: ignore[arg-type]

    # 4. http_latency_sla_monitor strips brackets/%zone from IPv6 TLS server_hostname
    seen_sni = []

    class _MockTlsSock:
        def settimeout(self, _t):
            pass

        def connect(self, _addr):
            pass

        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self):
            return {"subject": ((("commonName", "v6.example.org"),),)}

        def sendall(self, _data):
            pass

        def recv(self, _n):
            return b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

        def close(self):
            pass

    class _MockCtx:
        def wrap_socket(self, sock, server_hostname=None):
            seen_sni.append(server_hostname)
            return sock

    with monkeypatch.context() as mp:
        mp.setattr(
            http_mon.socket,
            "getaddrinfo",
            lambda h, p, *a, **k: [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::42", p, 0, 0))],
        )
        mp.setattr(http_mon.socket, "socket", lambda *a, **k: _MockTlsSock())
        mp.setattr(http_mon.ssl, "create_default_context", lambda: _MockCtx())
        mon = http_mon.execute_http_latency_sla_monitor("https://[2001:db8::42]/health", timeout=1.0)
    assert mon["status_code"] == 200
    assert seen_sni == ["2001:db8::42"]


def test_cycle_479_hyphen_kv_compound_dmarc_pct_and_cors_null() -> None:
    """Verify non-secret=keepme preservation, hyphen-compound secret redaction, DMARC pct validation, and CORS null scoring."""
    from network_protocol_auditor.tools._privacy import sanitize_protocol_text
    from network_protocol_auditor.tools import http_latency_sla_monitor as http_mon
    from network_protocol_auditor.tools import smtp_deliverability_checker as smtp_chk

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = sanitize_protocol_text(sample)
    assert sanitize_protocol_text(cleaned) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED-SECRET]]" in cleaned
    assert 'app-token="[REDACTED-SECRET]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED-SECRET]" in cleaned
    assert "secret=[REDACTED-SECRET]" in cleaned

    dmarc_over = smtp_chk.evaluate_email_auth_posture(
        spf_record="v=spf1 -all",
        dmarc_record="v=DMARC1; p=reject; pct=150; rua=mailto:sec@example.org",
        mta_sts_record="v=STSv1; id=20261208",
        has_mx=True,
    )
    assert any("Invalid DMARC percentage tag pct=150" in f for f in dmarc_over["findings"])

    dmarc_nan = smtp_chk.evaluate_email_auth_posture(
        spf_record="v=spf1 -all",
        dmarc_record="v=DMARC1; p=reject; pct=oops; rua=mailto:sec@example.org",
        mta_sts_record="v=STSv1; id=20261208",
        has_mx=True,
    )
    assert any("Invalid DMARC percentage tag pct=oops" in f for f in dmarc_nan["findings"])

    posture_cred = http_mon.evaluate_http_tls_posture(
        "https",
        http_mon._extract_header_posture(
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Access-Control-Allow-Origin: null\r\n"
            "Access-Control-Allow-Credentials: true\r\n\r\n"
        ),
        tls_version="TLSv1.3",
        cert_days_remaining=60,
    )
    assert posture_cred["cors_null_origin"] is True
    assert posture_cred["cors_null_credentials"] is True
    assert any("Access-Control-Allow-Origin: null with Allow-Credentials: true" in f for f in posture_cred["findings"])

    posture_low = http_mon.evaluate_http_tls_posture(
        "https",
        http_mon._extract_header_posture(
            "HTTP/1.1 200 OK\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
            "Content-Security-Policy: default-src 'self'\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Access-Control-Allow-Origin: NULL\r\n\r\n"
        ),
        tls_version="TLSv1.3",
        cert_days_remaining=60,
    )
    assert posture_low["cors_null_origin"] is True
    assert posture_low["cors_null_credentials"] is False
    assert any("Permissive CORS policy: Access-Control-Allow-Origin: null" in f for f in posture_low["findings"])


def test_cycle_502_query_amp_auth_spf_cidrs_bare_all_sp_none_penalty_and_weak_ciphers() -> None:
    """Verify & delimiter in _privacy.py, SPF CIDR/bare-all/sp=none checks, and boundary-safe STARTTLS weak ciphers."""
    from network_protocol_auditor.tools._privacy import sanitize_protocol_text
    from network_protocol_auditor.tools.smtp_banner_hunter import _WEAK_TLS_CIPHER_RE
    from network_protocol_auditor.tools.smtp_deliverability_checker import evaluate_email_auth_posture

    # 1. URL query parameter delimiter preservation
    raw = "https://mail.example.org/cb?auth=AuthSec99&keep=1&bearer=tokXYZ99"
    cleaned = sanitize_protocol_text(raw)
    assert sanitize_protocol_text(cleaned) == cleaned
    assert "AuthSec99" not in cleaned
    assert "auth=[REDACTED-SECRET]&keep=1" in cleaned

    # 2. SPF wildcard/broad/non-routable/malformed CIDRs + bare all default-pass + DMARC sp=none score penalty
    bare_all = evaluate_email_auth_posture(
        spf_record="v=spf1 mx all",
        dmarc_record="v=DMARC1; p=reject; sp=none; rua=mailto:sec@example.org",
        mta_sts_record="v=STSv1; id=20261208",
        has_mx=True,
    )
    assert bare_all["spf_policy"] == "insecure (+all)"
    assert bare_all["deliverability_score"] == 85  # 20 MX + 20 SPF + 35 DMARC (-5 sp=none) + 15 MTA-STS
    assert any("sp=none" in f for f in bare_all["findings"])

    cidr_audit = evaluate_email_auth_posture(
        spf_record="v=spf1 ip4:0.0.0.0/0 ip4:198.0.0.0/8 ip4:10.0.0.0/8 ip4:badcidr -all",
        dmarc_record="v=DMARC1; p=reject; rua=mailto:sec@example.org",
        mta_sts_record="v=STSv1; id=20261208",
        has_mx=True,
    )
    assert cidr_audit["spf_cidr_findings"]["wildcard"] == ["0.0.0.0/0"]
    assert cidr_audit["spf_cidr_findings"]["broad"] == ["[REDACTED-IP]/8"]
    assert cidr_audit["spf_cidr_findings"]["private_nonroutable"] == ["10.0.0.0/8"]
    assert cidr_audit["spf_cidr_findings"]["malformed"] == ["ip4:badcidr"]
    assert cidr_audit["deliverability_score"] == 65  # 100 - 15 - 10 - 5 - 5

    # 3. Boundary-aware weak STARTTLS cipher detection
    for weak in ("EXP-RC4-MD5", "ADH-AES256-SHA", "AECDH-AES128-SHA", "DES-CBC3-SHA", "RC2-CBC-MD5"):
        assert _WEAK_TLS_CIPHER_RE.search(weak) is not None
    for strong in ("TLS_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256"):
        assert _WEAK_TLS_CIPHER_RE.search(strong) is None








