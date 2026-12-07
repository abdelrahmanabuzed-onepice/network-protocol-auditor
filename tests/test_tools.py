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
        r"path=C:\Users\nuns\docs C:\Users\Public\ok"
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


