"""HTTP and TLS latency SLA diagnostic monitor.

Deconstructs HTTP request lifecycle timings into discrete phases:
DNS resolution, TCP connection, TLS handshake, Time to First Byte (TTFB),
response transfer, certificate validity, and defensive HTTP header posture.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import logging
import socket
import ssl
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

_BLOCKED_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}
_IMDS_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_IMDS_EC2_V6 = ipaddress.ip_address("fd00:ec2::254")
_ALIBABA_IMDS_IP = ipaddress.ip_address("100.100.100.200")


def _is_blocked_metadata_or_unspecified_ip(ip_str: str) -> bool:
    """Return True for link-local IMDS, EC2/Alibaba metadata, or unspecified wildcard IPs."""
    clean = (ip_str or "").strip().strip("[]").split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_unspecified or addr.is_link_local:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _IMDS_V4_NET or addr == _ALIBABA_IMDS_IP
    return addr == _IMDS_EC2_V6

from network_protocol_auditor.tools._privacy import (
    redact_target_ip,
    sanitize_protocol_text,
)

logger = logging.getLogger(__name__)

_TLS_PROXY_ISSUERS = (
    ("avast", "Avast Web/Mail Shield"),
    ("avg", "AVG Web Shield"),
    ("kaspersky", "Kaspersky Anti-Virus Proxy"),
    ("bitdefender", "Bitdefender TLS Shield"),
    ("eset", "ESET SSL Protocol Filtering"),
    ("zscaler", "Zscaler Cloud Proxy"),
    ("netskope", "Netskope TLS Proxy"),
    ("fortinet", "Fortinet SSL Inspection"),
    ("fiddler", "Fiddler Root CA"),
)


def _detect_tls_interception(cert: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Check whether peer X.509 certificate issuer indicates a local/corporate TLS proxy."""
    if not cert:
        return {"tls_interception_detected": False, "tls_interception_vendor": None}
    issuer_parts: List[str] = []
    for rdn in cert.get("issuer", ()):
        for _k, v in rdn:
            issuer_parts.append(str(v))
    issuer_text = " ".join(issuer_parts).lower()
    for token, vendor in _TLS_PROXY_ISSUERS:
        if token in issuer_text:
            return {"tls_interception_detected": True, "tls_interception_vendor": vendor}
    return {"tls_interception_detected": False, "tls_interception_vendor": None}


def _extract_cert_expiry_days(cert: Optional[Dict[str, Any]]) -> Optional[int]:
    """Compute days remaining on X.509 certificate notAfter timestamp."""
    if not cert or "notAfter" not in cert:
        return None
    raw = str(cert["notAfter"])
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"):
        try:
            expiry = dt.datetime.strptime(raw, fmt).replace(tzinfo=dt.timezone.utc)
            now = dt.datetime.now(dt.timezone.utc)
            return int((expiry - now).total_seconds() // 86400)
        except ValueError:
            continue
    return None


def _extract_header_posture(response_text: str) -> Dict[str, Any]:
    """Extract defensive HTTP header telemetry from the HTTP response head."""
    head = response_text.split("\r\n\r\n", 1)[0]
    headers: Dict[str, str] = {}
    for line in head.splitlines()[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers[k.strip().lower()] = sanitize_protocol_text(v.strip())
    csp_raw = (headers.get("content-security-policy") or "").lower()
    ref_raw = (headers.get("referrer-policy") or "").strip().lower()
    return {
        "server": headers.get("server"),
        "hsts_present": "strict-transport-security" in headers,
        "csp_present": "content-security-policy" in headers,
        "csp_unsafe": ("'unsafe-inline'" in csp_raw or "'unsafe-eval'" in csp_raw) if csp_raw else False,
        "x_content_type_options": headers.get("x-content-type-options"),
        "x_frame_options": headers.get("x-frame-options"),
        "referrer_policy": headers.get("referrer-policy"),
        "referrer_unsafe": ref_raw == "unsafe-url",
        "cors_allow_origin": headers.get("access-control-allow-origin"),
        "cors_allow_credentials": (headers.get("access-control-allow-credentials") or "").lower() == "true",
    }


def evaluate_http_tls_posture(
    scheme: str,
    header_posture: Dict[str, Any],
    tls_version: Optional[str] = None,
    cert_days_remaining: Optional[int] = None,
) -> Dict[str, Any]:
    """Grade defensive HTTP/TLS configuration without executing intrusive payloads."""
    score = 100
    findings: List[str] = []
    weak_tls = bool(tls_version and tls_version.upper() in {"SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"})
    cert_expired = (cert_days_remaining <= 0) if cert_days_remaining is not None else None
    cors_wildcard_credentials = (
        header_posture.get("cors_allow_origin") == "*"
        and header_posture.get("cors_allow_credentials") is True
    )
    hsts_missing_on_https = scheme == "https" and not header_posture.get("hsts_present")

    if scheme == "http":
        score -= 20
        findings.append("Endpoint served over unencrypted HTTP; migrate to HTTPS.")
    if weak_tls:
        score -= 30
        findings.append(f"Deprecated TLS protocol negotiated ({tls_version}); enforce TLSv1.2+.")
    if cert_expired is True:
        score -= 35
        findings.append("X.509 certificate is expired.")
    elif cert_days_remaining is not None and cert_days_remaining < 14:
        score -= 10
        findings.append(f"X.509 certificate expires soon ({cert_days_remaining} days remaining).")
    if hsts_missing_on_https:
        score -= 15
        findings.append("Missing Strict-Transport-Security header on HTTPS endpoint.")
    if not header_posture.get("csp_present"):
        score -= 15
        findings.append("Missing Content-Security-Policy header.")
    if (header_posture.get("x_content_type_options") or "").lower() != "nosniff":
        score -= 10
        findings.append("Missing X-Content-Type-Options: nosniff header.")
    if not header_posture.get("x_frame_options"):
        score -= 10
        findings.append("Missing X-Frame-Options clickjacking guard.")
    if cors_wildcard_credentials:
        score -= 25
        findings.append("Unsafe CORS policy: Access-Control-Allow-Origin: * with Allow-Credentials: true.")
    if header_posture.get("csp_unsafe"):
        score -= 10
        findings.append("Weak CSP policy: permits 'unsafe-inline' or 'unsafe-eval'.")
    if header_posture.get("referrer_unsafe"):
        score -= 5
        findings.append("Weak Referrer-Policy: 'unsafe-url' leaks full URLs cross-origin.")

    score = max(0, score)
    if score >= 95:
        grade = "A+"
    elif score >= 85:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 60:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"

    return {
        "score": score,
        "grade": grade,
        "weak_tls": weak_tls,
        "cert_expired": cert_expired,
        "cors_wildcard_credentials": cors_wildcard_credentials,
        "hsts_missing_on_https": hsts_missing_on_https,
        "findings": findings,
    }


def _strip_url_userinfo(raw_url: str) -> str:
    """Remove any embedded credentials in URL before parsing or output."""
    parsed = urlparse(raw_url)
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parsed.port}" if parsed.port else host
    out = f"{parsed.scheme}://{netloc}{parsed.path or '/'}"
    if parsed.query:
        out += f"?{parsed.query}"
    return out


def execute_http_latency_sla_monitor(
    url: str,
    sla_total_ms: float = 1000.0,
    sla_ttfb_ms: float = 500.0,
    timeout: float = 10.0,
    max_bytes: int = 2_097_152,
) -> Dict[str, Any]:
    """Measure detailed HTTP latency breakdown, TLS metadata, and SLA thresholds."""
    # Validate raw input before urlparse/urlsplit, because Python 3.11+ silently strips \r/\n/\t.
    low_raw = url.lower()
    if any(ch in url for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        raise ValueError("URL host and path must not contain CR/LF/NUL control characters.")

    raw_stripped = url.strip()
    if "://" in raw_stripped:
        raw_scheme = raw_stripped.split("://", 1)[0].strip().lower()
        if raw_scheme not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme {raw_scheme!r}; only http/https allowed.")
        url = raw_stripped
    else:
        url = f"https://{raw_stripped}"

    clean_url = _strip_url_userinfo(url)
    parsed = urlparse(clean_url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or "localhost"
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path if parsed.path else "/"
    if parsed.query:
        path += f"?{parsed.query}"

    if any(ch in hostname or ch in path or ch in clean_url for ch in ("\r", "\n", "\x00")):
        raise ValueError("URL host and path must not contain CR/LF/NUL control characters.")
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme {scheme!r}; only http/https allowed.")
    clean_host_check = hostname.strip().strip("[]").rstrip(".").lower()
    if clean_host_check in _BLOCKED_METADATA_HOSTS or clean_host_check.endswith((".internal", ".onion")) or _is_blocked_metadata_or_unspecified_ip(clean_host_check):
        raise ValueError(f"Refusing cloud metadata, restricted, or unspecified HTTP target: {redact_target_ip(clean_host_check)}")

    safe_host = redact_target_ip(hostname)
    safe_url = sanitize_protocol_text(clean_url)

    metrics: Dict[str, Any] = {
        "url": safe_url,
        "scheme": scheme,
        "host": safe_host,
        "port": port,
        "dns_lookup_ms": 0.0,
        "tcp_connect_ms": 0.0,
        "tls_handshake_ms": 0.0,
        "tls_version": None,
        "tls_cipher": None,
        "cert_days_remaining": None,
        "tls_interception_detected": False,
        "tls_interception_vendor": None,
        "ttfb_ms": 0.0,
        "transfer_ms": 0.0,
        "total_latency_ms": 0.0,
        "bytes_received": 0,
        "response_truncated": False,
        "status_code": None,
        "security_headers": {},
        "security_posture": {},
        "sla_total_target_ms": sla_total_ms,
        "sla_ttfb_target_ms": sla_ttfb_ms,
        "sla_met": False,
        "error": None,
    }

    t_start = time.perf_counter()
    raw_sock: Optional[socket.socket] = None
    conn_sock: Optional[socket.socket] = None

    try:
        # Phase 1: DNS Lookup
        t_dns_start = time.perf_counter()
        addr_info = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
        family, socktype, proto, _canonname, sockaddr = addr_info[0]
        if _is_blocked_metadata_or_unspecified_ip(str(sockaddr[0])):
            raise ValueError(f"Resolved IP {redact_target_ip(str(sockaddr[0]))} is blocked by cloud metadata/unspecified guard.")
        metrics["dns_lookup_ms"] = round((time.perf_counter() - t_dns_start) * 1000.0, 2)

        # Phase 2: TCP Connect
        raw_sock = socket.socket(family, socktype, proto)
        raw_sock.settimeout(timeout)
        conn_sock = raw_sock
        t_tcp_start = time.perf_counter()
        raw_sock.connect(sockaddr)
        metrics["tcp_connect_ms"] = round((time.perf_counter() - t_tcp_start) * 1000.0, 2)

        # Phase 3: TLS Handshake (if HTTPS)
        if scheme == "https":
            ctx = ssl.create_default_context()
            t_tls_start = time.perf_counter()
            conn_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
            metrics["tls_handshake_ms"] = round((time.perf_counter() - t_tls_start) * 1000.0, 2)
            metrics["tls_version"] = conn_sock.version()
            cipher_info = conn_sock.cipher()
            metrics["tls_cipher"] = cipher_info[0] if cipher_info else None
            peer_cert = conn_sock.getpeercert()
            metrics["cert_days_remaining"] = _extract_cert_expiry_days(peer_cert)
            metrics.update(_detect_tls_interception(peer_cert))

        # Phase 4: Request send and TTFB (preserve non-default port in Host header)
        default_port = 443 if scheme == "https" else 80
        host_header = hostname if ":" not in hostname else f"[{hostname}]"
        if port != default_port:
            host_header = f"{host_header}:{port}"
        request_headers = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: NetProtocolAuditor/1.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")

        t_req_start = time.perf_counter()
        conn_sock.sendall(request_headers)

        first_chunk = conn_sock.recv(1)
        metrics["ttfb_ms"] = round((time.perf_counter() - t_req_start) * 1000.0, 2)

        # Phase 5: Transfer remainder (bounded to prevent memory exhaustion DoS)
        t_transfer_start = time.perf_counter()
        cap = max(1, int(max_bytes))
        received = bytearray(first_chunk[:cap])
        if len(received) >= cap and first_chunk:
            metrics["response_truncated"] = True
        else:
            while True:
                remaining = cap - len(received)
                if remaining <= 0:
                    metrics["response_truncated"] = True
                    break
                chunk = conn_sock.recv(min(4096, remaining))
                if not chunk:
                    break
                received.extend(chunk)
        metrics["bytes_received"] = len(received)
        metrics["transfer_ms"] = round((time.perf_counter() - t_transfer_start) * 1000.0, 2)

        # Parse HTTP status code and security headers
        response_text = received.decode("iso-8859-1", errors="replace")
        first_line = response_text.split("\r\n", 1)[0]
        parts = first_line.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            metrics["status_code"] = int(parts[1])
        metrics["security_headers"] = _extract_header_posture(response_text)
        metrics["security_posture"] = evaluate_http_tls_posture(
            scheme=scheme,
            header_posture=metrics["security_headers"],
            tls_version=metrics["tls_version"],
            cert_days_remaining=metrics["cert_days_remaining"],
        )

        total_elapsed = (time.perf_counter() - t_start) * 1000.0
        metrics["total_latency_ms"] = round(total_elapsed, 2)

        metrics["sla_met"] = (
            metrics["total_latency_ms"] <= sla_total_ms
            and metrics["ttfb_ms"] <= sla_ttfb_ms
        )

    except Exception as exc:
        safe_err = sanitize_protocol_text(str(exc))
        logger.debug("HTTP latency probe failed for %s: %s", safe_host, safe_err)
        metrics["error"] = safe_err
        metrics["total_latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
        metrics["sla_met"] = False
    finally:
        for sock in (conn_sock, raw_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass

    return metrics


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Profile HTTP/SLA latency lifecycle: DNS, TCP, TLS, TTFB, and Transfer."
    )
    parser.add_argument("--url", "-u", default="https://example.com", help="Target URL to benchmark.")
    parser.add_argument("--sla-total-ms", type=float, default=1000.0, help="Maximum acceptable total latency (ms).")
    parser.add_argument("--sla-ttfb-ms", type=float, default=500.0, help="Maximum acceptable TTFB (ms).")
    parser.add_argument("--timeout", "-t", type=float, default=10.0, help="Socket timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_http_latency_sla_monitor(
            url=args.url,
            sla_total_ms=args.sla_total_ms,
            sla_ttfb_ms=args.sla_ttfb_ms,
            timeout=args.timeout,
        )
        print(f"Target URL: {res['url']}")
        print(f"Status Code: {res['status_code']}")
        print(f"DNS Resolution: {res['dns_lookup_ms']} ms")
        print(f"TCP Connect:    {res['tcp_connect_ms']} ms")
        if res["scheme"] == "https":
            print(f"TLS Handshake:  {res['tls_handshake_ms']} ms")
            if res.get("tls_version"):
                print(f"TLS Version:    {res['tls_version']} (Days left: {res.get('cert_days_remaining')})")
        print(f"TTFB:           {res['ttfb_ms']} ms")
        print(f"Transfer:       {res['transfer_ms']} ms")
        print(f"Total Latency:  {res['total_latency_ms']} ms")
        print(f"SLA Status:     {'MET' if res['sla_met'] else 'BREACHED'}")
        if res["error"]:
            print(f"Error: {res['error']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"HTTP latency monitor error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
