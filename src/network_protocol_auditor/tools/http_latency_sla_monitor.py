"""HTTP and TLS latency SLA diagnostic monitor.

Deconstructs HTTP request lifecycle timings into discrete phases:
DNS resolution, TCP connection, TLS handshake, Time to First Byte (TTFB),
and response transfer.
"""

import sys
import ssl
import time
import socket
import argparse
from urllib.parse import urlparse
from typing import Dict, Any, Optional, List


def execute_http_latency_sla_monitor(
    url: str,
    sla_total_ms: float = 1000.0,
    sla_ttfb_ms: float = 500.0,
    timeout: float = 10.0
) -> Dict[str, Any]:
    """Measure detailed HTTP latency breakdown and verify SLA thresholds."""
    if not url.startswith(("http://", "https://")):
        url = f"https://{url}"

    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    hostname = parsed.hostname or "localhost"
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path if parsed.path else "/"
    if parsed.query:
        path += f"?{parsed.query}"

    metrics: Dict[str, Any] = {
        "url": url,
        "scheme": scheme,
        "host": hostname,
        "port": port,
        "dns_lookup_ms": 0.0,
        "tcp_connect_ms": 0.0,
        "tls_handshake_ms": 0.0,
        "ttfb_ms": 0.0,
        "transfer_ms": 0.0,
        "total_latency_ms": 0.0,
        "status_code": None,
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
        addr_info = socket.getaddrinfo(hostname, port, socket.AF_INET, socket.SOCK_STREAM)
        target_ip = addr_info[0][4][0]
        metrics["dns_lookup_ms"] = round((time.perf_counter() - t_dns_start) * 1000.0, 2)

        # Phase 2: TCP Connect
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.settimeout(timeout)
        conn_sock = raw_sock
        t_tcp_start = time.perf_counter()
        raw_sock.connect((target_ip, port))
        metrics["tcp_connect_ms"] = round((time.perf_counter() - t_tcp_start) * 1000.0, 2)

        # Phase 3: TLS Handshake (if HTTPS)
        if scheme == "https":
            ctx = ssl.create_default_context()
            t_tls_start = time.perf_counter()
            conn_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
            metrics["tls_handshake_ms"] = round((time.perf_counter() - t_tls_start) * 1000.0, 2)

        # Phase 4: Request send and TTFB
        request_headers = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            f"User-Agent: NetProtocolAuditor/1.0\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8")

        t_req_start = time.perf_counter()
        conn_sock.sendall(request_headers)

        first_chunk = conn_sock.recv(1)
        metrics["ttfb_ms"] = round((time.perf_counter() - t_req_start) * 1000.0, 2)

        # Phase 5: Transfer remainder
        t_transfer_start = time.perf_counter()
        received = bytearray(first_chunk)
        while True:
            chunk = conn_sock.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        metrics["transfer_ms"] = round((time.perf_counter() - t_transfer_start) * 1000.0, 2)

        # Parse HTTP status code from header
        response_text = received.decode("iso-8859-1", errors="replace")
        first_line = response_text.split("\r\n", 1)[0]
        parts = first_line.split(" ", 2)
        if len(parts) >= 2 and parts[1].isdigit():
            metrics["status_code"] = int(parts[1])

        total_elapsed = (time.perf_counter() - t_start) * 1000.0
        metrics["total_latency_ms"] = round(total_elapsed, 2)

        # SLA Compliance verification
        sla_pass = (
            metrics["total_latency_ms"] <= sla_total_ms
            and metrics["ttfb_ms"] <= sla_ttfb_ms
        )
        metrics["sla_met"] = sla_pass

    except Exception as exc:
        metrics["error"] = str(exc)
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
    if res['scheme'] == 'https':
        print(f"TLS Handshake:  {res['tls_handshake_ms']} ms")
    print(f"TTFB:           {res['ttfb_ms']} ms")
    print(f"Transfer:       {res['transfer_ms']} ms")
    print(f"Total Latency:  {res['total_latency_ms']} ms")
    print(f"SLA Status:     {'MET' if res['sla_met'] else 'BREACHED'}")
    if res['error']:
        print(f"Error: {res['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
