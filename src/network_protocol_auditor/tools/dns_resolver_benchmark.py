"""DNS resolver latency benchmark tool.

Evaluates response times and query reliability across public and private
DNS resolvers to identify optimal resolution performance.
"""

import sys
import time
import socket
import argparse
from typing import List, Dict, Any, Optional

from network_protocol_auditor.tools._privacy import (
    has_control_chars,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import (
    validate_bounded_int,
    validate_positive_timeout,
    validate_ssrf_host,
)

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

DEFAULT_RESOLVERS = {
    "Cloudflare Primary": "1.1.1.1",
    "Cloudflare Secondary": "1.0.0.1",
    "Google Primary": "8.8.8.8",
    "Google Secondary": "8.8.4.4",
    "Quad9 Primary": "9.9.9.9",
    "OpenDNS Primary": "208.67.222.222",
}


def benchmark_single_resolver(
    name: str,
    ip: str,
    domain: str,
    iterations: int = 3,
    timeout: float = 2.0
) -> Dict[str, Any]:
    """Benchmark a single resolver over multiple iterations."""
    if not isinstance(name, str) or not name.strip() or has_control_chars(name):
        raise ValueError("Resolver name must be a non-empty string without control characters.")
    ip_err = validate_ssrf_host(ip)
    if ip_err:
        raise ValueError(f"Invalid resolver target: {ip_err}")
    domain_err = validate_ssrf_host(domain)
    if domain_err:
        raise ValueError(f"Invalid benchmark domain: {domain_err}")
    iterations = validate_bounded_int(iterations, "iterations", minimum=1, maximum=50)
    timeout = validate_positive_timeout(timeout)

    latencies: List[float] = []
    failures = 0

    for _ in range(iterations):
        t_start = time.perf_counter()
        success = False
        if DNS_AVAILABLE:
            res = dns.resolver.Resolver(configure=False)
            res.nameservers = [ip]
            res.lifetime = timeout
            try:
                answers = res.resolve(domain, "A")
                if len(answers) > 0:
                    success = True
            except Exception:
                success = False
        else:
            # Fallback simple UDP connect probe
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            try:
                # Basic 53 UDP probe
                sock.connect((ip, 53))
                success = True
            except Exception:
                success = False
            finally:
                sock.close()

        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        if success:
            latencies.append(round(elapsed_ms, 2))
        else:
            failures += 1

    avg_ms = round(sum(latencies) / len(latencies), 2) if latencies else None
    min_ms = min(latencies) if latencies else None
    max_ms = max(latencies) if latencies else None

    return {
        "name": name,
        "ip": ip,
        "queries_sent": iterations,
        "successful_responses": len(latencies),
        "failures": failures,
        "latencies_ms": latencies,
        "avg_ms": avg_ms,
        "min_ms": min_ms,
        "max_ms": max_ms,
    }


def execute_dns_resolver_benchmark(
    domain: str = "example.com",
    resolvers: Optional[Dict[str, str]] = None,
    iterations: int = 3,
    timeout: float = 2.0
) -> Dict[str, Any]:
    """Execute latency benchmark across target resolvers."""
    domain_err = validate_ssrf_host(domain)
    if domain_err:
        raise ValueError(f"Invalid benchmark domain: {domain_err}")
    iterations = validate_bounded_int(iterations, "iterations", minimum=1, maximum=50)
    timeout = validate_positive_timeout(timeout)

    targets = resolvers if resolvers is not None else DEFAULT_RESOLVERS
    if not isinstance(targets, dict) or not targets:
        raise ValueError("Resolvers mapping must be a non-empty dictionary.")
    benchmark_results: List[Dict[str, Any]] = []

    for name, ip in targets.items():
        bench = benchmark_single_resolver(name, ip, domain, iterations=iterations, timeout=timeout)
        benchmark_results.append(bench)

    # Rank by avg_ms (None values at the end)
    ranked = sorted(
        benchmark_results,
        key=lambda r: (r["avg_ms"] is None, r["avg_ms"] or float("inf"))
    )

    fastest = ranked[0]["name"] if ranked and ranked[0]["avg_ms"] is not None else "None"

    return {
        "target_domain": domain,
        "iterations_per_resolver": iterations,
        "timeout_seconds": timeout,
        "resolvers_tested": len(benchmark_results),
        "fastest_resolver": fastest,
        "rankings": ranked,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Benchmark DNS query response latency across major public resolvers."
    )
    parser.add_argument("--domain", "-d", default="example.com", help="Target domain to resolve.")
    parser.add_argument("--iterations", "-n", type=int, default=3, help="Number of query iterations per resolver.")
    parser.add_argument("--timeout", "-t", type=float, default=2.0, help="Query timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_dns_resolver_benchmark(
            domain=args.domain,
            iterations=args.iterations,
            timeout=args.timeout
        )
        print(f"Target Domain: {res['target_domain']}")
        print(f"Fastest Resolver: {res['fastest_resolver']}")
        for rank, entry in enumerate(res["rankings"], start=1):
            avg_str = f"{entry['avg_ms']} ms" if entry['avg_ms'] is not None else "FAILED"
            print(f"  {rank}. {entry['name']} ({entry['ip']}): avg={avg_str} (success: {entry['successful_responses']}/{entry['queries_sent']})")
        return 0
    except Exception as exc:
        sys.stderr.write(f"DNS benchmark error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
