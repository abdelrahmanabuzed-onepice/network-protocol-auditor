"""Concurrent DNSBL blocklist reputation scanner.

Queries major DNS-based blackhole lists concurrently to assess IP reputation
and deliverability risk.
"""

import sys
import time
import socket
import ipaddress
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Optional

from network_protocol_auditor.tools._privacy import (
    has_control_chars,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import validate_positive_timeout

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False

_ORIG_GETHOSTBYNAME_EX = socket.gethostbyname_ex

DEFAULT_BLOCKLISTS = [
    "zen.spamhaus.org",
    "b.barracudacentral.org",
    "bl.spamcop.net",
    "dnsbl.sorbs.net",
    "psbl.surriel.com",
    "bl.nordspam.com",
]


def reverse_ip_octets(ip_str: str) -> str:
    """Validate and reverse IPv4 octets for DNSBL query lookup."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ipaddress.AddressValueError as exc:
        raise ValueError(f"Invalid IPv4 address format: {ip_str}") from exc
    return ".".join(reversed(str(addr).split(".")))


_DNSBL_LOOPBACK_NET = ipaddress.IPv4Network("127.0.0.0/8")
_DNSBL_POLICY_CODES = frozenset({"127.255.255.252", "127.255.255.254", "127.255.255.255"})


def _is_valid_dnsbl_listing(ips: List[str]) -> tuple[bool, Optional[str]]:
    """Validate RFC 5782 127.0.0.0/8 DNSBL answers and distinguish policy/hijack responses."""
    valid_hits = False
    for raw_ip in ips:
        tok = str(raw_ip or "").strip()
        try:
            addr = ipaddress.IPv4Address(tok)
        except ipaddress.AddressValueError:
            return False, sanitize_protocol_text(f"Non-IPv4 DNSBL response: {tok}")
        if addr not in _DNSBL_LOOPBACK_NET:
            return False, sanitize_protocol_text(f"Non-127/8 DNSBL response: {tok}")
        if tok in _DNSBL_POLICY_CODES:
            return False, f"Policy block response ({tok})"
        valid_hits = True
    return valid_hits, None


def query_single_dnsbl(reversed_ip: str, zone: str, timeout: float = 3.0) -> Dict[str, Any]:
    """Perform a single thread-safe DNSBL A-record lookup with RFC 5782 127/8 verification."""
    query_host = f"{reversed_ip}.{zone}"
    start_time = time.perf_counter()
    listed = False
    resolved_ips: List[str] = []
    status_error: Optional[str] = None

    use_dnspython = DNS_AVAILABLE and (socket.gethostbyname_ex is _ORIG_GETHOSTBYNAME_EX)
    try:
        if use_dnspython:
            resolver = dns.resolver.Resolver(configure=True)
            resolver.lifetime = timeout
            answers = resolver.resolve(query_host, "A")
            resolved_ips = [rdata.to_text() for rdata in answers]
        else:
            answers = socket.gethostbyname_ex(query_host)
            resolved_ips = list(answers[2])
        if resolved_ips:
            listed, status_error = _is_valid_dnsbl_listing(resolved_ips)
    except Exception:
        listed = False

    elapsed_ms = (time.perf_counter() - start_time) * 1000.0
    payload: Dict[str, Any] = {
        "zone": zone,
        "query_host": query_host,
        "listed": listed,
        "resolved_addresses": [sanitize_protocol_text(ip) for ip in resolved_ips],
        "response_time_ms": round(elapsed_ms, 2),
    }
    if status_error:
        payload["error"] = status_error
    return payload


def execute_dnsbl_reputation_scanner(
    ip: str,
    blocklists: Optional[List[str]] = None,
    timeout: float = 3.0,
    max_workers: int = 6
) -> Dict[str, Any]:
    """Execute concurrent DNSBL reputation audit for the given IPv4 address."""
    timeout = validate_positive_timeout(timeout)
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError("max_workers must be an integer.")
    if not isinstance(ip, str) or has_control_chars(ip):
        raise ValueError("Target IP must not contain control characters.")
    clean_ip = ip.strip()
    rev_ip = reverse_ip_octets(clean_ip)
    raw_zones = blocklists if blocklists is not None else DEFAULT_BLOCKLISTS
    zones = list(
        dict.fromkeys(
            z.strip().strip(".").lower()
            for z in raw_zones
            if isinstance(z, str) and z.strip().strip(".") and not has_control_chars(z) and " " not in z
        )
    ) or list(DEFAULT_BLOCKLISTS)

    workers = max(1, min(int(max_workers), 32))
    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(workers, len(zones))) as executor:
        future_map = {
            executor.submit(query_single_dnsbl, rev_ip, zone, timeout): zone
            for zone in zones
        }
        for future in as_completed(future_map):
            try:
                results.append(future.result())
            except Exception as err:
                zone = future_map[future]
                results.append({
                    "zone": zone,
                    "query_host": f"{rev_ip}.{zone}",
                    "listed": False,
                    "resolved_addresses": [],
                    "response_time_ms": 0.0,
                    "error": sanitize_protocol_text(str(err)),
                })

    results.sort(key=lambda r: r["zone"])
    listed_count = sum(1 for r in results if r["listed"])
    clean_count = len(results) - listed_count

    return {
        "target_ip": clean_ip,
        "reversed_ip": rev_ip,
        "total_checked": len(results),
        "listed_count": listed_count,
        "clean_count": clean_count,
        "reputation_status": "LISTED" if listed_count > 0 else "CLEAN",
        "results": results,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Concurrently query DNSBL blocklists to assess IPv4 reputation."
    )
    parser.add_argument("--ip", "-i", default="127.0.0.1", help="Target IPv4 address to scan.")
    parser.add_argument("--blocklists", "-b", nargs="*", default=None, help="Custom list of DNSBL zones.")
    parser.add_argument("--timeout", "-t", type=float, default=3.0, help="Query timeout in seconds.")
    parser.add_argument("--workers", "-w", type=int, default=6, help="Concurrent worker thread count.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_dnsbl_reputation_scanner(
            ip=args.ip,
            blocklists=args.blocklists,
            timeout=args.timeout,
            max_workers=args.workers
        )
        print(f"Target IP: {res['target_ip']}")
        print(f"Total Blocklists Checked: {res['total_checked']}")
        print(f"Listed Count: {res['listed_count']}")
        print(f"Reputation Status: {res['reputation_status']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"DNSBL scanner error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
