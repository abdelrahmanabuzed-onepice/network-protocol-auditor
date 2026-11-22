"""Unified CLI dispatcher for the Network Protocol Auditor suite.

Exposes subcommands for all 10 network diagnostic tools.
"""

import sys
import argparse
from pathlib import Path
from typing import Optional, List

_src_dir = str(Path(__file__).resolve().parent.parent)
if _src_dir not in sys.path:
    sys.path.insert(0, _src_dir)

from network_protocol_auditor.tools.smtp_deliverability_checker import (
    build_parser as build_smtp_checker_parser,
    main as main_smtp_checker,
)
from network_protocol_auditor.tools.dnsbl_reputation_scanner import (
    build_parser as build_dnsbl_parser,
    main as main_dnsbl,
)
from network_protocol_auditor.tools.dns_resolver_benchmark import (
    build_parser as build_dns_bench_parser,
    main as main_dns_bench,
)
from network_protocol_auditor.tools.http_latency_sla_monitor import (
    build_parser as build_http_sla_parser,
    main as main_http_sla,
)
from network_protocol_auditor.tools.socks5_proxy_rotator_probe import (
    build_parser as build_socks5_parser,
    main as main_socks5,
)
from network_protocol_auditor.tools.tcp_socket_health_prober import (
    build_parser as build_socket_health_parser,
    main as main_socket_health,
)
from network_protocol_auditor.tools.smtp_banner_hunter import (
    build_parser as build_banner_hunter_parser,
    main as main_banner_hunter,
)
from network_protocol_auditor.tools.icmp_jitter_profiler import (
    build_parser as build_icmp_jitter_parser,
    main as main_icmp_jitter,
)
from network_protocol_auditor.tools.network_adapter_bandwidth_meter import (
    build_parser as build_bandwidth_parser,
    main as main_bandwidth,
)
from network_protocol_auditor.tools.packet_pcap_analyzer import (
    build_parser as build_pcap_parser,
    main as main_pcap,
)


def build_parser() -> argparse.ArgumentParser:
    """Build the root argument parser with subcommands."""
    parser = argparse.ArgumentParser(
        prog="netprotocol-cli",
        description="Network Protocol Auditor: Diagnostic monitoring, SLA verification, and protocol analysis suite."
    )
    subparsers = parser.add_subparsers(dest="subcommand", help="Available audit subcommands")

    subparsers.add_parser(
        "smtp-deliverability",
        parents=[build_smtp_checker_parser()],
        add_help=False,
        help="Audit MX topology, SPF, DMARC, and mailbox handshake deliverability.",
    )
    subparsers.add_parser(
        "dnsbl-reputation",
        parents=[build_dnsbl_parser()],
        add_help=False,
        help="Concurrently query DNSBL blocklists for IP reputation.",
    )
    subparsers.add_parser(
        "dns-benchmark",
        parents=[build_dns_bench_parser()],
        add_help=False,
        help="Benchmark query latency across public DNS resolvers.",
    )
    subparsers.add_parser(
        "http-sla",
        parents=[build_http_sla_parser()],
        add_help=False,
        help="Break down HTTP request latency (DNS, TCP, TLS, TTFB, Transfer).",
    )
    subparsers.add_parser(
        "socks5-probe",
        parents=[build_socks5_parser()],
        add_help=False,
        help="Probe SOCKS5 proxy handshake, auth, and egress connectivity.",
    )
    subparsers.add_parser(
        "socket-health",
        parents=[build_socket_health_parser()],
        add_help=False,
        help="Audit TCP socket bind availability and detect port collisions.",
    )
    subparsers.add_parser(
        "smtp-banner-hunter",
        parents=[build_banner_hunter_parser()],
        add_help=False,
        help="Harvest SMTP 220 banners and fingerprint MTA software.",
    )
    subparsers.add_parser(
        "icmp-jitter",
        parents=[build_icmp_jitter_parser()],
        add_help=False,
        help="Profile ICMP round-trip latency and RFC 3550 jitter variance.",
    )
    subparsers.add_parser(
        "bandwidth-meter",
        parents=[build_bandwidth_parser()],
        add_help=False,
        help="Measure real-time adapter throughput and packet rates.",
    )
    subparsers.add_parser(
        "pcap-analyzer",
        parents=[build_pcap_parser()],
        add_help=False,
        help="Analyze offline PCAP captures for protocol distribution and top talkers.",
    )

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI dispatcher execution."""
    parser = build_parser()
    if argv is None:
        argv = sys.argv[1:]

    if not argv:
        parser.print_help()
        return 0

    args, remaining = parser.parse_known_args(argv)

    handlers = {
        "smtp-deliverability": main_smtp_checker,
        "dnsbl-reputation": main_dnsbl,
        "dns-benchmark": main_dns_bench,
        "http-sla": main_http_sla,
        "socks5-probe": main_socks5,
        "socket-health": main_socket_health,
        "smtp-banner-hunter": main_banner_hunter,
        "icmp-jitter": main_icmp_jitter,
        "bandwidth-meter": main_bandwidth,
        "pcap-analyzer": main_pcap,
    }

    handler = handlers.get(args.subcommand)
    if handler:
        return handler(remaining)

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
