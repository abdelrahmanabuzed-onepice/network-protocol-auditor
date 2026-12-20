> [!IMPORTANT]
> **Archived / Consolidated Repository**
>
> This repository has been **archived and consolidated** as part of the 2026 portfolio cleanup and is no longer actively maintained.
>
> **Truthful Scope:** Legacy **10-tool Python network diagnostics CLI and library** (`netprotocol-cli`) covering SMTP auth/banner checks, DNSBL/DNS queries, HTTP/TLS timing, SOCKS5 probing, TCP socket probes, ICMP ping jitter, interface bandwidth, and offline PCAP inspection.
>
> **Replaced By Active, Maintained Repositories:**
> - [`netsentinel-command`](https://github.com/abdelrahmanabuzed-onepice/netsentinel-command) — https://github.com/abdelrahmanabuzed-onepice/netsentinel-command
> - [`network-intel-suite`](https://github.com/abdelrahmanabuzed-onepice/network-intel-suite) — https://github.com/abdelrahmanabuzed-onepice/network-intel-suite

# Network Protocol Auditor

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Portfolio Hub](https://img.shields.io/badge/Portfolio-network--protocol--auditor-0ea5e9)](https://abdelrahmanabuzed-onepice.github.io/#network-protocol-auditor)

A modular network protocol diagnostic and SLA monitoring toolkit engineered in Python. It provides automated tools for SMTP deliverability verification, DNSBL blocklist audits, DNS resolver latency benchmarking, HTTP lifecycle breakdown, SOCKS5 tunnel validation, socket health diagnostics, MTA banner fingerprinting, ICMP jitter profiling, adapter throughput metering, and offline PCAP packet inspection.

## Architecture

```
network-protocol-auditor/
├── pyproject.toml
├── requirements.txt
├── LICENSE
├── README.md
├── src/
│   └── network_protocol_auditor/
│       ├── __init__.py
│       ├── cli.py
│       └── tools/
│           ├── __init__.py
│           ├── smtp_deliverability_checker.py
│           ├── dnsbl_reputation_scanner.py
│           ├── dns_resolver_benchmark.py
│           ├── http_latency_sla_monitor.py
│           ├── socks5_proxy_rotator_probe.py
│           ├── tcp_socket_health_prober.py
│           ├── smtp_banner_hunter.py
│           ├── icmp_jitter_profiler.py
│           ├── network_adapter_bandwidth_meter.py
│           └── packet_pcap_analyzer.py
└── tests/
    ├── __init__.py
    ├── test_cli.py
    └── test_tools.py
```

## Tool Inventory

| # | Tool Module | Subcommand | Description |
|---|---|---|---|
| 01 | `smtp_deliverability_checker.py` | `smtp-deliverability` | Resolves MX topology, validates SPF and DMARC TXT records, and performs mailbox handshake checks. |
| 02 | `dnsbl_reputation_scanner.py` | `dnsbl-reputation` | Concurrently queries DNSBL blocklists (Spamhaus, Barracuda, SpamCop) for IPv4 reputation. |
| 03 | `dns_resolver_benchmark.py` | `dns-benchmark` | Benchmarks query response latency across public resolvers (Google, Cloudflare, Quad9). |
| 04 | `http_latency_sla_monitor.py` | `http-sla` | Deconstructs HTTP latency lifecycle into DNS, TCP connect, TLS handshake, TTFB, and transfer. |
| 05 | `socks5_proxy_rotator_probe.py` | `socks5-probe` | Validates RFC 1928/1929 SOCKS5 handshake, authentication subnegotiation, and egress tunnels. |
| 06 | `tcp_socket_health_prober.py` | `socket-health` | Executes non-blocking TCP socket bind and connect checks to detect port collisions. |
| 07 | `smtp_banner_hunter.py` | `smtp-banner-hunter` | Connects to candidate SMTP endpoints, captures 220 banners, and fingerprints MTA implementations. |
| 08 | `icmp_jitter_profiler.py` | `icmp-jitter` | Measures ICMP round-trip latency, RFC 3550 jitter variance, and transmission packet loss. |
| 09 | `network_adapter_bandwidth_meter.py` | `bandwidth-meter` | Measures real-time packet throughput and bandwidth metrics across network interfaces. |
| 10 | `packet_pcap_analyzer.py` | `pcap-analyzer` | Parses offline PCAP headers, analyzing Ethernet/IP frames, protocol distribution, and top talkers. |

## Quickstart

### Installation

```bash
git clone https://github.com/abdelrahmanabuzed-onepice/network-protocol-auditor.git
cd network-protocol-auditor
pip install -e .
```

### Usage Examples

#### Run via Unified CLI Dispatcher

```bash
# Display global help
netprotocol-cli --help

# Check SMTP deliverability posture for a domain
netprotocol-cli smtp-deliverability --domain example.com --skip-connect

# Scan an IPv4 address across DNSBL blocklists
netprotocol-cli dnsbl-reputation --ip 127.0.0.1

# Benchmark public DNS resolvers
netprotocol-cli dns-benchmark --domain example.com --iterations 3

# Deconstruct HTTP latency and SLA compliance
netprotocol-cli http-sla --url https://example.com --sla-total-ms 1000

# Audit socket bind availability
netprotocol-cli socket-health --bind-host 127.0.0.1 --bind-port 8080

# Profile ICMP jitter and packet loss
netprotocol-cli icmp-jitter --target 127.0.0.1 --count 4
```

#### Run Standalone Tool Modules

```bash
python -m network_protocol_auditor.tools.dnsbl_reputation_scanner --help
python -m network_protocol_auditor.tools.http_latency_sla_monitor --url https://example.com
```

#### Programmatic Python API

```python
from network_protocol_auditor.tools import (
    execute_dns_resolver_benchmark,
    execute_http_latency_sla_monitor,
)

# Benchmark DNS resolvers
dns_results = execute_dns_resolver_benchmark(domain="example.com", iterations=2)
print("Fastest DNS Resolver:", dns_results["fastest_resolver"])

# Inspect HTTP latency breakdown
sla_report = execute_http_latency_sla_monitor("https://example.com")
print("Total Latency (ms):", sla_report["total_latency_ms"])
```

## Running Tests

Execute the automated test suite via pytest:

```bash
pytest tests/ -v
```

## Author & Bilingual Summary (نبذة عربية)

Abdelrahman Abouzed — [GitHub `@abdelrahmanabuzed-onepice`](https://github.com/abdelrahmanabuzed-onepice) • [Portfolio Hub (`#network-protocol-auditor`)](https://abdelrahmanabuzed-onepice.github.io/#network-protocol-auditor) • [Network Intelligence Suite](https://github.com/abdelrahmanabuzed-onepice/network-intel-suite) • [NetSentinel Command](https://github.com/abdelrahmanabuzed-onepice/netsentinel-command).

**بالعربية:** أدوات تدقيق بروتوكولات الشبكة والبريد الإلكتروني (SMTP/SPF/DMARC/MTA-STS/SOCKS5) وفحص الترويسات وزمن الاستجابة وحزم PCAP مع إخفاء العناوين العامة تلقائياً.
