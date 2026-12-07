"""Offline PCAP packet capture analyzer and protocol distribution engine.

Parses raw PCAP global and per-packet headers, decodes Ethernet, IPv4, and IPv6 frames,
and computes protocol distribution metrics and top talker statistics.
"""

from __future__ import annotations

import argparse
import os
import socket
import struct
import sys
from collections import Counter
from typing import Any, Dict, List, Optional

from network_protocol_auditor.tools._privacy import (
    redact_target_ip,
    sanitize_protocol_text,
)


def parse_pcap_stream(
    file_bytes: bytes,
    top_n: int = 5,
    redact_ips: bool = False,
) -> Dict[str, Any]:
    """Parse raw bytes representing a PCAP capture (supports IPv4/IPv6 and optional IP redaction)."""
    if len(file_bytes) < 24:
        raise ValueError("File too small to contain a valid PCAP global header.")

    safe_top_n = max(1, int(top_n))
    signature = file_bytes[:4]
    if signature in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    elif signature in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    else:
        raise ValueError(f"Unrecognized PCAP signature bytes: {signature.hex()}")

    _, v_maj, v_min, _, _, snaplen, linktype = struct.unpack(f"{endian}IHHiIII", file_bytes[:24])

    offset = 24
    packet_count = 0
    total_bytes = 0
    protocols: Counter[str] = Counter()
    src_talkers: Counter[str] = Counter()
    dst_talkers: Counter[str] = Counter()
    conversations: Counter[str] = Counter()
    dest_ports: Counter[int] = Counter()

    def _fmt_ip(ip_val: str) -> str:
        return redact_target_ip(ip_val) if redact_ips else ip_val

    while offset + 16 <= len(file_bytes):
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{endian}IIII", file_bytes[offset:offset + 16])
        offset += 16

        if offset + incl_len > len(file_bytes):
            break

        pkt_data = file_bytes[offset:offset + incl_len]
        offset += incl_len

        packet_count += 1
        total_bytes += orig_len

        # Parse Ethernet frame (linktype == 1)
        if linktype == 1 and len(pkt_data) >= 14:
            eth_proto = struct.unpack("!H", pkt_data[12:14])[0]
            # IPv4
            if eth_proto == 0x0800 and len(pkt_data) >= 34:
                ihl_bytes = (pkt_data[14] & 0x0F) * 4
                if ihl_bytes < 20 or (14 + ihl_bytes) > len(pkt_data):
                    protocols["Malformed-IPv4"] += 1
                    continue

                ip_header = pkt_data[14:14 + ihl_bytes]
                ip_proto = ip_header[9]
                src_ip = _fmt_ip(socket.inet_ntoa(ip_header[12:16]))
                dst_ip = _fmt_ip(socket.inet_ntoa(ip_header[16:20]))

                src_talkers[src_ip] += 1
                dst_talkers[dst_ip] += 1
                conv_key = " <-> ".join(sorted([src_ip, dst_ip]))
                conversations[conv_key] += 1

                l4_offset = 14 + ihl_bytes
                if ip_proto == 6:
                    protocols["TCP"] += 1
                    if len(pkt_data) >= l4_offset + 4:
                        dport = struct.unpack("!H", pkt_data[l4_offset + 2:l4_offset + 4])[0]
                        dest_ports[dport] += 1
                elif ip_proto == 17:
                    protocols["UDP"] += 1
                    if len(pkt_data) >= l4_offset + 4:
                        dport = struct.unpack("!H", pkt_data[l4_offset + 2:l4_offset + 4])[0]
                        dest_ports[dport] += 1
                elif ip_proto == 1:
                    protocols["ICMP"] += 1
                else:
                    protocols[f"IPv4-Proto-{ip_proto}"] += 1
            elif eth_proto == 0x0806:
                protocols["ARP"] += 1
            elif eth_proto == 0x86DD:
                protocols["IPv6"] += 1
                if len(pkt_data) >= 54:
                    src_v6 = _fmt_ip(socket.inet_ntop(socket.AF_INET6, pkt_data[22:38]))
                    dst_v6 = _fmt_ip(socket.inet_ntop(socket.AF_INET6, pkt_data[38:54]))
                    src_talkers[src_v6] += 1
                    dst_talkers[dst_v6] += 1
                    conversations[" <-> ".join(sorted([src_v6, dst_v6]))] += 1
                    next_hdr = pkt_data[20]
                    l4_v6 = 54
                    if next_hdr == 6:
                        protocols["TCPv6"] += 1
                        if len(pkt_data) >= l4_v6 + 4:
                            dest_ports[struct.unpack("!H", pkt_data[l4_v6 + 2:l4_v6 + 4])[0]] += 1
                    elif next_hdr == 17:
                        protocols["UDPv6"] += 1
                        if len(pkt_data) >= l4_v6 + 4:
                            dest_ports[struct.unpack("!H", pkt_data[l4_v6 + 2:l4_v6 + 4])[0]] += 1
                    elif next_hdr == 58:
                        protocols["ICMPv6"] += 1
            else:
                protocols[f"EtherType-{hex(eth_proto)}"] += 1
        else:
            protocols["Non-Ethernet"] += 1

    return {
        "pcap_version": f"{v_maj}.{v_min}",
        "link_type": linktype,
        "snaplen": snaplen,
        "total_packets": packet_count,
        "total_wire_bytes": total_bytes,
        "protocols": dict(protocols),
        "top_source_talkers": dict(src_talkers.most_common(safe_top_n)),
        "top_destinations": dict(dst_talkers.most_common(safe_top_n)),
        "top_conversations": dict(conversations.most_common(safe_top_n)),
        "top_destination_ports": dict(dest_ports.most_common(safe_top_n)),
    }


def execute_packet_pcap_analyzer(
    pcap_path: Optional[str] = None,
    top_n: int = 5,
    redact_ips: bool = False,
) -> Dict[str, Any]:
    """Analyze PCAP file or return empty baseline capture descriptor."""
    if not pcap_path:
        return {
            "pcap_version": "2.4",
            "link_type": 1,
            "snaplen": 65535,
            "total_packets": 0,
            "total_wire_bytes": 0,
            "protocols": {},
            "top_source_talkers": {},
            "top_destinations": {},
            "top_conversations": {},
            "top_destination_ports": {},
            "note": "No PCAP file supplied. Specify --file to inspect capture.",
        }

    if not os.path.isfile(pcap_path):
        raise FileNotFoundError(sanitize_protocol_text(f"PCAP file not found: {pcap_path}"))

    with open(pcap_path, "rb") as f:
        data = f.read()

    return parse_pcap_stream(data, top_n=top_n, redact_ips=redact_ips)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Offline PCAP packet capture analyzer, protocol breakdown, and conversation profiler."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to .pcap capture file.")
    parser.add_argument("--top-n", "-n", type=int, default=5, help="Number of top talkers and ports to display.")
    parser.add_argument("--redact-ips", action="store_true", help="Mask public IPv4/IPv6 talker addresses in output.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_packet_pcap_analyzer(pcap_path=args.file, top_n=args.top_n, redact_ips=args.redact_ips)
    except Exception as exc:
        sys.stderr.write(f"PCAP analyzer error: {sanitize_protocol_text(str(exc))}\n")
        return 1
    print(f"PCAP Version: {res['pcap_version']} (LinkType: {res['link_type']})")
    print(f"Total Packets: {res['total_packets']} ({res['total_wire_bytes']} bytes)")
    if res.get("protocols"):
        print("Protocol Distribution:")
        for proto, count in res["protocols"].items():
            print(f"  {proto}: {count}")
    if res.get("top_source_talkers"):
        print("Top Sources:")
        for src, cnt in res["top_source_talkers"].items():
            print(f"  {src}: {cnt} packets")
    return 0


if __name__ == "__main__":
    sys.exit(main())
