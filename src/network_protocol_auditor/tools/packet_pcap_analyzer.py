"""Offline PCAP packet capture analyzer and protocol distribution engine.

Parses raw PCAP global and per-packet headers, decodes Ethernet and IP frames,
and computes protocol distribution metrics and top talker statistics.
"""

import sys
import struct
import socket
import argparse
from collections import Counter
from typing import Dict, Any, Optional, List, Tuple


def parse_pcap_stream(file_bytes: bytes, top_n: int = 5) -> Dict[str, Any]:
    """Parse raw bytes representing a PCAP capture."""
    if len(file_bytes) < 24:
        raise ValueError("File too small to contain a valid PCAP global header.")

    signature = file_bytes[:4]
    endian = "<"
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
    protocols = Counter()
    src_talkers = Counter()
    dst_talkers = Counter()
    conversations = Counter()
    dest_ports = Counter()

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
                src_ip = socket.inet_ntoa(ip_header[12:16])
                dst_ip = socket.inet_ntoa(ip_header[16:20])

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
        "top_source_talkers": dict(src_talkers.most_common(top_n)),
        "top_destinations": dict(dst_talkers.most_common(top_n)),
        "top_conversations": dict(conversations.most_common(top_n)),
        "top_destination_ports": dict(dest_ports.most_common(top_n)),
    }


def execute_packet_pcap_analyzer(
    pcap_path: Optional[str] = None,
    top_n: int = 5
) -> Dict[str, Any]:
    """Analyze PCAP file or synthesize sample inspection report."""
    if not pcap_path:
        # Return a simulated baseline verification structure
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

    with open(pcap_path, "rb") as f:
        data = f.read()

    return parse_pcap_stream(data, top_n=top_n)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Offline PCAP packet capture analyzer, protocol breakdown, and conversation profiler."
    )
    parser.add_argument("--file", "-f", default=None, help="Path to .pcap capture file.")
    parser.add_argument("--top-n", "-n", type=int, default=5, help="Number of top talkers and ports to display.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_packet_pcap_analyzer(pcap_path=args.file, top_n=args.top_n)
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
