"""Network adapter bandwidth and packet throughput telemetry meter.

Measures delta byte throughput, packet transmission rates, and error drop
counters across active network interfaces.
"""

import sys
import time
import argparse
from typing import Dict, Any, Optional, List

from network_protocol_auditor.tools._privacy import (
    has_control_chars,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import validate_positive_timeout

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def execute_network_adapter_bandwidth_meter(
    interface: Optional[str] = None,
    interval: float = 1.0
) -> Dict[str, Any]:
    """Sample network I/O delta counters across network interfaces."""
    interval = validate_positive_timeout(interval, "interval")
    if interval > 60.0:
        raise ValueError(f"Sampling interval exceeds maximum bound (60s): {interval}")
    if interface is not None:
        if not isinstance(interface, str) or has_control_chars(interface):
            raise ValueError("Interface name must be a clean string without control characters.")

    if not PSUTIL_AVAILABLE:
        return {
            "error": "psutil library required for network adapter metrics.",
            "interfaces": {},
            "total_throughput_bytes_per_sec": 0.0,
        }

    # Initial snapshot
    t_start = time.perf_counter()
    counters_start = psutil.net_io_counters(pernic=True)

    time.sleep(interval)

    t_end = time.perf_counter()
    counters_end = psutil.net_io_counters(pernic=True)
    actual_interval = max(0.001, t_end - t_start)

    interfaces_data: Dict[str, Any] = {}
    total_rx_rate = 0.0
    total_tx_rate = 0.0

    target_adapters = [interface] if interface and interface in counters_start else list(counters_start.keys())

    for iface_name in target_adapters:
        if iface_name not in counters_end:
            continue
        c0 = counters_start[iface_name]
        c1 = counters_end[iface_name]

        bytes_sent_delta = max(0, c1.bytes_sent - c0.bytes_sent)
        bytes_recv_delta = max(0, c1.bytes_recv - c0.bytes_recv)
        packets_sent_delta = max(0, c1.packets_sent - c0.packets_sent)
        packets_recv_delta = max(0, c1.packets_recv - c0.packets_recv)

        tx_bps = bytes_sent_delta / actual_interval
        rx_bps = bytes_recv_delta / actual_interval
        total_tx_rate += tx_bps
        total_rx_rate += rx_bps

        interfaces_data[iface_name] = {
            "bytes_sent_sec": round(tx_bps, 2),
            "bytes_recv_sec": round(rx_bps, 2),
            "kb_sent_sec": round(tx_bps / 1024.0, 2),
            "kb_recv_sec": round(rx_bps / 1024.0, 2),
            "mb_sent_sec": round(tx_bps / (1024.0 * 1024.0), 3),
            "mb_recv_sec": round(rx_bps / (1024.0 * 1024.0), 3),
            "packets_sent_sec": round(packets_sent_delta / actual_interval, 2),
            "packets_recv_sec": round(packets_recv_delta / actual_interval, 2),
            "errin": c1.errin,
            "errout": c1.errout,
            "dropin": c1.dropin,
            "dropout": c1.dropout,
        }

    return {
        "sampling_interval_seconds": round(actual_interval, 3),
        "adapters_sampled": len(interfaces_data),
        "total_rx_bytes_sec": round(total_rx_rate, 2),
        "total_tx_bytes_sec": round(total_tx_rate, 2),
        "total_throughput_kb_sec": round((total_rx_rate + total_tx_rate) / 1024.0, 2),
        "interfaces": interfaces_data,
        "error": None,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Profile real-time bandwidth throughput and packet rates across network adapters."
    )
    parser.add_argument("--interface", "-i", default=None, help="Specific adapter name (default: all active adapters).")
    parser.add_argument("--interval", "-n", type=float, default=1.0, help="Sampling window duration in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_network_adapter_bandwidth_meter(
            interface=args.interface,
            interval=args.interval,
        )
        if res.get("error"):
            print(f"Error: {res['error']}")
            return 0

        print(f"Sampled {res['adapters_sampled']} adapter(s) over {res['sampling_interval_seconds']}s:")
        print(f"Total Network Throughput: {res['total_throughput_kb_sec']} KB/s")
        for iface, data in res["interfaces"].items():
            if data["bytes_sent_sec"] > 0 or data["bytes_recv_sec"] > 0 or args.interface:
                print(f"  [{iface}] TX: {data['kb_sent_sec']} KB/s | RX: {data['kb_recv_sec']} KB/s | Pkt RX/s: {data['packets_recv_sec']}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"Bandwidth meter error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
