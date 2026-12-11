"""ICMP round-trip latency and jitter variance profiler.

Evaluates network transmission quality by measuring round-trip times (RTT),
inter-packet jitter variance (RFC 3550), and packet loss percentage.
"""

import sys
import re
import math
import subprocess
import argparse
from typing import Dict, Any, Optional, List


def calculate_jitter_rfc3550(latencies: List[float]) -> float:
    """Calculate mean consecutive latency variance according to RFC 3550."""
    if len(latencies) < 2:
        return 0.0
    diffs = [abs(latencies[i + 1] - latencies[i]) for i in range(len(latencies) - 1)]
    return round(sum(diffs) / len(diffs), 3)


def execute_icmp_jitter_profiler(
    target: str = "127.0.0.1",
    count: int = 4,
    timeout: float = 2.0
) -> Dict[str, Any]:
    """Measure RTT latencies, packet loss, and jitter statistics."""
    from network_protocol_auditor.tools._privacy import redact_target_ip
    from network_protocol_auditor.tools._ssrf import (
        validate_positive_timeout,
        validate_ssrf_host,
    )

    if isinstance(count, bool) or not isinstance(count, int) or count < 1 or count > 100:
        raise ValueError(f"ICMP ping count must be an integer between 1 and 100: {count!r}")
    timeout = validate_positive_timeout(timeout)

    raw_target = target if isinstance(target, str) else ""
    ssrf_err = validate_ssrf_host(raw_target)
    if ssrf_err:
        raise ValueError(ssrf_err)
    clean_target = raw_target.strip().strip("[]")
    if clean_target.startswith("-"):
        raise ValueError("ICMP target cannot start with '-' (option injection).")

    is_windows = sys.platform.startswith("win")

    timeout_ms = max(100, int(round(timeout * 1000)))
    if is_windows:
        cmd = ["ping", "-n", str(count), "-w", str(timeout_ms), clean_target]
    else:
        cmd = ["ping", "-c", str(count), "-W", str(int(timeout)), clean_target]

    latencies: List[float] = []
    packets_transmitted = count
    packets_received = 0

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=(count * timeout) + 5.0
        )
        output = proc.stdout

        # Parse output for round trip times
        # Windows: "time=12ms" or "time<1ms"
        # Linux: "time=12.4 ms"
        time_matches = re.findall(r"time[=<]\s*(\d+(?:\.\d+)?)\s*ms", output, re.IGNORECASE)
        for m in time_matches:
            latencies.append(float(m))

        packets_received = len(latencies)

    except (subprocess.SubprocessError, FileNotFoundError):
        pass

    loss_pct = round(((packets_transmitted - packets_received) / packets_transmitted) * 100.0, 2)
    jitter = calculate_jitter_rfc3550(latencies)
    avg_rtt = round(sum(latencies) / len(latencies), 3) if latencies else None
    min_rtt = min(latencies) if latencies else None
    max_rtt = max(latencies) if latencies else None

    # Calculate standard deviation
    if len(latencies) > 1 and avg_rtt is not None:
        variance = sum((x - avg_rtt) ** 2 for x in latencies) / (len(latencies) - 1)
        stdev = round(math.sqrt(variance), 3)
    else:
        stdev = 0.0

    return {
        "target": redact_target_ip(clean_target),
        "packets_transmitted": packets_transmitted,
        "packets_received": packets_received,
        "packet_loss_percent": loss_pct,
        "latencies_ms": latencies,
        "min_rtt_ms": min_rtt,
        "max_rtt_ms": max_rtt,
        "avg_rtt_ms": avg_rtt,
        "jitter_ms": jitter,
        "stdev_ms": stdev,
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Profile ICMP latency, RFC 3550 packet jitter, and transmission loss."
    )
    parser.add_argument("--target", "-t", default="127.0.0.1", help="Target hostname or IP address.")
    parser.add_argument("--count", "-c", type=int, default=4, help="Number of ICMP echo requests to transmit.")
    parser.add_argument("--timeout", type=float, default=2.0, help="Wait timeout per echo in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    from network_protocol_auditor.tools._privacy import sanitize_protocol_text

    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_icmp_jitter_profiler(
            target=args.target,
            count=args.count,
            timeout=args.timeout,
        )
        print(f"Target: {res['target']}")
        print(f"Packets: {res['packets_received']}/{res['packets_transmitted']} received ({res['packet_loss_percent']}% loss)")
        if res['avg_rtt_ms'] is not None:
            print(f"RTT: min={res['min_rtt_ms']}ms, avg={res['avg_rtt_ms']}ms, max={res['max_rtt_ms']}ms")
            print(f"Jitter (RFC 3550): {res['jitter_ms']}ms (stdev: {res['stdev_ms']}ms)")
        else:
            print("No ICMP replies received.")
        return 0
    except Exception as exc:
        sys.stderr.write(f"ICMP jitter profiler error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
