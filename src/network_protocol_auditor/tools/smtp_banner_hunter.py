"""SMTP greeting banner harvester and MTA fingerprinting tool.

Connects to candidate SMTP endpoints, captures initial 220 service ready
banners, and fingerprints MTA implementation signatures.
"""

import sys
import time
import socket
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, Optional, List


def harvest_single_banner(target: str, port: int = 25, timeout: float = 3.0) -> Dict[str, Any]:
    """Capture initial SMTP banner greeting for a target."""
    start_time = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    banner_data = ""
    status_code = None
    mta_type = "Unknown"

    try:
        sock.connect((target, port))
        raw_banner = sock.recv(1024)
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        banner_data = raw_banner.decode("latin-1", errors="replace").strip()

        if banner_data.startswith("220"):
            status_code = 220
            lower_banner = banner_data.lower()
            if "postfix" in lower_banner:
                mta_type = "Postfix"
            elif "exim" in lower_banner:
                mta_type = "Exim"
            elif "sendmail" in lower_banner:
                mta_type = "Sendmail"
            elif "microsoft" in lower_banner or "exchange" in lower_banner:
                mta_type = "Microsoft Exchange"
            elif "opensmtpd" in lower_banner:
                mta_type = "OpenSMTPD"
            elif "haraka" in lower_banner:
                mta_type = "Haraka"
        else:
            status_code = int(banner_data[:3]) if len(banner_data) >= 3 and banner_data[:3].isdigit() else -1

        return {
            "target": target,
            "port": port,
            "status_code": status_code,
            "banner": banner_data,
            "mta_type": mta_type,
            "response_time_ms": round(elapsed_ms, 2),
            "success": status_code == 220,
            "error": None,
        }
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        return {
            "target": target,
            "port": port,
            "status_code": None,
            "banner": "",
            "mta_type": "None",
            "response_time_ms": round(elapsed_ms, 2),
            "success": False,
            "error": str(exc),
        }
    finally:
        sock.close()


def execute_smtp_banner_hunter(
    targets: List[str],
    port: int = 25,
    timeout: float = 3.0,
    max_workers: int = 5
) -> Dict[str, Any]:
    """Harvest banners across multiple candidate targets concurrently."""
    results: List[Dict[str, Any]] = []

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(targets)))) as executor:
        future_map = {
            executor.submit(harvest_single_banner, tgt, port, timeout): tgt
            for tgt in targets
        }
        for future in as_completed(future_map):
            results.append(future.result())

    successful = [r for r in results if r["success"]]
    return {
        "total_probed": len(targets),
        "port": port,
        "successful_count": len(successful),
        "failed_count": len(targets) - len(successful),
        "results": sorted(results, key=lambda x: x["target"]),
    }


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Harvest SMTP 220 greeting banners and fingerprint MTA software."
    )
    parser.add_argument("--targets", "-t", nargs="+", default=["127.0.0.1"], help="List of IP addresses or hostnames.")
    parser.add_argument("--port", "-p", type=int, default=25, help="SMTP port to probe (e.g. 25, 587, 2525).")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout in seconds.")
    parser.add_argument("--workers", "-w", type=int, default=5, help="Concurrent worker count.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_smtp_banner_hunter(
        targets=args.targets,
        port=args.port,
        timeout=args.timeout,
        max_workers=args.workers
    )
    print(f"Total Targets Probed: {res['total_probed']} (Port {res['port']})")
    print(f"Valid Banners Captured: {res['successful_count']}")
    for r in res["results"]:
        if r["success"]:
            print(f"  [+] {r['target']}: [{r['mta_type']}] {r['banner'][:60]} ({r['response_time_ms']}ms)")
        else:
            print(f"  [-] {r['target']}: Unreachable ({r['error']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
