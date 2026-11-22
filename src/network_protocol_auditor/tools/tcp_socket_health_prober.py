"""TCP socket health and port collision diagnostic prober.

Performs non-blocking socket bind availability audits and connection health
probes to detect port collisions and listener conflicts.
"""

import sys
import errno
import socket
import argparse
from typing import Dict, Any, Optional, List, Tuple


def probe_bind_port(host: str, port: int) -> Dict[str, Any]:
    """Test if a local TCP port can be bound without collision."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
    try:
        sock.bind((host, port))
        sock.listen(1)
        return {
            "host": host,
            "port": port,
            "bindable": True,
            "error_code": 0,
            "status": "AVAILABLE",
        }
    except socket.error as err:
        err_code = err.errno if hasattr(err, "errno") else -1
        is_in_use = (err_code == errno.EADDRINUSE) if hasattr(errno, "EADDRINUSE") else False
        return {
            "host": host,
            "port": port,
            "bindable": False,
            "error_code": err_code,
            "status": "COLLISION_DETECTED" if is_in_use else f"ERROR_{err_code}",
        }
    finally:
        sock.close()


def probe_connect_target(host: str, port: int, timeout: float = 2.0) -> Dict[str, Any]:
    """Test outbound TCP connection to a target service."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        return {
            "target": f"{host}:{port}",
            "reachable": True,
            "status": "CONNECTED",
        }
    except socket.timeout:
        return {
            "target": f"{host}:{port}",
            "reachable": False,
            "status": "TIMEOUT",
        }
    except socket.error as err:
        return {
            "target": f"{host}:{port}",
            "reachable": False,
            "status": f"REFUSED_OR_UNREACHABLE ({err})",
        }
    finally:
        sock.close()


def execute_tcp_socket_health_prober(
    bind_host: str = "127.0.0.1",
    bind_port: Optional[int] = None,
    connect_targets: Optional[List[str]] = None,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Run socket health probes across bind and connect vectors."""
    result: Dict[str, Any] = {
        "bind_probes": [],
        "connect_probes": [],
        "overall_health": "HEALTHY",
    }

    if bind_port is not None:
        bind_res = probe_bind_port(bind_host, bind_port)
        result["bind_probes"].append(bind_res)
        if not bind_res["bindable"]:
            result["overall_health"] = "COLLISION"

    if connect_targets:
        for target in connect_targets:
            parts = target.split(":")
            h = parts[0]
            p = int(parts[1]) if len(parts) > 1 else 80
            c_res = probe_connect_target(h, p, timeout=timeout)
            result["connect_probes"].append(c_res)

    return result


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Audit TCP socket bind availability and test connectivity health."
    )
    parser.add_argument("--bind-host", default="127.0.0.1", help="Local interface host to test bind.")
    parser.add_argument("--bind-port", type=int, default=None, help="Local port to verify bind availability.")
    parser.add_argument("--connect", "-c", nargs="*", default=None, help="Target host:port pairs to probe.")
    parser.add_argument("--timeout", "-t", type=float, default=2.0, help="Connect timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_tcp_socket_health_prober(
        bind_host=args.bind_host,
        bind_port=args.bind_port,
        connect_targets=args.connect,
        timeout=args.timeout,
    )
    print(f"Overall Socket Health: {res['overall_health']}")
    for b in res["bind_probes"]:
        print(f"  Bind {b['host']}:{b['port']} -> {b['status']}")
    for c in res["connect_probes"]:
        print(f"  Connect {c['target']} -> {c['status']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
