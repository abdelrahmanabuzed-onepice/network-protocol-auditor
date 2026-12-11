"""TCP socket health and port collision diagnostic prober.

Performs non-blocking socket bind availability audits and connection health
probes across IPv4/IPv6 with metadata SSRF guards and privacy redaction.
"""

from __future__ import annotations

import argparse
import errno
import ipaddress
import socket
import sys
from typing import Any, Dict, List, Optional, Tuple

from network_protocol_auditor.tools._privacy import (
    has_control_chars,
    redact_target_ip,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import (
    validate_positive_timeout,
    validate_ssrf_host,
)


def _validate_target_host(host: str) -> Optional[str]:
    """Reject CR/LF/NUL injection, cloud metadata endpoints, and restricted destinations."""
    return validate_ssrf_host(host)


def _parse_connect_target(target: str) -> Tuple[str, int]:
    """Parse 'host', 'host:port', '[ipv6]:port', or bare IPv6 into (host, port)."""
    if not isinstance(target, str):
        raise ValueError("Connect target must be a non-empty string.")
    if has_control_chars(target):
        raise ValueError("Target host contains forbidden control characters (CRLF/NUL).")
    raw = target.strip()
    if not raw:
        raise ValueError("Empty connect target.")

    # Bracketed IPv6: [::1] or [::1]:8080
    if raw.startswith("["):
        end_idx = raw.find("]")
        if end_idx == -1:
            raise ValueError("Malformed bracketed IPv6 target.")
        host_part = raw[1:end_idx]
        rest = raw[end_idx + 1:].strip()
        if not rest:
            return host_part, 80
        if not rest.startswith(":"):
            raise ValueError(f"Invalid target suffix after bracketed IPv6: {sanitize_protocol_text(raw)}")
        port_str = rest[1:]
    else:
        # Check bare IPv6 literal first (e.g. '::1')
        bare_ip = False
        try:
            ipaddress.ip_address(raw.split("%", 1)[0])
            bare_ip = True
        except ValueError:
            bare_ip = False
        if bare_ip:
            return raw, 80
        if ":" in raw:
            host_part, port_str = raw.rsplit(":", 1)
        else:
            return raw, 80

    if not port_str.isdigit():
        raise ValueError(f"Invalid TCP port in target: {sanitize_protocol_text(raw)}")
    port_num = int(port_str)
    if not 1 <= port_num <= 65535:
        raise ValueError(f"TCP port out of range (1..65535): {port_num}")
    return host_part, port_num


def probe_bind_port(host: str, port: int) -> Dict[str, Any]:
    """Test if a local IPv4 or IPv6 TCP port can be bound without collision."""
    if not isinstance(host, str) or has_control_chars(host):
        return {
            "host": "[INVALID]",
            "port": port,
            "bindable": False,
            "error_code": -1,
            "status": "INVALID_HOST",
        }
    clean_host = host.strip().strip("[]")
    safe_host = redact_target_ip(clean_host)
    if not isinstance(port, int) or isinstance(port, bool) or not 0 <= port <= 65535:
        return {
            "host": safe_host,
            "port": port,
            "bindable": False,
            "error_code": -1,
            "status": "INVALID_PORT",
        }
    family = socket.AF_INET
    try:
        if ipaddress.ip_address(clean_host.split("%", 1)[0]).version == 6:
            family = socket.AF_INET6
    except ValueError:
        pass
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
    try:
        sock.bind((clean_host, port))
        sock.listen(1)
        return {
            "host": safe_host,
            "port": port,
            "bindable": True,
            "error_code": 0,
            "status": "AVAILABLE",
        }
    except socket.error as err:
        err_code = err.errno if hasattr(err, "errno") else -1
        is_in_use = (err_code == errno.EADDRINUSE) if hasattr(errno, "EADDRINUSE") else False
        return {
            "host": safe_host,
            "port": port,
            "bindable": False,
            "error_code": err_code,
            "status": "COLLISION_DETECTED" if is_in_use else f"ERROR_{err_code}",
        }
    finally:
        sock.close()


def probe_connect_target(host: str, port: int, timeout: float = 2.0) -> Dict[str, Any]:
    """Test outbound TCP connection to a target service (SSRF-guarded, IPv4/IPv6 aware)."""
    safe_host = redact_target_ip(host)
    blocked_err = _validate_target_host(host)
    if blocked_err:
        return {
            "target": f"{safe_host}:{port}",
            "reachable": False,
            "status": f"BLOCKED ({sanitize_protocol_text(blocked_err)})",
        }
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        return {
            "target": f"{safe_host}:{port}",
            "reachable": False,
            "status": f"INVALID_PORT ({port})",
        }

    clean_host = host.strip().strip("[]")
    target_label = f"[{safe_host}]:{port}" if ":" in clean_host and safe_host != "[REDACTED-IP]" else f"{safe_host}:{port}"
    try:
        with socket.create_connection((clean_host, port), timeout=timeout):
            return {
                "target": target_label,
                "reachable": True,
                "status": "CONNECTED",
            }
    except socket.timeout:
        return {
            "target": target_label,
            "reachable": False,
            "status": "TIMEOUT",
        }
    except (socket.error, OSError) as err:
        return {
            "target": target_label,
            "reachable": False,
            "status": f"REFUSED_OR_UNREACHABLE ({sanitize_protocol_text(str(err))})",
        }


def execute_tcp_socket_health_prober(
    bind_host: str = "127.0.0.1",
    bind_port: Optional[int] = None,
    connect_targets: Optional[List[str]] = None,
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """Run socket health probes across bind and connect vectors."""
    timeout = validate_positive_timeout(timeout)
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
            try:
                h, p = _parse_connect_target(target)
                c_res = probe_connect_target(h, p, timeout=timeout)
            except ValueError as exc:
                c_res = {
                    "target": sanitize_protocol_text(str(target)),
                    "reachable": False,
                    "status": f"INVALID_TARGET ({sanitize_protocol_text(str(exc))})",
                }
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
    try:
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
    except Exception as exc:
        sys.stderr.write(f"TCP socket prober error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
