"""SOCKS5 proxy protocol prober and egress verification tool.

Negotiates RFC 1928 and RFC 1929 SOCKS5 handshakes, tests authentication,
and validates TCP tunnel egress connectivity.
"""

import sys
import socket
import struct
import argparse
from typing import Dict, Any, Optional, List


def execute_socks5_proxy_rotator_probe(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 1080,
    username: Optional[str] = None,
    password: Optional[str] = None,
    target_host: str = "1.1.1.1",
    target_port: int = 80,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Probe SOCKS5 proxy handshake, authentication, and forwarding readiness."""
    result: Dict[str, Any] = {
        "proxy_host": proxy_host,
        "proxy_port": proxy_port,
        "handshake_success": False,
        "auth_method_negotiated": None,
        "auth_success": False,
        "tunnel_established": False,
        "egress_ip": None,
        "latency_ms": 0.0,
        "details": [],
        "error": None,
    }

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)

    try:
        sock.connect((proxy_host, proxy_port))
        result["details"].append(f"Connected to proxy socket at {proxy_host}:{proxy_port}")

        # Negotiate methods: 0x00 = No Auth, 0x02 = Username/Password
        if username and password:
            # Offer No Auth (0x00) and User/Pass (0x02)
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            # Offer No Auth (0x00)
            sock.sendall(b"\x05\x01\x00")

        # Receive method selection
        resp = sock.recv(2)
        if len(resp) < 2 or resp[0] != 5:
            raise ConnectionError(f"Invalid SOCKS5 version response from proxy: {resp!r}")

        selected_method = resp[1]
        result["auth_method_negotiated"] = selected_method

        if selected_method == 0xFF:
            raise ConnectionError("Proxy rejected all offered authentication methods (0xFF).")

        result["handshake_success"] = True

        # Perform User/Password subnegotiation (RFC 1929)
        if selected_method == 0x02:
            if not username or not password:
                raise ValueError("Proxy demanded username/password authentication, but none provided.")
            u_bytes = username.encode("utf-8")
            p_bytes = password.encode("utf-8")
            auth_payload = (
                b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            )
            sock.sendall(auth_payload)
            auth_resp = sock.recv(2)
            if len(auth_resp) < 2 or auth_resp[1] != 0:
                raise ConnectionError(f"SOCKS5 authentication failed with status: {auth_resp!r}")
            result["auth_success"] = True
            result["details"].append("SOCKS5 username/password authentication successful.")
        else:
            result["auth_success"] = True
            result["details"].append("SOCKS5 anonymous authentication accepted.")

        # Request TCP CONNECT tunnel (CMD=0x01, RSV=0x00)
        # Check if target_host is an IPv4 or domain
        try:
            target_ip_bytes = socket.inet_aton(target_host)
            # ATYP = 0x01 (IPv4)
            cmd_packet = b"\x05\x01\x00\x01" + target_ip_bytes + struct.pack("!H", target_port)
        except OSError:
            # ATYP = 0x03 (Domain name)
            d_bytes = target_host.encode("utf-8")
            cmd_packet = b"\x05\x01\x00\x03" + bytes([len(d_bytes)]) + d_bytes + struct.pack("!H", target_port)

        sock.sendall(cmd_packet)
        tunnel_resp = sock.recv(4)
        if len(tunnel_resp) < 4 or tunnel_resp[1] != 0:
            rep_code = tunnel_resp[1] if len(tunnel_resp) >= 2 else "EOF"
            raise ConnectionError(f"SOCKS5 CONNECT failed with reply code {rep_code}")

        result["tunnel_established"] = True
        result["details"].append(f"Tunnel established to {target_host}:{target_port}")

    except Exception as exc:
        result["error"] = str(exc)
        result["details"].append(f"Probe failure: {exc}")
    finally:
        sock.close()

    return result


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Probe SOCKS5 proxy handshake, authentication negotiation, and tunnel egress."
    )
    parser.add_argument("--proxy-host", default="127.0.0.1", help="SOCKS5 proxy server host.")
    parser.add_argument("--proxy-port", type=int, default=1080, help="SOCKS5 proxy server port.")
    parser.add_argument("--username", "-u", default=None, help="Proxy authentication username.")
    parser.add_argument("--password", "-p", default=None, help="Proxy authentication password.")
    parser.add_argument("--target-host", default="1.1.1.1", help="Target destination host to tunnel.")
    parser.add_argument("--target-port", type=int, default=80, help="Target destination port.")
    parser.add_argument("--timeout", "-t", type=float, default=5.0, help="Socket timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_socks5_proxy_rotator_probe(
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        username=args.username,
        password=args.password,
        target_host=args.target_host,
        target_port=args.target_port,
        timeout=args.timeout,
    )
    print(f"Proxy Target: {res['proxy_host']}:{res['proxy_port']}")
    print(f"Handshake Success: {res['handshake_success']}")
    print(f"Auth Success:      {res['auth_success']}")
    print(f"Tunnel Established:{res['tunnel_established']}")
    if res['error']:
        print(f"Status Note:       {res['error']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
