"""SOCKS5 proxy protocol prober and egress verification tool.

Negotiates RFC 1928 and RFC 1929 SOCKS5 handshakes, tests authentication,
and validates TCP tunnel egress connectivity.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import socket
import struct
import sys
import time
from typing import Any, Dict, List, Optional

from network_protocol_auditor.tools._privacy import (
    redact_public_ips_in_text,
    redact_target_ip,
)

logger = logging.getLogger(__name__)
_BLOCKED_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}
_ALIBABA_IMDS_IP = ipaddress.IPv4Address("100.100.100.200")
_EC2_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")


def _is_blocked_tunnel_host(host: str) -> Optional[str]:
    """Reject CR/LF/NUL, encoded control bytes, cloud IMDS hosts, and unspecified wildcard IPs."""
    raw = host or ""
    low_raw = raw.lower()
    if any(ch in raw for ch in ("\r", "\n", "\x00")) or "%0d" in low_raw or "%0a" in low_raw or "%00" in low_raw:
        return "Host contains forbidden control characters (CRLF/NUL)."
    clean = raw.strip().strip("[]").rstrip(".").lower()
    if not clean:
        return "Host cannot be empty."
    if clean in _BLOCKED_METADATA_HOSTS or clean.endswith((".internal", ".onion")):
        return f"Blocked cloud metadata or restricted host: {clean}"
    try:
        addr = ipaddress.ip_address(clean.split("%", 1)[0])
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_link_local or addr == _ALIBABA_IMDS_IP or addr == _EC2_IPV6_IMDS:
        return f"Blocked link-local metadata or unspecified IP target: {redact_target_ip(clean)}"
    return None


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    """Receive exact byte count or short-read cleanly on EOF."""
    chunks: List[bytes] = []
    remaining = count
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def execute_socks5_proxy_rotator_probe(
    proxy_host: str = "127.0.0.1",
    proxy_port: int = 1080,
    username: Optional[str] = None,
    password: Optional[str] = None,
    target_host: str = "1.1.1.1",
    target_port: int = 80,
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Probe SOCKS5 proxy handshake, authentication, bound egress address, and IPv4/IPv6 tunnel."""
    for field_val in (proxy_host or "", target_host or ""):
        guard_err = _is_blocked_tunnel_host(field_val)
        if guard_err:
            is_ctl = "control characters" in guard_err
            return {
                "proxy_host": "[INVALID]" if is_ctl else redact_target_ip(proxy_host),
                "proxy_port": proxy_port,
                "handshake_success": False,
                "auth_method_negotiated": None,
                "auth_success": False,
                "tunnel_established": False,
                "egress_ip": None,
                "bound_port": None,
                "latency_ms": 0.0,
                "details": [],
                "error": guard_err,
            }

    safe_proxy_host = redact_target_ip(proxy_host)
    result: Dict[str, Any] = {
        "proxy_host": safe_proxy_host,
        "proxy_port": proxy_port,
        "handshake_success": False,
        "auth_method_negotiated": None,
        "auth_success": False,
        "tunnel_established": False,
        "egress_ip": None,
        "bound_port": None,
        "latency_ms": 0.0,
        "details": [],
        "error": None,
    }

    if not (1 <= proxy_port <= 65535) or not (1 <= target_port <= 65535):
        result["error"] = "Ports must be between 1 and 65535."
        return result

    t_start = time.perf_counter()
    clean_proxy = proxy_host.strip().strip("[]")
    sock: Optional[socket.socket] = None

    try:
        sock = socket.create_connection((clean_proxy, proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        result["details"].append(f"Connected to proxy socket at {safe_proxy_host}:{proxy_port}")

        # Negotiate methods: 0x00 = No Auth, 0x02 = Username/Password
        if username and password:
            sock.sendall(b"\x05\x02\x00\x02")
        else:
            sock.sendall(b"\x05\x01\x00")

        resp = _recv_exact(sock, 2)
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
            if len(u_bytes) > 255 or len(p_bytes) > 255:
                raise ValueError("RFC 1929 limits SOCKS5 username and password to 255 UTF-8 bytes.")
            auth_payload = (
                b"\x01" + bytes([len(u_bytes)]) + u_bytes + bytes([len(p_bytes)]) + p_bytes
            )
            sock.sendall(auth_payload)
            auth_resp = _recv_exact(sock, 2)
            if len(auth_resp) < 2 or auth_resp[1] != 0:
                raise ConnectionError(f"SOCKS5 authentication failed with status: {auth_resp!r}")
            result["auth_success"] = True
            result["details"].append("SOCKS5 username/password authentication successful.")
        else:
            result["auth_success"] = True
            result["details"].append("SOCKS5 anonymous authentication accepted.")

        # Request TCP CONNECT tunnel supporting IPv4 (0x01), IPv6 (0x04), and Domain (0x03)
        clean_target = target_host.strip().strip("[]")
        cmd_packet: Optional[bytes] = None
        for atyp, af in ((0x01, socket.AF_INET), (0x04, socket.AF_INET6)):
            try:
                packed_ip = socket.inet_pton(af, clean_target)
                cmd_packet = b"\x05\x01\x00" + bytes([atyp]) + packed_ip + struct.pack("!H", target_port)
                break
            except OSError:
                continue
        if cmd_packet is None:
            d_bytes = clean_target.encode("utf-8")
            if len(d_bytes) > 255:
                raise ValueError("RFC 1928 limits SOCKS5 target hostname to 255 bytes.")
            cmd_packet = b"\x05\x01\x00\x03" + bytes([len(d_bytes)]) + d_bytes + struct.pack("!H", target_port)

        sock.sendall(cmd_packet)
        tunnel_resp = _recv_exact(sock, 4)
        if len(tunnel_resp) < 4 or tunnel_resp[1] != 0:
            rep_code = tunnel_resp[1] if len(tunnel_resp) >= 2 else "EOF"
            raise ConnectionError(f"SOCKS5 CONNECT failed with reply code {rep_code}")

        atyp = tunnel_resp[3]
        bound_raw = ""
        bound_port: Optional[int] = None
        if atyp == 0x01:
            addr_port = _recv_exact(sock, 6)
            if len(addr_port) == 6:
                bound_raw = socket.inet_ntop(socket.AF_INET, addr_port[:4])
                bound_port = struct.unpack("!H", addr_port[4:])[0]
        elif atyp == 0x03:
            dom_len = _recv_exact(sock, 1)
            if dom_len:
                rest = _recv_exact(sock, dom_len[0] + 2)
                if len(rest) == dom_len[0] + 2:
                    bound_raw = rest[:-2].decode("utf-8", errors="replace")
                    bound_port = struct.unpack("!H", rest[-2:])[0]
        elif atyp == 0x04:
            addr_port = _recv_exact(sock, 18)
            if len(addr_port) == 18:
                bound_raw = socket.inet_ntop(socket.AF_INET6, addr_port[:16])
                bound_port = struct.unpack("!H", addr_port[16:])[0]

        result["egress_ip"] = redact_target_ip(bound_raw) if bound_raw else None
        result["bound_port"] = bound_port
        result["tunnel_established"] = True
        safe_tgt = redact_target_ip(target_host)
        result["details"].append(f"Tunnel established to {safe_tgt}:{target_port}")

    except Exception as exc:
        raw_err = str(exc)
        if password:
            raw_err = raw_err.replace(password, "[REDACTED-SECRET]")
        if username:
            raw_err = raw_err.replace(username, "[REDACTED-USER]")
        safe_err = redact_public_ips_in_text(raw_err)
        logger.debug("SOCKS5 probe error for %s:%s - %s", safe_proxy_host, proxy_port, safe_err)
        result["error"] = safe_err
        result["details"].append(f"Probe failure: {safe_err}")
    finally:
        result["latency_ms"] = round((time.perf_counter() - t_start) * 1000.0, 2)
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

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
