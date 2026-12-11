"""Shared SSRF host validation, non-canonical IP detection, and timeout guards."""

from __future__ import annotations

import ipaddress
import math
import socket
from typing import Any, Optional, Union

from network_protocol_auditor.tools._privacy import has_control_chars, redact_target_ip

_BLOCKED_METADATA_HOSTS = {
    "metadata.google.internal",
    "metadata.goog",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
    "instance-data",
    "metadata",
}
_RESTRICTED_SUFFIXES = (".local", ".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa")
_IMDS_V4_NET = ipaddress.ip_network("169.254.0.0/16")
_UNSPEC_V4_NET = ipaddress.ip_network("0.0.0.0/8")
_IMDS_EC2_V6 = ipaddress.ip_address("fd00:ec2::254")
_EXTRA_IMDS_V4 = (
    ipaddress.ip_address("100.100.100.200"),
    ipaddress.ip_address("168.63.129.16"),
    ipaddress.ip_address("192.0.0.192"),
)


def parse_ip_literal(host: Any) -> Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]]:
    """Parse canonical IPv4/IPv6 or non-canonical hex/dword/octal IPv4 literals safely."""
    if not isinstance(host, str):
        return None
    clean = host.strip().strip("[]").rstrip(".").split("%", 1)[0]
    if not clean or any(ch.isspace() for ch in clean):
        return None
    addr: Optional[Union[ipaddress.IPv4Address, ipaddress.IPv6Address]] = None
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        try:
            packed = socket.inet_aton(clean)
            addr = ipaddress.IPv4Address(packed)
        except OSError:
            return None
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        return mapped
    return addr


def is_blocked_ssrf_ip(host: str) -> bool:
    """Return True for link-local IMDS, cloud metadata, multicast, or unspecified IPs."""
    addr = parse_ip_literal(host)
    if addr is None:
        return False
    if addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return True
    if isinstance(addr, ipaddress.IPv4Address):
        return addr in _IMDS_V4_NET or addr in _UNSPEC_V4_NET or addr in _EXTRA_IMDS_V4
    return addr == _IMDS_EC2_V6


_FORBIDDEN_HOST_DELIMS = ("@", "/", "\\", "?", "#", ";")


def validate_ssrf_host(host: Any) -> Optional[str]:
    """Validate host against CRLF/NUL injection, delimiter smuggling, restricted TLDs, and blocked IPs."""
    if not isinstance(host, str):
        return "Target host must be a non-empty string."
    if has_control_chars(host):
        return "Target host contains forbidden control characters (CRLF/TAB/NUL)."
    clean = host.strip().strip("[]").rstrip(".").lower()
    if not clean:
        return "Target host cannot be empty."
    if any(ch.isspace() for ch in clean):
        return "Target host cannot contain whitespace."
    if any(tok in clean for tok in _FORBIDDEN_HOST_DELIMS):
        return "Target host contains forbidden URL/command delimiters."
    if clean in _BLOCKED_METADATA_HOSTS or clean.endswith(_RESTRICTED_SUFFIXES):
        return f"Blocked cloud metadata or restricted host: {clean}"
    if is_blocked_ssrf_ip(clean):
        return f"Blocked link-local metadata, multicast, or unspecified IP target: {redact_target_ip(clean)}"
    return None


def validate_positive_timeout(timeout: Any, label: str = "timeout") -> float:
    """Reject boolean, non-finite, or non-positive timeout values."""
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError(f"{label} must be a positive finite number.")
    val = float(timeout)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{label} must be a positive finite number.")
    return val


def validate_bounded_int(
    value: Any,
    label: str = "value",
    minimum: int = 1,
    maximum: int = 100,
) -> int:
    """Reject booleans, floats, strings, and out-of-range integers."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer between {minimum} and {maximum}.")
    if value < minimum or value > maximum:
        raise ValueError(f"{label} must be between {minimum} and {maximum}: {value}")
    return value
