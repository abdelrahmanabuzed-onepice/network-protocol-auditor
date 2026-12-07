"""Shared IP and credential privacy sanitization helpers for network_protocol_auditor."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])"
    r"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}|::ffff:\d{1,3}(?:\.\d{1,3}){3})"
    r"(?![A-Za-z0-9:])"
)
_URL_RE = re.compile(r"\b((?:https?|socks4a?|socks5h?|smtps?|imaps?)://[^\s'\"<>]+)", re.IGNORECASE)
_URL_USERINFO_RE = re.compile(
    r"\b((?:https?|socks4a?|socks5h?|smtps?|imaps?)://)([^\s/@:]+(?::[^\s/@]*)?@)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(
    r"(?i)("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key)[\"']?\s*:\s*[\"']?"
    r"|\bBearer\s+"
    r"|\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")(?!\[REDACTED\b|(?:Bearer|Basic|Token)\s+\[REDACTED\b)([^\s,;'\"\]]+)"
)
_CLI_SECRET_RE = re.compile(
    r"(--?(?:x[-_]api[-_]key|x[-_]goog[-_]api[-_]key|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|private[_-]?key|token|password|passwd|pass|secret)\s*[=\s]\s*[\"']?)(?!\[REDACTED\b)([^\s'\",;\]]+)",
    re.IGNORECASE,
)
_KV_SECRET_RE = re.compile(
    r"(?i)((?:--|\b)(?:password|passwd|pwd|secret|secret[_-]?key|private[_-]?key|client[_-]?secret|x-api-key|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|refresh[_-]?token|x-goog-api-key|token)[\"']?\s*[:=]\s*[\"']?)(?!\[REDACTED\b)([^\s'\",;\]}]+)"
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_-]{12,}"
    r"|sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|SG\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]{12,})?"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r")"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;))([^/\r\n\s\"';]+)"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!Public(?:[\\/]|$|;)|Default(?:\s+User)?(?:[\\/]|$|;)|All Users(?:[\\/]|$|;)|<USER>(?:[\\/]|$|;)|\[REDACTED-USER\](?:[\\/]|$|;))([^\\/:*?\"<>|\r\n;]+)",
    re.IGNORECASE,
)


def is_local_ip(value: str) -> bool:
    """Return True if value parses as an explicitly allowed local/loopback IP."""
    clean = value.strip()
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_unspecified:
        return True
    return any(addr in net for net in _LOCAL_NETS)


def redact_target_ip(target: str) -> str:
    """Mask raw public IP literals while keeping hostnames and local IPs intact."""
    clean = target.strip()
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    try:
        ipaddress.ip_address(clean.split("%", 1)[0])
    except ValueError:
        return target
    return target if is_local_ip(clean) else "[REDACTED-IP]"


def _mask_ipv4_literals(text: str) -> str:
    def _sub_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            return candidate
        if addr.is_unspecified or any(addr in net for net in _LOCAL_NETS):
            return candidate
        return "[REDACTED-IP]"

    return _IPV4_RE.sub(_sub_v4, text)


def _mask_ipv6_literals(text: str) -> str:
    def _sub_v6(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if candidate.count(":") < 2:
            return candidate
        try:
            addr = ipaddress.IPv6Address(candidate)
        except ValueError:
            return candidate
        if is_local_ip(str(addr)):
            return candidate
        return "[REDACTED-IP]"

    return _IPV6_RE.sub(_sub_v6, text)


def _sanitize_url_match(match: re.Match[str]) -> str:
    raw_url = match.group(1)
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", raw_url)

    scheme = parts.scheme
    host = parts.hostname or ""
    safe_host = redact_target_ip(host) if host else ""
    if safe_host and ":" in safe_host and safe_host != "[REDACTED-IP]":
        safe_host = f"[{safe_host}]"

    netloc = ""
    if safe_host:
        prefix = "[REDACTED-SECRET]@" if (parts.username or parts.password) else ""
        try:
            port_str = f":{parts.port}" if parts.port is not None else ""
        except ValueError:
            port_str = ""
        netloc = f"{prefix}{safe_host}{port_str}"
    elif parts.netloc:
        netloc = _URL_USERINFO_RE.sub("[REDACTED-SECRET]@", parts.netloc)

    out = f"{scheme}://{netloc}{parts.path}"
    if parts.query:
        out += f"?{parts.query}"
    if parts.fragment:
        out += f"#{parts.fragment}"
    return out


def sanitize_protocol_text(text: str) -> str:
    """Scrub URL credentials, API/SMTP secrets, Windows user paths, and public IPs idempotently."""
    if not text:
        return text

    out = _URL_RE.sub(_sanitize_url_match, text)
    out = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", out)
    out = _AUTH_HEADER_RE.sub(r"\1[REDACTED-SECRET]", out)
    out = _CLI_SECRET_RE.sub(r"\1[REDACTED-SECRET]", out)
    out = _KV_SECRET_RE.sub(r"\1[REDACTED-SECRET]", out)
    out = _TOKEN_PREFIX_RE.sub("[REDACTED-SECRET]", out)
    out = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", out)
    out = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", out)
    out = _mask_ipv6_literals(out)
    out = _mask_ipv4_literals(out)
    return out


def redact_public_ips_in_text(text: str) -> str:
    """Backward-compatible alias masking public IPv4/IPv6 addresses and embedded secrets."""
    return sanitize_protocol_text(text)
