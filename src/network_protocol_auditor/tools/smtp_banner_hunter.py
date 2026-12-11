"""SMTP greeting banner harvester, MTA fingerprinting, and STARTTLS capability tool."""

from __future__ import annotations

import argparse
import ipaddress
import logging
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional

from network_protocol_auditor.tools._privacy import (
    redact_public_ips_in_text,
    redact_target_ip,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import (
    validate_positive_timeout,
    validate_ssrf_host,
)

_BLOCKED_METADATA_HOSTS = {"metadata.google.internal", "metadata.goog", "instance-data"}
_ALIBABA_IMDS_IP = ipaddress.IPv4Address("100.100.100.200")
_EC2_IPV6_IMDS = ipaddress.IPv6Address("fd00:ec2::254")
_MAIL_PROXY_VENDORS = (
    ("avast web/mail shield", "Avast Web/Mail Shield"),
    ("avg web/mail shield", "AVG Web/Mail Shield"),
    ("kaspersky", "Kaspersky Anti-Virus Mail Proxy"),
    ("bitdefender", "Bitdefender TLS Shield"),
    ("eset", "ESET Mail Security"),
)
_WEAK_TLS_CIPHER_RE = re.compile(
    r"(?:^|[-_])(?:EXP(?:ORT)?|ADH|AECDH|RC2|RC4|DES(?:[-_]CBC3)?|3DES|NULL|MD5)(?:$|[-_])",
    re.IGNORECASE,
)


def _validate_smtp_target_and_port(target: str, port: int, timeout: float = 3.0) -> float:
    """Reject CR/LF/NUL injection, out-of-range TCP ports, invalid timeout, and SSRF targets."""
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"SMTP port out of range 1..65535: {port!r}")
    validated_timeout = validate_positive_timeout(timeout)
    err = validate_ssrf_host(target)
    if err:
        raise ValueError(err)
    return validated_timeout

logger = logging.getLogger(__name__)

_MTA_SIGNATURES = (
    ("postfix", "Postfix"),
    ("exim", "Exim"),
    ("sendmail", "Sendmail"),
    ("powermta", "PowerMTA"),
    ("pmta", "PowerMTA"),
    ("microsoft", "Microsoft Exchange"),
    ("exchange", "Microsoft Exchange"),
    ("opensmtpd", "OpenSMTPD"),
    ("haraka", "Haraka"),
    ("zimbra", "Zimbra"),
    ("dovecot", "Dovecot"),
    ("mimecast", "Mimecast"),
    ("proofpoint", "Proofpoint"),
)


def classify_mta_banner(banner_data: str) -> str:
    """Identify MTA vendor signature from a 220 SMTP banner."""
    lower_banner = banner_data.lower()
    for token, label in _MTA_SIGNATURES:
        if token in lower_banner:
            return label
    return "Unknown"


def harvest_single_banner(
    target: str,
    port: int = 25,
    timeout: float = 3.0,
    probe_starttls: bool = False,
) -> Dict[str, Any]:
    """Capture initial SMTP banner greeting and optionally probe EHLO/STARTTLS capabilities."""
    timeout = _validate_smtp_target_and_port(target, port, timeout=timeout)

    start_time = time.perf_counter()
    clean_target = target.strip().strip("[]")
    safe_target = redact_target_ip(target)
    banner_data = ""
    status_code = None
    mta_type = "Unknown"
    supports_starttls = False
    tls_version: Optional[str] = None
    tls_cipher: Optional[str] = None
    tls_verified: Optional[bool] = None
    security_notes: List[str] = []
    ehlo_capabilities: List[str] = []
    sock: Optional[socket.socket] = None

    try:
        sock = socket.create_connection((clean_target, port), timeout=timeout)
        sock.settimeout(timeout)
        raw_banner = sock.recv(1024)
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        banner_data = redact_public_ips_in_text(raw_banner.decode("latin-1", errors="replace").strip())

        if banner_data.startswith("220"):
            status_code = 220
            mta_type = classify_mta_banner(banner_data)
            if probe_starttls:
                sock.sendall(b"EHLO protocol-auditor.local\r\n")
                ehlo_raw = sock.recv(2048).decode("latin-1", errors="replace")
                ehlo_capabilities = [
                    redact_public_ips_in_text(line[4:].strip())
                    for line in ehlo_raw.splitlines()
                    if len(line) > 4 and line[:3] == "250"
                ]
                caps_upper = " ".join(ehlo_capabilities).upper()
                supports_starttls = "STARTTLS" in caps_upper
                if "AUTH " in caps_upper and not supports_starttls:
                    security_notes.append("Plaintext AUTH advertised over unencrypted SMTP without STARTTLS")
                if supports_starttls:
                    sock.sendall(b"STARTTLS\r\n")
                    starttls_resp = sock.recv(512).decode("latin-1", errors="replace")
                    if starttls_resp.startswith("220"):
                        ctx = ssl.create_default_context()
                        try:
                            lit_sni = clean_target.split("%", 1)[0]
                            try:
                                tls_server_name = str(ipaddress.ip_address(lit_sni))
                            except ValueError:
                                tls_server_name = clean_target
                            with ctx.wrap_socket(sock, server_hostname=tls_server_name) as tls_sock:
                                tls_version = tls_sock.version()
                                cipher_info = tls_sock.cipher()
                                tls_cipher = cipher_info[0] if cipher_info else None
                                tls_verified = True
                                cert = tls_sock.getpeercert() or {}
                                issuer_text = " ".join(
                                    str(v)
                                    for rdn in cert.get("issuer", ())
                                    for _k, v in rdn
                                ).lower()
                                for needle, vendor in _MAIL_PROXY_VENDORS:
                                    if needle in issuer_text:
                                        security_notes.append(f"STARTTLS intercepted by local AV/Mail proxy: {vendor}")
                                        break
                                if tls_version in ("TLSv1", "TLSv1.0", "TLSv1.1", "SSLv3"):
                                    security_notes.append(f"Deprecated STARTTLS protocol negotiated: {tls_version}")
                                if tls_cipher and _WEAK_TLS_CIPHER_RE.search(tls_cipher):
                                    security_notes.append(f"Weak STARTTLS cipher negotiated: {tls_cipher}")
                                try:
                                    tls_sock.sendall(b"QUIT\r\n")
                                except OSError:
                                    pass
                        except ssl.SSLCertVerificationError as ver_exc:
                            tls_verified = False
                            security_notes.append(
                                redact_public_ips_in_text(f"STARTTLS certificate verification failed: {ver_exc}")
                            )
                else:
                    try:
                        sock.sendall(b"QUIT\r\n")
                    except OSError:
                        pass
            else:
                try:
                    sock.sendall(b"QUIT\r\n")
                except OSError:
                    pass
        else:
            status_code = int(banner_data[:3]) if len(banner_data) >= 3 and banner_data[:3].isdigit() else -1

        return {
            "target": safe_target,
            "port": port,
            "status_code": status_code,
            "banner": banner_data,
            "mta_type": mta_type,
            "supports_starttls": supports_starttls,
            "tls_version": tls_version,
            "tls_cipher": tls_cipher,
            "tls_verified": tls_verified,
            "security_notes": security_notes,
            "ehlo_capabilities": ehlo_capabilities,
            "response_time_ms": round(elapsed_ms, 2),
            "success": status_code == 220,
            "error": None,
        }
    except Exception as exc:
        elapsed_ms = (time.perf_counter() - start_time) * 1000.0
        safe_err = redact_public_ips_in_text(str(exc))
        logger.debug("SMTP banner probe failed for %s:%s - %s", safe_target, port, safe_err)
        return {
            "target": safe_target,
            "port": port,
            "status_code": None,
            "banner": "",
            "mta_type": "None",
            "supports_starttls": False,
            "tls_version": None,
            "tls_cipher": None,
            "tls_verified": None,
            "security_notes": security_notes,
            "ehlo_capabilities": [],
            "response_time_ms": round(elapsed_ms, 2),
            "success": False,
            "error": safe_err,
        }
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def execute_smtp_banner_hunter(
    targets: List[str],
    port: int = 25,
    timeout: float = 3.0,
    max_workers: int = 5,
    probe_starttls: bool = False,
) -> Dict[str, Any]:
    """Harvest banners across multiple candidate targets concurrently."""
    if not targets:
        raise ValueError("Target list must not be empty.")
    if isinstance(max_workers, bool) or not isinstance(max_workers, int):
        raise ValueError("max_workers must be an integer.")
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"SMTP port out of range 1..65535: {port!r}")
    timeout = validate_positive_timeout(timeout)
    results: List[Dict[str, Any]] = []

    workers = min(max(1, max_workers), len(targets), 32)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(harvest_single_banner, tgt, port, timeout, probe_starttls): tgt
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
        description="Harvest SMTP 220 greeting banners, fingerprint MTAs, and check STARTTLS."
    )
    parser.add_argument("--targets", "-t", nargs="+", default=["127.0.0.1"], help="List of IP addresses or hostnames.")
    parser.add_argument("--port", "-p", type=int, default=25, help="SMTP port to probe (e.g. 25, 587, 2525).")
    parser.add_argument("--timeout", type=float, default=3.0, help="Socket timeout in seconds.")
    parser.add_argument("--workers", "-w", type=int, default=5, help="Concurrent worker count.")
    parser.add_argument("--tls", action="store_true", help="Send EHLO and verify STARTTLS support.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_smtp_banner_hunter(
            targets=args.targets,
            port=args.port,
            timeout=args.timeout,
            max_workers=args.workers,
            probe_starttls=args.tls,
        )
    except Exception as exc:
        sys.stderr.write(f"SMTP banner hunter error: {sanitize_protocol_text(str(exc))}\n")
        return 1
    print(f"Total Targets Probed: {res['total_probed']} (Port {res['port']})")
    print(f"Valid Banners Captured: {res['successful_count']}")
    for r in res["results"]:
        if r["success"]:
            tls_note = f" [STARTTLS:{r['tls_version'] or 'advertised'}]" if r["supports_starttls"] else ""
            print(f"  [+] {r['target']}: [{r['mta_type']}{tls_note}] {r['banner'][:60]} ({r['response_time_ms']}ms)")
        else:
            print(f"  [-] {r['target']}: Unreachable ({r['error']})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
