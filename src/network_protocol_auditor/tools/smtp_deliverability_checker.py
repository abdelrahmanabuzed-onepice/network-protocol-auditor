"""SMTP deliverability and authentication posture verification tool.

Performs MX resolution, SPF and DMARC policy posture checks, and optional
SMTP handshake verification for recipient mailboxes.
"""

import sys
import socket
import smtplib
import argparse
from typing import List, Dict, Any, Optional

try:
    import dns.resolver
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False


def check_dns_txt(record_name: str, timeout: float = 5.0) -> List[str]:
    """Retrieve DNS TXT records for a hostname."""
    if not DNS_AVAILABLE:
        return []
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        answers = resolver.resolve(record_name, "TXT")
        results = []
        for rdata in answers:
            txt_parts = [part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                         for part in rdata.strings]
            results.append("".join(txt_parts))
        return results
    except Exception:
        return []


def resolve_mx_records(domain: str, timeout: float = 5.0) -> List[Dict[str, Any]]:
    """Resolve MX records sorted by priority."""
    records = []
    if DNS_AVAILABLE:
        try:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = timeout
            answers = resolver.resolve(domain, "MX")
            for rdata in answers:
                records.append({
                    "preference": int(rdata.preference),
                    "exchange": str(rdata.exchange).rstrip(".")
                })
            records.sort(key=lambda x: x["preference"])
            return records
        except Exception:
            pass
    # Fallback to direct host check
    try:
        addr = socket.gethostbyname(domain)
        records.append({"preference": 10, "exchange": domain, "fallback_ip": addr})
    except Exception:
        pass
    return records


def execute_smtp_deliverability_checker(
    domain: str,
    recipient: Optional[str] = None,
    skip_connect: bool = False,
    timeout: float = 10.0
) -> Dict[str, Any]:
    """Execute SMTP deliverability and posture audit."""
    clean_domain = domain.strip().lower()
    mx_list = resolve_mx_records(clean_domain, timeout=timeout)
    
    # Check SPF
    txt_records = check_dns_txt(clean_domain, timeout=timeout)
    spf_record = next((r for r in txt_records if r.startswith("v=spf1")), None)
    
    # Check DMARC
    dmarc_txt = check_dns_txt(f"_dmarc.{clean_domain}", timeout=timeout)
    dmarc_record = next((r for r in dmarc_txt if r.startswith("v=DMARC1")), None)
    
    result: Dict[str, Any] = {
        "domain": clean_domain,
        "mx_records": mx_list,
        "spf_record": spf_record,
        "has_spf": spf_record is not None,
        "dmarc_record": dmarc_record,
        "has_dmarc": dmarc_record is not None,
        "smtp_reachable": False,
        "recipient_valid": None,
        "details": []
    }

    if skip_connect or not mx_list:
        result["details"].append("SMTP connect phase skipped or no MX discovered.")
        return result

    primary_mx = mx_list[0]["exchange"]
    try:
        server = smtplib.SMTP(timeout=timeout)
        code, msg = server.connect(primary_mx, 25)
        result["smtp_reachable"] = (200 <= code < 300)
        result["details"].append(f"Connected to {primary_mx}: code {code}")
        
        server.ehlo_or_helo_if_needed()
        if recipient:
            server.mail("audit@example.com")
            rcpt_code, rcpt_msg = server.rcpt(recipient)
            result["recipient_valid"] = (200 <= rcpt_code < 300)
            result["details"].append(f"Recipient probe ({recipient}): code {rcpt_code}")
        server.quit()
    except Exception as exc:
        result["details"].append(f"Connection error to {primary_mx}: {exc}")

    return result


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Verify SMTP posture, MX topology, SPF/DMARC records, and mailbox deliverability."
    )
    parser.add_argument("--domain", "-d", required=True, help="Target domain to inspect.")
    parser.add_argument("--recipient", "-r", default=None, help="Optional recipient email address to verify.")
    parser.add_argument("--skip-connect", action="store_true", help="Skip active TCP socket connection to MX.")
    parser.add_argument("--timeout", "-t", type=float, default=10.0, help="Socket and DNS timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    res = execute_smtp_deliverability_checker(
        domain=args.domain,
        recipient=args.recipient,
        skip_connect=args.skip_connect,
        timeout=args.timeout
    )
    print(f"Domain: {res['domain']}")
    print(f"MX Count: {len(res['mx_records'])}")
    print(f"SPF Present: {res['has_spf']}")
    print(f"DMARC Present: {res['has_dmarc']}")
    print(f"SMTP Reachable: {res['smtp_reachable']}")
    if res['recipient_valid'] is not None:
        print(f"Recipient Valid: {res['recipient_valid']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
