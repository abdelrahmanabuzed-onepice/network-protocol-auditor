"""SMTP deliverability and authentication posture verification tool.

Performs MX resolution, SPF/DMARC/MTA-STS/DKIM policy posture checks, STARTTLS
capability probing, and optional SMTP handshake verification.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import ipaddress
import logging
import re
import smtplib
import socket
import sys
from typing import Any, Dict, List, Optional

from network_protocol_auditor.tools._privacy import (
    has_control_chars,
    is_local_ip,
    redact_public_ips_in_text,
    sanitize_protocol_text,
)
from network_protocol_auditor.tools._ssrf import (
    validate_positive_timeout,
    validate_ssrf_host,
)

logger = logging.getLogger(__name__)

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
            txt_parts = [
                part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                for part in rdata.strings
            ]
            results.append("".join(txt_parts))
        return results
    except Exception as exc:
        logger.debug("TXT lookup failed for %s: %s", record_name, exc)
        return []


def resolve_mx_records(domain: str, timeout: float = 5.0) -> List[Dict[str, Any]]:
    """Resolve MX records sorted by priority."""
    records: List[Dict[str, Any]] = []
    if DNS_AVAILABLE:
        try:
            resolver = dns.resolver.Resolver()
            resolver.lifetime = timeout
            answers = resolver.resolve(domain, "MX")
            for rdata in answers:
                exch = str(rdata.exchange).rstrip(".")
                if not exch:
                    continue
                records.append({
                    "preference": int(rdata.preference),
                    "exchange": exch,
                })
            records.sort(key=lambda x: x["preference"])
            return records
        except Exception as exc:
            logger.debug("MX lookup failed for %s: %s", domain, exc)
    try:
        addr = socket.gethostbyname(domain)
        records.append({
            "preference": 10,
            "exchange": domain,
            "fallback_ip": redact_public_ips_in_text(addr),
        })
    except OSError as exc:
        logger.debug("Direct fallback host lookup failed for %s: %s", domain, exc)
    return records


def _assert_no_ctl(value: Optional[str], field_name: str) -> None:
    """Reject non-strings, ASCII control chars, and %0d/%0a/%09/%00 sequences."""
    if value is not None:
        if not isinstance(value, str) or has_control_chars(value):
            raise ValueError(f"{field_name} must not contain control characters.")


def evaluate_dkim_record(dkim_record: Optional[str]) -> Dict[str, Any]:
    """Parse DKIM TXT tags, detect revoked/testing keys, and estimate RSA key size."""
    if not dkim_record:
        return {
            "present": False,
            "valid": False,
            "revoked": False,
            "testing_mode": False,
            "key_type": None,
            "key_bits_estimate": None,
            "issues": [],
        }

    tags: Dict[str, str] = {}
    for segment in dkim_record.split(";"):
        part = segment.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    key_type = (tags.get("k") or "rsa").lower()
    flags = (tags.get("t") or "").lower().split(":")
    testing_mode = "y" in flags
    pub_b64 = re.sub(r"\s+", "", tags.get("p", ""))
    revoked = "p" in tags and not pub_b64
    issues: List[str] = []
    key_bits_estimate: Optional[int] = None

    if revoked:
        issues.append("DKIM public key is revoked (empty p= tag).")
    elif not pub_b64:
        issues.append("DKIM record missing p= public key material.")
    else:
        try:
            padded = pub_b64 + "=" * (-len(pub_b64) % 4)
            der_bytes = base64.b64decode(padded, validate=True)
            der_len = len(der_bytes)
            if key_type == "rsa":
                if der_len >= 500:
                    key_bits_estimate = 4096
                elif der_len >= 265:
                    key_bits_estimate = 2048
                elif der_len >= 140:
                    key_bits_estimate = 1024
                else:
                    key_bits_estimate = 512
                    issues.append("DKIM RSA public key appears weaker than 1024 bits.")
            elif key_type == "ed25519":
                key_bits_estimate = 256
        except (binascii.Error, ValueError):
            issues.append("DKIM p= public key is not valid Base64.")

    if testing_mode:
        issues.append("DKIM record is in testing mode (t=y); remove once validated.")

    return {
        "present": True,
        "valid": bool(pub_b64) and not any("not valid Base64" in msg for msg in issues),
        "revoked": revoked,
        "testing_mode": testing_mode,
        "key_type": key_type,
        "key_bits_estimate": key_bits_estimate,
        "issues": issues,
    }


def count_spf_lookups(spf_record: Optional[str]) -> int:
    """Count RFC 7208 DNS-querying mechanisms toward the 10-lookup limit."""
    if not spf_record:
        return 0
    tokens = spf_record.strip().split()
    if not tokens or tokens[0].lower() != "v=spf1":
        return 0
    count = 0
    for tok in tokens[1:]:
        cleaned = tok.lstrip("+-~?")
        head = cleaned.split(":", 1)[0].split("/", 1)[0].split("=", 1)[0].lower()
        if head in ("include", "a", "mx", "ptr", "exists", "redirect"):
            count += 1
    return count


def _inspect_spf_cidrs(spf_record: str) -> Dict[str, Any]:
    """Audit positive ip4:/ip6: mechanisms in an SPF record for wildcard, broad, non-routable, or invalid CIDRs."""
    wildcard: List[str] = []
    broad: List[str] = []
    private_nonroutable: List[str] = []
    malformed: List[str] = []
    tokens = spf_record.strip().split()
    for tok in tokens[1:] if tokens and tokens[0].lower() == "v=spf1" else tokens:
        if tok[0] in ("-", "~", "?"):
            continue
        cleaned = tok[1:] if tok.startswith("+") else tok
        low = cleaned.lower()
        if low.startswith("ip4:"):
            raw_cidr = cleaned[4:]
            try:
                net = ipaddress.IPv4Network(raw_cidr, strict=False)
            except ValueError:
                malformed.append(redact_public_ips_in_text(cleaned))
                continue
            if net.prefixlen == 0:
                wildcard.append(str(net))
            elif is_local_ip(str(net.network_address)):
                private_nonroutable.append(str(net))
            elif net.prefixlen <= 15:
                broad.append(redact_public_ips_in_text(str(net)))
        elif low.startswith("ip6:"):
            raw_cidr = cleaned[4:]
            try:
                net6 = ipaddress.IPv6Network(raw_cidr, strict=False)
            except ValueError:
                malformed.append(redact_public_ips_in_text(cleaned))
                continue
            if net6.prefixlen == 0:
                wildcard.append(str(net6))
            elif is_local_ip(str(net6.network_address)):
                private_nonroutable.append(str(net6))
            elif net6.prefixlen <= 31:
                broad.append(redact_public_ips_in_text(str(net6)))
    return {
        "wildcard": wildcard,
        "broad": broad,
        "private_nonroutable": private_nonroutable,
        "malformed": malformed,
    }


def evaluate_email_auth_posture(
    spf_record: Optional[str],
    dmarc_record: Optional[str],
    mta_sts_record: Optional[str],
    has_mx: bool,
    dkim_record: Optional[str] = None,
    dkim_checked: bool = False,
    supports_starttls: Optional[bool] = None,
    bimi_record: Optional[str] = None,
) -> Dict[str, Any]:
    """Evaluate SPF/DMARC/MTA-STS/DKIM/BIMI strictness and return score, grade, and findings."""
    score = 0
    findings: List[str] = []

    if has_mx:
        score += 20
    else:
        findings.append("No MX records discovered for target domain.")

    spf_policy = "missing"
    spf_lookups = count_spf_lookups(spf_record)
    spf_cidr_findings: Dict[str, List[str]] = {
        "wildcard": [],
        "broad": [],
        "private_nonroutable": [],
        "malformed": [],
    }
    if spf_record:
        score += 20
        m_spf = re.search(r"(?:^|\s)([+?~-])?all(?:\s|$)", spf_record, re.IGNORECASE)
        qual = (m_spf.group(1) or "+") if m_spf else ""
        if qual == "-":
            spf_policy = "strict (-all)"
            score += 10
        elif qual == "~":
            spf_policy = "softfail (~all)"
            score += 6
        elif qual == "+":
            spf_policy = "insecure (+all)"
            findings.append("CRITICAL: SPF uses permissive '+all' allowing any host to spoof.")
        elif qual == "?":
            spf_policy = "neutral (?all)"
            findings.append("SPF uses weak neutral '?all' policy.")
        else:
            spf_policy = "custom"
        if spf_lookups > 10:
            findings.append(
                f"CRITICAL: SPF exceeds RFC 7208 10-DNS-lookup limit ({spf_lookups}/10); receivers may return PermError."
            )
        if re.search(r"(?:^|\s)[+?~-]?ptr(?::[^\s]+)?(?:\s|$)", spf_record, re.IGNORECASE):
            findings.append("SPF uses deprecated 'ptr' mechanism (RFC 7208 §5.5); replace with explicit ip4/ip6/include.")
        spf_cidr_findings = _inspect_spf_cidrs(spf_record)
        if spf_cidr_findings["wildcard"]:
            score -= 15
            findings.append(
                f"CRITICAL: SPF authorizes wildcard /0 CIDR ({', '.join(spf_cidr_findings['wildcard'])}); equivalent to '+all'."
            )
        if spf_cidr_findings["broad"]:
            score -= 10
            findings.append(
                f"SPF authorizes overly broad public CIDR blocks ({', '.join(spf_cidr_findings['broad'])})."
            )
        if spf_cidr_findings["private_nonroutable"]:
            score -= 5
            findings.append(
                f"SPF includes non-routable/local IP range(s) ({', '.join(spf_cidr_findings['private_nonroutable'])})."
            )
        if spf_cidr_findings["malformed"]:
            score -= 5
            findings.append(
                f"SPF contains malformed ip4/ip6 CIDR mechanism(s): {', '.join(spf_cidr_findings['malformed'])}."
            )
    else:
        findings.append("Missing SPF record (v=spf1).")

    dmarc_policy = "missing"
    if dmarc_record:
        score += 20
        m_pol = re.search(r"\bp\s*=\s*(reject|quarantine|none)", dmarc_record, re.IGNORECASE)
        pol_val = m_pol.group(1).lower() if m_pol else "unknown"
        m_pct = re.search(r"(?:^|;)\s*pct\s*=\s*([^;\s]+)", dmarc_record, re.IGNORECASE)
        pct_val = 100
        pct_invalid_raw: Optional[str] = None
        if m_pct:
            raw_pct_str = m_pct.group(1)
            try:
                raw_pct_int = int(raw_pct_str)
                if raw_pct_int < 0 or raw_pct_int > 100:
                    pct_invalid_raw = raw_pct_str
                pct_val = max(0, min(100, raw_pct_int))
            except ValueError:
                pct_invalid_raw = raw_pct_str
                pct_val = 100
        if pol_val in ("quarantine", "reject"):
            if pct_val == 0:
                dmarc_policy = f"{pol_val} (inactive pct=0)"
                score += 5
                findings.append(f"CRITICAL: DMARC pct=0 enforces policy on 0% of mail despite p={pol_val}; increase pct=100.")
            else:
                dmarc_policy = pol_val
                score += 15
        elif pol_val == "none":
            dmarc_policy = pol_val
            score += 5
            findings.append("DMARC policy is monitoring-only (p=none); tighten to quarantine/reject.")
        else:
            dmarc_policy = pol_val
        if pct_invalid_raw is not None:
            score = max(0, score - 5)
            findings.append(
                f"Invalid DMARC percentage tag pct={redact_public_ips_in_text(pct_invalid_raw)} (expected integer 0-100)."
            )
        m_sp = re.search(r"(?:^|;)\s*sp\s*=\s*(reject|quarantine|none)", dmarc_record, re.IGNORECASE)
        if m_sp and m_sp.group(1).lower() == "none" and pol_val in ("quarantine", "reject"):
            score = max(0, score - 5)
            findings.append("DMARC subdomain policy uses sp=none, leaving subdomains unprotected against spoofing.")
        if 0 < pct_val < 100:
            findings.append(f"DMARC percentage tag pct={pct_val} enforces policy on less than 100% of mail.")
        if not re.search(r"\brua\s*=", dmarc_record, re.IGNORECASE):
            findings.append("DMARC record lacks aggregate reporting URI (rua=).")
    else:
        findings.append("Missing DMARC record (_dmarc).")

    if mta_sts_record:
        score += 15
    else:
        findings.append("No MTA-STS TXT policy (_mta-sts) detected.")

    dkim_audit = evaluate_dkim_record(dkim_record)
    if dkim_checked and not dkim_record:
        findings.append("Checked DKIM selector has no public key record (v=DKIM1).")
    elif dkim_audit["issues"]:
        findings.extend(dkim_audit["issues"])

    has_bimi = bool(bimi_record and "v=bimi1" in bimi_record.lower())

    if supports_starttls is False:
        findings.append("Primary MX did not advertise STARTTLS after EHLO.")

    if "inactive pct=0" in dmarc_policy:
        score = min(score, 74)
    score = max(0, min(100, score))
    if score >= 85:
        grade = "A"
    elif score >= 70:
        grade = "B"
    elif score >= 50:
        grade = "C"
    elif score >= 30:
        grade = "D"
    else:
        grade = "F"

    return {
        "deliverability_score": score,
        "grade": grade,
        "spf_policy": spf_policy,
        "spf_lookup_count": spf_lookups,
        "spf_cidr_findings": spf_cidr_findings,
        "dmarc_policy": dmarc_policy,
        "has_mta_sts": mta_sts_record is not None,
        "has_bimi": has_bimi,
        "dkim_audit": dkim_audit,
        "findings": findings,
    }


def execute_smtp_deliverability_checker(
    domain: str,
    recipient: Optional[str] = None,
    skip_connect: bool = False,
    timeout: float = 10.0,
    dkim_selector: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute SMTP deliverability, DNS auth posture, and transport audit."""
    _assert_no_ctl(domain, "Target domain")
    _assert_no_ctl(recipient, "Recipient address")
    _assert_no_ctl(dkim_selector, "DKIM selector")
    timeout = validate_positive_timeout(timeout)

    clean_domain = domain.strip().lower()
    if not clean_domain:
        raise ValueError("Target domain must not be empty.")
    mx_list = resolve_mx_records(clean_domain, timeout=timeout)

    txt_records = check_dns_txt(clean_domain, timeout=timeout)
    spf_record = next((r for r in txt_records if r.lower().startswith("v=spf1")), None)

    dmarc_txt = check_dns_txt(f"_dmarc.{clean_domain}", timeout=timeout)
    dmarc_record = next((r for r in dmarc_txt if r.lower().startswith("v=dmarc1")), None)

    mta_sts_txt = check_dns_txt(f"_mta-sts.{clean_domain}", timeout=timeout)
    mta_sts_record = next((r for r in mta_sts_txt if "v=stsv1" in r.lower()), None)

    bimi_txt = check_dns_txt(f"default._bimi.{clean_domain}", timeout=timeout)
    bimi_record = next((r for r in bimi_txt if "v=bimi1" in r.lower()), None)

    dkim_record: Optional[str] = None
    if dkim_selector:
        clean_selector = dkim_selector.strip().strip(".")
        if clean_selector:
            dkim_txt = check_dns_txt(f"{clean_selector}._domainkey.{clean_domain}", timeout=timeout)
            dkim_record = next((r for r in dkim_txt if "p=" in r.lower()), None)

    result: Dict[str, Any] = {
        "domain": clean_domain,
        "mx_records": mx_list,
        "spf_record": spf_record,
        "has_spf": spf_record is not None,
        "dmarc_record": dmarc_record,
        "has_dmarc": dmarc_record is not None,
        "mta_sts_record": mta_sts_record,
        "bimi_record": bimi_record,
        "dkim_record": dkim_record,
        "supports_starttls": None,
        "smtp_reachable": False,
        "recipient_valid": None,
        "details": [],
    }

    if skip_connect or not mx_list:
        result["details"].append("SMTP connect phase skipped or no MX discovered.")
    else:
        primary_mx = mx_list[0]["exchange"]
        mx_err = validate_ssrf_host(primary_mx)
        if mx_err:
            result["details"].append(
                f"Blocked unsafe MX exchange before SMTP connect: {sanitize_protocol_text(mx_err)}"
            )
        else:
            server: Optional[smtplib.SMTP] = None
            try:
                server = smtplib.SMTP(timeout=timeout)
                code, _msg = server.connect(primary_mx, 25)
                result["smtp_reachable"] = (200 <= code < 300)
                result["details"].append(f"Connected to {sanitize_protocol_text(primary_mx)}: code {code}")

                server.ehlo_or_helo_if_needed()
                if hasattr(server, "has_extn"):
                    result["supports_starttls"] = bool(server.has_extn("starttls"))
                if recipient:
                    server.mail("audit@example.com")
                    rcpt_code, _rcpt_msg = server.rcpt(recipient)
                    result["recipient_valid"] = (200 <= rcpt_code < 300)
                    result["details"].append(f"Recipient probe ({recipient}): code {rcpt_code}")
            except Exception as exc:
                safe_err = sanitize_protocol_text(str(exc))
                result["details"].append(f"Connection error to {sanitize_protocol_text(primary_mx)}: {safe_err}")
            finally:
                if server is not None:
                    try:
                        server.quit()
                    except Exception as quit_exc:
                        logger.debug("SMTP quit failed: %s", quit_exc)
                        try:
                            server.close()
                        except Exception as close_exc:
                            logger.debug("SMTP close failed: %s", close_exc)

    posture = evaluate_email_auth_posture(
        spf_record=spf_record,
        dmarc_record=dmarc_record,
        mta_sts_record=mta_sts_record,
        has_mx=bool(mx_list),
        dkim_record=dkim_record,
        dkim_checked=bool(dkim_selector),
        supports_starttls=result["supports_starttls"],
        bimi_record=bimi_record,
    )
    result.update(posture)
    return result


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Verify SMTP posture, MX topology, SPF/DMARC/MTA-STS records, and STARTTLS support."
    )
    parser.add_argument("--domain", "-d", required=True, help="Target domain to inspect.")
    parser.add_argument("--recipient", "-r", default=None, help="Optional recipient email address to verify.")
    parser.add_argument("--dkim-selector", default=None, help="Optional DKIM selector (e.g. default, google).")
    parser.add_argument("--skip-connect", action="store_true", help="Skip active TCP socket connection to MX.")
    parser.add_argument("--timeout", "-t", type=float, default=10.0, help="Socket and DNS timeout in seconds.")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """Main CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        res = execute_smtp_deliverability_checker(
            domain=args.domain,
            recipient=args.recipient,
            skip_connect=args.skip_connect,
            timeout=args.timeout,
            dkim_selector=args.dkim_selector,
        )
        print(f"Domain: {res['domain']} | Score: {res['deliverability_score']}/100 [{res['grade']}]")
        print(f"MX Count: {len(res['mx_records'])} | SPF: {res['spf_policy']} | DMARC: {res['dmarc_policy']}")
        print(f"MTA-STS: {res['has_mta_sts']} | BIMI: {res.get('has_bimi')} | SMTP Reachable: {res['smtp_reachable']} | STARTTLS: {res['supports_starttls']}")
        if res["recipient_valid"] is not None:
            print(f"Recipient Valid: {res['recipient_valid']}")
        for finding in res.get("findings", []):
            print(f"  [!] {finding}")
        return 0
    except Exception as exc:
        sys.stderr.write(f"SMTP deliverability error: {sanitize_protocol_text(str(exc))}\n")
        return 1


if __name__ == "__main__":
    sys.exit(main())
