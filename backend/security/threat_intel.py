import ipaddress
import re
import socket
import ssl
try:
    import certifi
except ImportError:
    certifi = None
import dns.resolver
import requests
from flask import current_app

from .threat_detector import (
    KNOWN_MALICIOUS_DOMAINS,
    KNOWN_MALICIOUS_IPS,
    SUSPICIOUS_TLDS,
    IMPERSONATED_BRANDS,
    _is_official_brand_domain,
)

DOMAIN_REGEX = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$")


def classify_target(raw_query: str) -> tuple[bool, str, str, str]:
    """
    Validate and classify a target as either 'IP' or 'DOMAIN'.
    Returns (ok, normalized_value, query_type, error_message).
    """
    if not raw_query or not isinstance(raw_query, str):
        return False, "", "", "Please enter an IP address or domain name."

    cleaned = raw_query.strip().lower()
    if not cleaned:
        return False, "", "", "Please enter an IP address or domain name."

    # Strip scheme/path if user pasted a URL
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].strip().rstrip(".")
    if ":" in cleaned and not cleaned.startswith("["):
        # Handle host:port for IPv4 or domain
        parts = cleaned.rsplit(":", 1)
        if parts[1].isdigit():
            cleaned = parts[0]

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return True, str(ip_obj), "IP", ""
    except ValueError:
        pass

    if len(cleaned) > 255 or not DOMAIN_REGEX.match(cleaned):
        return False, "", "", "Enter a valid IPv4/IPv6 address or domain name (e.g., 8.8.8.8 or example.com)."

    tld = cleaned.rsplit(".", 1)[-1]
    if len(tld) < 2 or tld.isdigit():
        return False, "", "", "Domain name must have a valid top-level domain."

    return True, cleaned, "DOMAIN", ""


def _local_ip_analysis(ip_str: str) -> tuple[dict, int, list[str], bool]:
    ip_obj = ipaddress.ip_address(ip_str)
    reasons = []
    score = 0
    malicious_hit = False

    is_private = ip_obj.is_private
    is_loopback = ip_obj.is_loopback
    is_reserved = ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_link_local

    reverse_dns = None
    if not (is_private or is_loopback or is_reserved):
        try:
            socket.setdefaulttimeout(2.5)
            reverse_dns = socket.gethostbyaddr(ip_str)[0]
        except Exception:
            reverse_dns = None

    if ip_str in KNOWN_MALICIOUS_IPS:
        malicious_hit = True
        score += 90
        reasons.append(f"IP address {ip_str} matches built-in known malicious IP indicator list.")
    elif is_private or is_loopback or is_reserved:
        reasons.append("IP falls within a private, loopback, or reserved network range (not publicly routable).")
    else:
        reasons.append("IP does not appear in CyberShield's local malicious IP indicator list.")

    details = {
        "ip_version": f"IPv{ip_obj.version}",
        "is_private": is_private,
        "is_loopback": is_loopback,
        "is_reserved": is_reserved,
        "is_global": ip_obj.is_global,
        "reverse_dns": reverse_dns,
        "reasons": reasons,
    }
    return details, score, reasons, malicious_hit


def _local_domain_analysis(domain: str) -> tuple[dict, int, list[str], bool]:
    reasons = []
    score = 0
    malicious_hit = False

    a_records = []
    mx_records = []
    dns_error = None
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        resolver.timeout = 2.0
        try:
            a_records = sorted({str(r) for r in resolver.resolve(domain, "A")})
        except Exception as exc:
            dns_error = str(exc)[:180]
        try:
            mx_records = sorted({str(r.exchange).rstrip(".") for r in resolver.resolve(domain, "MX")})
        except Exception:
            pass
    except Exception as exc:
        dns_error = str(exc)[:180]

    if domain in KNOWN_MALICIOUS_DOMAINS or any(domain.endswith(f".{d}") for d in KNOWN_MALICIOUS_DOMAINS):
        malicious_hit = True
        score += 90
        reasons.append("Domain matches known malicious domain indicators.")

    for ip in a_records:
        if ip in KNOWN_MALICIOUS_IPS:
            malicious_hit = True
            score += 85
            reasons.append(f"Domain resolves to known malicious IP ({ip}).")

    for tld in SUSPICIOUS_TLDS:
        if domain.endswith(tld):
            score += 20
            reasons.append(f"Domain uses high-abuse TLD ({tld}).")
            break

    matched_brands = sorted({b for b in IMPERSONATED_BRANDS if b in domain and not _is_official_brand_domain(domain, b)})
    if matched_brands:
        score += 45
        reasons.append(f"Potential brand impersonation ({', '.join(matched_brands)}) on non-official domain.")

    if "xn--" in domain:
        score += 30
        reasons.append("Punycode domain detected (verify against homograph spoofing).")

    tls_valid = None
    tls_issuer = None
    if a_records:
        contexts = []
        if certifi is not None:
            try:
                contexts.append(ssl.create_default_context(cafile=certifi.where()))
            except Exception:
                pass
        contexts.append(ssl.create_default_context())
        for ctx in contexts:
            try:
                with socket.create_connection((domain, 443), timeout=3.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        tls_valid = True
                        if cert:
                            issuer_parts = dict(x[0] for x in cert.get("issuer", []))
                            tls_issuer = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                        break
            except ssl.SSLCertVerificationError:
                tls_valid = False
            except Exception:
                tls_valid = None
                break

        if tls_valid is False:
            if score > 0 or malicious_hit or matched_brands:
                score += 25
                reasons.append("TLS certificate verification failed.")
            else:
                reasons.append(
                    "Informational: TLS certificate verification could not pass locally (no other malicious indicators detected)."
                )

    if not reasons:
        if a_records:
            reasons.append("No malicious indicators found in local domain checks and DNS resolved successfully.")
        else:
            reasons.append("No local malicious indicators matched, but DNS A records could not be resolved.")

    details = {
        "a_records": a_records,
        "mx_records": mx_records,
        "dns_resolved": len(a_records) > 0,
        "dns_error": dns_error,
        "tls_valid": tls_valid,
        "tls_issuer": tls_issuer,
        "reasons": reasons,
    }
    return details, score, reasons, malicious_hit


def _query_virustotal(value: str, query_type: str) -> dict:
    api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return {
            "configured": False,
            "available": False,
            "message": "VIRUSTOTAL_API_KEY is not configured in environment variables.",
        }

    endpoint = (
        f"https://www.virustotal.com/api/v3/ip_addresses/{value}"
        if query_type == "IP"
        else f"https://www.virustotal.com/api/v3/domains/{value}"
    )
    try:
        resp = requests.get(endpoint, headers={"x-apikey": api_key}, timeout=6.0)
        if resp.status_code == 200:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            return {
                "configured": True,
                "available": True,
                "reputation": attrs.get("reputation", 0),
                "malicious_votes": int(stats.get("malicious", 0)),
                "suspicious_votes": int(stats.get("suspicious", 0)),
                "harmless_votes": int(stats.get("harmless", 0)),
                "country": attrs.get("country"),
                "as_owner": attrs.get("as_owner"),
            }
        return {
            "configured": True,
            "available": False,
            "message": f"VirusTotal API returned HTTP {resp.status_code}.",
        }
    except Exception:
        return {
            "configured": True,
            "available": False,
            "message": "VirusTotal API request failed or timed out.",
        }


def _query_abuseipdb(ip_str: str) -> dict:
    api_key = current_app.config.get("ABUSEIPDB_API_KEY", "")
    if not api_key:
        return {
            "configured": False,
            "available": False,
            "message": "ABUSEIPDB_API_KEY is not configured in environment variables.",
        }

    try:
        resp = requests.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip_str, "maxAgeInDays": "90"},
            timeout=6.0,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {})
            return {
                "configured": True,
                "available": True,
                "abuse_confidence_score": int(data.get("abuseConfidenceScore", 0)),
                "total_reports": int(data.get("totalReports", 0)),
                "isp": data.get("isp"),
                "country_code": data.get("countryCode"),
                "usage_type": data.get("usageType"),
            }
        return {
            "configured": True,
            "available": False,
            "message": f"AbuseIPDB API returned HTTP {resp.status_code}.",
        }
    except Exception:
        return {
            "configured": True,
            "available": False,
            "message": "AbuseIPDB API request failed or timed out.",
        }


def lookup_reputation(raw_query: str) -> dict:
    """
    Perform IP or Domain reputation lookup using local inspection and configured
    external threat intelligence APIs (never fabricating external data).
    """
    ok, target, query_type, err = classify_target(raw_query)
    if not ok:
        raise ValueError(err)

    if query_type == "IP":
        local_details, score, reasons, malicious_hit = _local_ip_analysis(target)
    else:
        local_details, score, reasons, malicious_hit = _local_domain_analysis(target)

    vt_result = _query_virustotal(target, query_type)
    abuse_result = _query_abuseipdb(target) if query_type == "IP" else {
        "configured": bool(current_app.config.get("ABUSEIPDB_API_KEY", "")),
        "available": False,
        "message": "AbuseIPDB checks IP addresses only.",
    }

    if vt_result.get("available"):
        mal = vt_result.get("malicious_votes", 0)
        susp = vt_result.get("suspicious_votes", 0)
        if mal >= 2:
            malicious_hit = True
            score = max(score, 90)
            reasons.append(f"VirusTotal flagged target with {mal} malicious engine detections.")
        elif mal == 1 or susp >= 2:
            score += 30
            reasons.append(f"VirusTotal reported {mal} malicious and {susp} suspicious detections.")

    if abuse_result.get("available"):
        conf = abuse_result.get("abuse_confidence_score", 0)
        if conf >= 75:
            malicious_hit = True
            score = max(score, conf)
            reasons.append(f"AbuseIPDB reported high abuse confidence score ({conf}%).")
        elif conf >= 25:
            score = max(score, conf)
            reasons.append(f"AbuseIPDB reported moderate abuse confidence score ({conf}%).")

    score = min(100, max(0, score))

    if malicious_hit or score >= 75:
        classification = "Malicious"
    elif score >= 25:
        classification = "Suspicious"
    elif query_type == "DOMAIN" and not local_details.get("dns_resolved") and not vt_result.get("available"):
        classification = "Unverified"
    elif query_type == "IP" and local_details.get("is_private"):
        classification = "Safe"
    elif not vt_result.get("available") and not abuse_result.get("available") and query_type == "IP":
        # Public IP checked locally only; classify clearly as Safe (local checks only) or Unverified?
        # Requirement: "If an external API key is unavailable, show a clear configuration message and use local analysis where possible."
        classification = "Safe"
    else:
        classification = "Safe"

    local_details["reasons"] = reasons
    sources_configured = {
        "virustotal": bool(current_app.config.get("VIRUSTOTAL_API_KEY", "")),
        "abuseipdb": bool(current_app.config.get("ABUSEIPDB_API_KEY", "")),
    }

    return {
        "query_value": target,
        "query_type": query_type,
        "risk_classification": classification,
        "risk_score": score,
        "local_analysis": local_details,
        "external_intel": {
            "virustotal": vt_result,
            "abuseipdb": abuse_result,
        },
        "external_sources_configured": sources_configured,
    }
