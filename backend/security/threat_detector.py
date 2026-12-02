import ipaddress
import re
import socket
import ssl
import time
import base64
from urllib.parse import urlparse
try:
    import certifi
except ImportError:
    certifi = None
import dns.resolver
import requests
from flask import current_app


# Built-in curated threat intelligence indicators (known test/malicious patterns & domains)
KNOWN_MALICIOUS_DOMAINS = {
    "malware.testing.google.test",
    "testsafebrowsing.appspot.com",
    "ianfette.org",
    "phish-verify-login.com",
    "secure-paypal-update-login.xyz",
    "microsoft-security-alert-verify.top",
    "appleid-unlock-support.click",
    "crypto-airdrop-claim-wallet.ru",
    "evil-c2-malware-dropper.biz",
    "ransomware-payload-host.pw",
    "steal-credentials-bank.tk",
}

KNOWN_MALICIOUS_IPS = {
    "185.220.101.1",
    "45.155.205.233",
    "192.42.116.16",
    "198.51.100.66",  # RFC 5737 TEST-NET-2 flagged locally for safe testing
    "203.0.113.99",   # RFC 5737 TEST-NET-3 flagged locally for safe testing
}

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".work", ".loan", ".zip", ".mov", ".pw", ".buzz", ".cam", ".icu",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

PHISHING_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification", "secure", "security",
    "account", "update", "confirm", "banking", "wallet", "password", "credential",
    "unlock", "suspend", "suspended", "recover", "invoice", "auth", "authenticate",
}

IMPERSONATED_BRANDS = {
    "paypal", "microsoft", "apple", "google", "amazon", "netflix", "chase",
    "wellsfargo", "bankofamerica", "metamask", "coinbase", "binance", "github",
    "dropbox", "onedrive", "office365", "instagram", "facebook",
}

OFFICIAL_BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "office365.com"},
    "apple": {"apple.com", "icloud.com"},
    "google": {"google.com", "accounts.google.com", "gmail.com"},
    "amazon": {"amazon.com", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "metamask": {"metamask.io"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "github": {"github.com"},
    "dropbox": {"dropbox.com"},
    "onedrive": {"onedrive.live.com", "microsoft.com"},
    "office365": {"office.com", "microsoft.com", "office365.com"},
    "instagram": {"instagram.com"},
    "facebook": {"facebook.com"},
}

DOMAIN_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def validate_and_normalize_url(raw_url: str) -> tuple[bool, str, str, str]:
    """
    Validate user-supplied URL and return (ok, normalized_url, domain, error_message).
    Accepts http/https URLs or bare hostnames (normalized to https://).
    Rejects malformed URLs, whitespace inside URLs, and dangerous schemes.
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "", "", "Please enter a URL to scan."

    cleaned = raw_url.strip()
    if not cleaned:
        return False, "", "", "Please enter a URL to scan."
    if len(cleaned) > 2048:
        return False, "", "", "URL exceeds maximum allowed length (2048 characters)."
    if any(ch.isspace() for ch in cleaned):
        return False, "", "", "URL cannot contain spaces or whitespace."

    if "://" in cleaned:
        scheme = cleaned.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            return False, "", "", f"Unsupported URL scheme '{scheme}'. Only http:// and https:// URLs are supported."
        candidate = cleaned
    else:
        if ":" in cleaned.split("/", 1)[0] and not cleaned.startswith("["):
            # Could be javascript:alert(1) or host:port
            prefix = cleaned.split(":", 1)[0].lower()
            if prefix in ("javascript", "data", "vbscript", "file", "ftp", "mailto"):
                return False, "", "", f"Unsupported URL scheme '{prefix}'."
        candidate = f"https://{cleaned}"

    try:
        parsed = urlparse(candidate)
    except ValueError:
        return False, "", "", "Malformed URL syntax."

    if parsed.scheme not in ("http", "https"):
        return False, "", "", "Only http and https URLs are supported."

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "", "", "URL must contain a valid domain name or IP address."

    # Check if host is a valid IP address
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    if not is_ip:
        if host != "localhost":
            if "." not in host:
                return False, "", "", "Domain name must include a valid top-level domain (e.g., example.com)."
            labels = host.split(".")
            if any(not DOMAIN_LABEL_RE.match(lbl) for lbl in labels):
                return False, "", "", "Domain name contains invalid characters or formatting."
            if len(labels[-1]) < 2 or labels[-1].isdigit():
                return False, "", "", "Domain name has an invalid top-level domain."

    normalized = parsed._replace(scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower()).geturl()
    return True, normalized, host, ""


def _is_official_brand_domain(domain: str, brand: str) -> bool:
    officials = OFFICIAL_BRAND_DOMAINS.get(brand, set())
    for official in officials:
        if domain == official or domain.endswith(f".{official}"):
            return True
    return False


def _inspect_dns(domain: str) -> dict:
    info = {
        "resolved": False,
        "ip_addresses": [],
        "error": None,
    }
    try:
        ipaddress.ip_address(domain)
        info["resolved"] = True
        info["ip_addresses"] = [domain]
        return info
    except ValueError:
        pass

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 3.0
        resolver.timeout = 2.0
        answers = resolver.resolve(domain, "A")
        ips = sorted({str(rdata) for rdata in answers})
        info["resolved"] = len(ips) > 0
        info["ip_addresses"] = ips
    except Exception as exc:
        info["error"] = str(exc)[:180]
    return info


def _inspect_tls_certificate(domain: str, port: int = 443) -> dict:
    cert_info = {
        "checked": False,
        "valid": False,
        "issuer": None,
        "subject": None,
        "expires_at": None,
        "error": None,
    }
    contexts = []
    if certifi is not None:
        try:
            contexts.append(ssl.create_default_context(cafile=certifi.where()))
        except Exception:
            pass
    contexts.append(ssl.create_default_context())

    last_verify_error = None
    for ctx in contexts:
        try:
            with socket.create_connection((domain, port), timeout=3.0) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    cert_info["checked"] = True
                    cert_info["valid"] = True
                    cert_info["error"] = None
                    if cert:
                        issuer_parts = dict(x[0] for x in cert.get("issuer", []))
                        subject_parts = dict(x[0] for x in cert.get("subject", []))
                        cert_info["issuer"] = issuer_parts.get("organizationName") or issuer_parts.get("commonName")
                        cert_info["subject"] = subject_parts.get("commonName")
                        cert_info["expires_at"] = cert.get("notAfter")
                    return cert_info
        except ssl.SSLCertVerificationError as exc:
            cert_info["checked"] = True
            cert_info["valid"] = False
            last_verify_error = f"TLS certificate verification failed: {exc.reason}"
        except Exception as exc:
            cert_info["error"] = str(exc)[:180]
            return cert_info

    if last_verify_error:
        cert_info["error"] = last_verify_error
    return cert_info


def _check_virustotal_url(url: str) -> dict:
    api_key = ""
    try:
        api_key = current_app.config.get("VIRUSTOTAL_API_KEY", "")
    except RuntimeError:
        api_key = ""

    if not api_key:
        return {
            "configured": False,
            "checked": False,
            "message": "VirusTotal API key not configured; using local threat analysis.",
        }

    try:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").strip("=")
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key},
            timeout=5.0,
        )
        if resp.status_code == 200:
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            return {
                "configured": True,
                "checked": True,
                "malicious_votes": int(stats.get("malicious", 0)),
                "suspicious_votes": int(stats.get("suspicious", 0)),
                "harmless_votes": int(stats.get("harmless", 0)),
            }
        return {
            "configured": True,
            "checked": False,
            "message": f"VirusTotal returned status {resp.status_code}.",
        }
    except Exception:
        return {
            "configured": True,
            "checked": False,
            "message": "VirusTotal lookup failed due to network or service timeout.",
        }


def analyze_url(raw_url: str) -> dict:
    """
    Analyze a URL using structural heuristics, phishing/brand checks,
    known malicious indicator matching, DNS/TLS inspection, and optional threat intel API.
    Returns structured result with GREEN, YELLOW, RED, or GRAY classification.
    """
    start_ts = time.perf_counter()
    ok, normalized_url, domain, err = validate_and_normalize_url(raw_url)
    if not ok:
        raise ValueError(err)

    parsed = urlparse(normalized_url)
    reasons = []
    risk_score = 0
    known_malicious_hit = False

    # 1. Known malicious domain or IP indicators
    if domain in KNOWN_MALICIOUS_DOMAINS or any(domain.endswith(f".{d}") for d in KNOWN_MALICIOUS_DOMAINS):
        known_malicious_hit = True
        risk_score += 90
        reasons.append("Domain matches known malicious or phishing indicator database.")

    is_ip_host = False
    is_private_ip = False
    try:
        ip_obj = ipaddress.ip_address(domain)
        is_ip_host = True
        is_private_ip = ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
        if domain in KNOWN_MALICIOUS_IPS:
            known_malicious_hit = True
            risk_score += 90
            reasons.append(f"Host IP ({domain}) is listed in known malicious IP indicators.")
        else:
            risk_score += 25
            reasons.append("URL uses a raw IP address instead of a registered domain name.")
    except ValueError:
        pass

    # 2. Structural URL analysis
    if "@" in parsed.netloc:
        risk_score += 35
        reasons.append("URL contains '@' credential/host obfuscation syntax.")

    if len(normalized_url) > 120:
        risk_score += 12
        reasons.append("Unusually long URL length (>120 characters), often used to obscure destination.")

    if normalized_url.count("%") >= 6:
        risk_score += 15
        reasons.append("Excessive percent-encoding detected in URL.")

    if "xn--" in domain:
        risk_score += 30
        reasons.append("Punycode (IDN) domain detected; verify against homograph lookalike spoofing.")

    if not is_ip_host:
        subdomains = domain.split(".")
        if len(subdomains) >= 4:
            risk_score += 18
            reasons.append(f"Deeply nested subdomains ({len(subdomains)} levels) detected.")

        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                risk_score += 20
                reasons.append(f"High-abuse top-level domain ({tld}) observed.")
                break

        if domain in URL_SHORTENERS:
            risk_score += 20
            reasons.append("URL shortener hides the final destination until followed.")

        if parsed.port and parsed.port not in (80, 443):
            risk_score += 15
            reasons.append(f"Non-standard web port ({parsed.port}) specified in URL.")

    # 3. Phishing keyword & brand impersonation checks
    lower_url = normalized_url.lower()
    matched_keywords = sorted({kw for kw in PHISHING_KEYWORDS if kw in lower_url})
    matched_brands = sorted({b for b in IMPERSONATED_BRANDS if b in domain and not _is_official_brand_domain(domain, b)})

    if matched_brands:
        risk_score += 45
        reasons.append(
            f"Possible brand impersonation detected ({', '.join(matched_brands)}) on an unofficial domain."
        )

    if len(matched_keywords) >= 2:
        risk_score += 25
        reasons.append(
            f"Multiple sensitive phishing keywords found in URL ({', '.join(matched_keywords[:4])})."
        )
    elif len(matched_keywords) == 1 and (matched_brands or risk_score >= 15):
        risk_score += 15
        reasons.append(f"Sensitive keyword '{matched_keywords[0]}' combined with other risk signals.")

    # NOTE: Do NOT classify a site as dangerous based on HTTPS alone.
    # Plain HTTP is only recorded as a technical observation (and a minor risk modifier ONLY if credential keywords exist).
    uses_https = parsed.scheme == "https"
    if not uses_https and matched_keywords:
        risk_score += 10
        reasons.append("Unencrypted HTTP used on a URL containing credential or account keywords.")

    # 4. DNS & TLS inspection (graceful on offline/unreachable targets)
    dns_info = {"resolved": False, "ip_addresses": [], "error": None}
    if domain == "localhost":
        dns_info = {"resolved": True, "ip_addresses": ["127.0.0.1"], "error": None}
    elif not is_private_ip:
        dns_info = _inspect_dns(domain)
        for resolved_ip in dns_info.get("ip_addresses", []):
            if resolved_ip in KNOWN_MALICIOUS_IPS:
                known_malicious_hit = True
                risk_score += 85
                reasons.append(f"Domain resolves to known malicious IP address ({resolved_ip}).")

    tls_info = {"checked": False, "valid": False, "issuer": None, "subject": None, "expires_at": None, "error": None}
    if uses_https and dns_info.get("resolved") and not is_private_ip and domain != "localhost":
        tls_info = _inspect_tls_certificate(domain, parsed.port or 443)

    # 5. Optional VirusTotal check
    vt_info = _check_virustotal_url(normalized_url)
    if vt_info.get("checked"):
        mal_votes = vt_info.get("malicious_votes", 0)
        susp_votes = vt_info.get("suspicious_votes", 0)
        if mal_votes >= 2:
            known_malicious_hit = True
            risk_score = max(risk_score, 90)
            reasons.append(f"VirusTotal intelligence flagged URL as malicious ({mal_votes} engines).")
        elif mal_votes == 1 or susp_votes >= 2:
            risk_score += 35
            reasons.append(f"VirusTotal reported suspicious detections ({mal_votes} malicious, {susp_votes} suspicious).")

    # 6. Evaluate TLS failure after all other risk signals are aggregated
    if tls_info.get("checked") and not tls_info.get("valid"):
        has_other_risk_signals = (
            risk_score > 0
            or known_malicious_hit
            or bool(matched_brands)
            or bool(matched_keywords)
        )
        if has_other_risk_signals:
            risk_score += 25
            reasons.append(tls_info.get("error") or "Invalid TLS/SSL certificate.")
        else:
            # Standalone TLS verification failures (e.g., local CA store or proxy inspection)
            # are recorded as informational only (0 risk points) and do not raise Suspicious alerts.
            reasons.append(
                f"Informational: {tls_info.get('error') or 'TLS certificate verification could not pass locally'} "
                "(no malicious, phishing, or structural threat indicators detected)."
            )

    # Clamp risk score
    risk_score = min(100, max(0, risk_score))

    # 6. Determine final 4-tier category (RED / YELLOW / GRAY / GREEN)
    if known_malicious_hit or risk_score >= 75:
        status_category = "RED"
        risk_level = "Critical" if risk_score >= 85 else "High"
        summary = "Known malicious indicators found. Block access and avoid interacting with this URL."
        recommended_action = "Do not visit this URL or enter credentials. Block the domain/IP in your firewall or browser policy."
    elif risk_score >= 25 or len(reasons) >= 1 and any("impersonation" in r or "obfuscation" in r for r in reasons):
        status_category = "YELLOW"
        risk_level = "Medium" if risk_score < 55 else "High"
        summary = "Suspicious indicators found. Proceed with extreme caution and verify legitimacy independently."
        recommended_action = "Verify the destination through an official bookmark before entering any credentials or downloading files."
    elif not dns_info.get("resolved") and not is_private_ip:
        status_category = "GRAY"
        risk_level = "Unverified"
        summary = "Unable to verify target. Domain could not be resolved via DNS or external intelligence is unreachable."
        recommended_action = "Confirm the domain spelling and network connectivity before trusting this address."
        if not reasons:
            reasons.append("No malicious patterns matched locally, but DNS resolution failed so live verification could not complete.")
    else:
        status_category = "GREEN"
        risk_level = "Safe"
        summary = "No known threat detected based on available local and intelligence checks (this is not an absolute guarantee of safety)."
        recommended_action = "Standard caution still applies: verify sender context and page content before submitting sensitive data."
        if not reasons:
            reasons.append("No known malicious indicators, brand impersonation, or suspicious URL obfuscation detected.")

    duration_ms = int((time.perf_counter() - start_ts) * 1000)

    technical_details = {
        "scheme": parsed.scheme,
        "uses_https": uses_https,
        "domain": domain,
        "is_ip_host": is_ip_host,
        "is_private_ip": is_private_ip,
        "dns": dns_info,
        "tls_certificate": tls_info,
        "external_intel": {
            "virustotal": vt_info,
        },
        "matched_keywords": matched_keywords,
        "matched_brands": matched_brands,
    }

    return {
        "url": raw_url.strip(),
        "normalized_url": normalized_url,
        "domain": domain,
        "status_category": status_category,
        "risk_level": risk_level,
        "risk_score": risk_score,
        "summary": summary,
        "detection_reasons": reasons,
        "recommended_action": recommended_action,
        "technical_details": technical_details,
        "scan_duration_ms": duration_ms,
    }
