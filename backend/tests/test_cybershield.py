import pytest
from sqlalchemy import inspect

from backend.app import create_app
from backend.config import TestConfig
from backend.database import db
from backend.security.auth_utils import rate_limiter


@pytest.fixture
def app():
    rate_limiter.reset()
    application = create_app(TestConfig)
    with application.app_context():
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def register_and_login(client, email="analyst@cybershield.io", password="StrongPass123", name="Alex Rivera"):
    resp = client.post(
        "/api/auth/register",
        json={"full_name": name, "email": email, "password": password},
    )
    assert resp.status_code == 201
    data = resp.get_json()
    return data["token"], data["user"]


def test_database_tables_initialized(app):
    inspector = inspect(db.engine)
    tables = set(inspector.get_table_names())
    expected = {
        "users",
        "url_scans",
        "threats",
        "security_alerts",
        "login_activities",
        "ip_reputation_checks",
        "user_settings",
        "password_reset_tokens",
    }
    assert expected.issubset(tables)


def test_registration_and_duplicate_email(client):
    resp1 = client.post(
        "/api/auth/register",
        json={"full_name": "Alex Rivera", "email": "alex@example.com", "password": "Password123"},
    )
    assert resp1.status_code == 201
    assert "token" in resp1.get_json()

    # Duplicate email blocked
    resp2 = client.post(
        "/api/auth/register",
        json={"full_name": "Alex Two", "email": "alex@example.com", "password": "Password123"},
    )
    assert resp2.status_code == 409

    # Weak password blocked
    resp3 = client.post(
        "/api/auth/register",
        json={"full_name": "Weak User", "email": "weak@example.com", "password": "123"},
    )
    assert resp3.status_code == 400


def test_protected_routes_and_login_logout(client):
    # Unauthenticated access rejected
    assert client.get("/api/dashboard").status_code == 401

    token, _ = register_and_login(client, email="soc@example.com", password="SecureUser1")

    # Authenticated dashboard works
    dash = client.get("/api/dashboard", headers={"Authorization": f"Bearer {token}"})
    assert dash.status_code == 200
    assert dash.get_json()["summary"]["total_threats"] == 0

    # Logout endpoint
    logout_resp = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert logout_resp.status_code == 200


def test_forgot_and_reset_password_flow(client):
    register_and_login(client, email="reset@example.com", password="OldPassword1")

    forgot = client.post("/api/auth/forgot-password", json={"email": "reset@example.com"})
    assert forgot.status_code == 200
    code = forgot.get_json()["dev_reset_code"]
    assert code

    reset = client.post(
        "/api/auth/reset-password",
        json={"email": "reset@example.com", "reset_code": code, "new_password": "NewPassword9"},
    )
    assert reset.status_code == 200

    # Old password fails, new password succeeds
    bad_login = client.post("/api/auth/login", json={"email": "reset@example.com", "password": "OldPassword1"})
    assert bad_login.status_code == 401

    good_login = client.post("/api/auth/login", json={"email": "reset@example.com", "password": "NewPassword9"})
    assert good_login.status_code == 200


def test_login_monitoring_repeated_failures_and_new_session(client):
    token, _ = register_and_login(client, email="monitor@example.com", password="ValidPass123")

    # 3 failed logins trigger Repeated Failed Login alert & threat
    for _ in range(3):
        res = client.post(
            "/api/auth/login",
            json={"email": "monitor@example.com", "password": "WrongPassword1"},
            headers={"User-Agent": "TestBrowser/1.0"},
        )
        assert res.status_code == 401

    alerts_resp = client.get("/api/alerts", headers={"Authorization": f"Bearer {token}"})
    assert alerts_resp.status_code == 200
    alerts = alerts_resp.get_json()["alerts"]
    assert any("Repeated Failed Login" in a["threat_name"] for a in alerts)

    # New device/IP login triggers session alert
    new_login = client.post(
        "/api/auth/login",
        json={"email": "monitor@example.com", "password": "ValidPass123"},
        headers={"User-Agent": "UnknownMobileAgent/9.0", "X-Forwarded-For": "198.51.100.10"},
    )
    assert new_login.status_code == 200
    assert new_login.get_json()["security_notice"] is not None


def test_url_scanner_categories_and_http_rule(client, monkeypatch):
    token, _ = register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Invalid URL rejected gracefully
    bad = client.post("/api/scanner/scan", headers=headers, json={"url": "javascript:alert(1)"})
    assert bad.status_code == 400
    assert "error" in bad.get_json()

    # 2. Known malicious domain -> RED + Threat + Alert
    red = client.post(
        "/api/scanner/scan",
        headers=headers,
        json={"url": "https://secure-paypal-update-login.xyz/auth"},
    )
    assert red.status_code == 200
    red_data = red.get_json()
    assert red_data["scan"]["status_category"] == "RED"
    assert red_data["threat"] is not None
    assert red_data["alert"] is not None

    # 3. Suspicious phishing indicators -> YELLOW
    yellow = client.post(
        "/api/scanner/scan",
        headers=headers,
        json={"url": "https://paypal-account-check.example.com/verify/login"},
    )
    assert yellow.status_code == 200
    yellow_data = yellow.get_json()
    assert yellow_data["scan"]["status_category"] == "YELLOW"
    assert yellow_data["threat"]["risk_level"] == yellow_data["scan"]["risk_level"]
    assert yellow_data["alert"]["risk_level"] == yellow_data["scan"]["risk_level"]

    # 4. Plain HTTP without malicious indicators is NOT marked dangerous on HTTPS alone
    monkeypatch.setattr(
        "backend.security.threat_detector._inspect_dns",
        lambda domain: {"resolved": True, "ip_addresses": ["93.184.216.34"], "error": None},
    )
    monkeypatch.setattr(
        "backend.security.threat_detector._inspect_tls_certificate",
        lambda domain, port=443: {"checked": True, "valid": True, "issuer": "DigiCert", "subject": domain, "expires_at": "2027-01-01", "error": None},
    )
    green_http = client.post(
        "/api/scanner/scan",
        headers=headers,
        json={"url": "http://example.com"},
    )
    assert green_http.status_code == 200
    assert green_http.get_json()["scan"]["status_category"] == "GREEN"

    # 5. Unresolvable domain with no malicious patterns -> GRAY
    monkeypatch.setattr(
        "backend.security.threat_detector._inspect_dns",
        lambda domain: {"resolved": False, "ip_addresses": [], "error": "NXDOMAIN"},
    )
    gray = client.post(
        "/api/scanner/scan",
        headers=headers,
        json={"url": "https://nonexistent-domain-check-12345.example"},
    )
    assert gray.status_code == 200
    assert gray.get_json()["scan"]["status_category"] == "GRAY"


def test_threats_alerts_reports_and_csv_export(client):
    token, _ = register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    # Generate 2 threats via URL scanner
    client.post("/api/scanner/scan", headers=headers, json={"url": "https://phish-verify-login.com"})
    client.post("/api/scanner/scan", headers=headers, json={"url": "https://appleid-unlock-support.click/signin"})

    # Threats list + search + pagination
    threats_resp = client.get("/api/threats?search=appleid&page=1&per_page=5", headers=headers)
    assert threats_resp.status_code == 200
    threats = threats_resp.get_json()["threats"]
    assert len(threats) == 1
    assert "appleid-unlock-support.click" in threats[0]["target"]
    threat_id = threats[0]["id"]

    # Update threat status
    patch_resp = client.patch(f"/api/threats/{threat_id}/status", headers=headers, json={"status": "Resolved"})
    assert patch_resp.status_code == 200
    assert patch_resp.get_json()["threat"]["status"] == "Resolved"

    # Threats CSV export
    csv_resp = client.get("/api/threats/export", headers=headers)
    assert csv_resp.status_code == 200
    assert "text/csv" in csv_resp.content_type
    assert "phish-verify-login.com" in csv_resp.get_data(as_text=True)

    # Alerts poll, mark read, delete
    poll = client.get("/api/alerts/poll", headers=headers)
    assert poll.status_code == 200
    assert poll.get_json()["unread_count"] >= 2

    first_alert_id = poll.get_json()["latest_alerts"][0]["id"]
    assert client.patch(f"/api/alerts/{first_alert_id}/read", headers=headers, json={"is_read": True}).status_code == 200
    assert client.delete(f"/api/alerts/{first_alert_id}", headers=headers).status_code == 200

    # Reports JSON & CSV
    rep = client.get("/api/reports?range=30d", headers=headers)
    assert rep.status_code == 200
    assert rep.get_json()["summary"]["total_threats"] == 2

    rep_csv = client.get("/api/reports/export?range=30d", headers=headers)
    assert rep_csv.status_code == 200
    assert "CyberShield Security Report" in rep_csv.get_data(as_text=True)


def test_ip_intelligence_and_extension_settings(client):
    token, _ = register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    # Invalid query rejected
    bad_ip = client.post("/api/intelligence/lookup", headers=headers, json={"query": "not valid !!"})
    assert bad_ip.status_code == 400

    # Malicious test IP detected locally & shows unconfigured external API status honestly
    mal_ip = client.post("/api/intelligence/lookup", headers=headers, json={"query": "198.51.100.66"})
    assert mal_ip.status_code == 200
    check = mal_ip.get_json()["check"]
    assert check["risk_classification"] == "Malicious"
    assert check["external_intel"]["virustotal"]["configured"] is False
    assert check["external_intel"]["abuseipdb"]["configured"] is False

    # Settings + extension token auth for scanner
    ext_resp = client.post("/api/settings/extension-token", headers=headers)
    assert ext_resp.status_code == 200
    ext_token = ext_resp.get_json()["settings"]["extension_api_token"]
    assert ext_token.startswith("cs_ext_")

    ext_scan = client.post(
        "/api/scanner/scan",
        headers={"X-Extension-Token": ext_token},
        json={"url": "https://phish-verify-login.com/login"},
    )
    assert ext_scan.status_code == 200
    assert ext_scan.get_json()["threat"]["source"] == "Browser Extension"


def test_tls_failure_alone_does_not_flag_safe_domain_as_medium_risk(client, monkeypatch):
    import ssl
    token, _ = register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}

    monkeypatch.setattr(
        "backend.security.threat_detector._inspect_dns",
        lambda domain: {"resolved": True, "ip_addresses": ["93.184.216.34"], "error": None},
    )
    monkeypatch.setattr(
        "backend.security.threat_detector._inspect_tls_certificate",
        lambda domain, port=443: {
            "checked": True,
            "valid": False,
            "issuer": None,
            "subject": None,
            "expires_at": None,
            "error": "TLS certificate verification failed: unable to get local issuer certificate",
        },
    )

    # 1. Clean domain (example.com) with standalone TLS failure must be informational (0 points, GREEN, no alert)
    safe_res = client.post("/api/scanner/scan", headers=headers, json={"url": "https://example.com"})
    assert safe_res.status_code == 200
    safe_data = safe_res.get_json()
    assert safe_data["scan"]["status_category"] == "GREEN"
    assert safe_data["scan"]["risk_level"] == "Safe"
    assert safe_data["scan"]["risk_score"] == 0
    assert "Informational:" in safe_data["scan"]["detection_reasons"][0]
    assert safe_data["scan"]["technical_details"]["tls_certificate"]["valid"] is False
    assert safe_data["threat"] is None
    assert safe_data["alert"] is None

    # 2. Genuine suspicious URL with TLS failure MUST still be flagged (not weakened)
    susp_res = client.post(
        "/api/scanner/scan",
        headers=headers,
        json={"url": "https://secure-login.example.com:8443/verify"},
    )
    assert susp_res.status_code == 200
    susp_data = susp_res.get_json()
    assert susp_data["scan"]["status_category"] == "YELLOW"
    assert susp_data["scan"]["risk_level"] in ("Medium", "High")
    assert susp_data["scan"]["risk_score"] >= 25
    assert susp_data["threat"] is not None
    assert susp_data["alert"] is not None

    # 2b. TLS failure combined with VirusTotal detection also contributes +25 after aggregation
    monkeypatch.setattr(
        "backend.security.threat_detector._check_virustotal_url",
        lambda url: {"configured": True, "checked": True, "malicious_votes": 1, "suspicious_votes": 0, "harmless_votes": 60},
    )
    vt_tls_res = client.post("/api/scanner/scan", headers=headers, json={"url": "https://flagged-vt-site.example"})
    assert vt_tls_res.status_code == 200
    vt_tls_data = vt_tls_res.get_json()
    assert vt_tls_data["scan"]["status_category"] == "YELLOW"
    assert vt_tls_data["scan"]["risk_score"] == 60  # 35 (VT) + 25 (TLS failure)
    assert vt_tls_data["alert"] is not None

    # 3. Domain Intel lookup on example.com with SSLCertVerificationError must stay Safe
    class FakeResolver:
        lifetime = 3.0
        timeout = 2.0

        def resolve(self, domain, rtype):
            if rtype == "A":
                return ["93.184.216.34"]
            raise Exception("No records")

    class FailingSocket:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class FailingCtx:
        def wrap_socket(self, sock, server_hostname=None):
            raise ssl.SSLCertVerificationError("unable to get local issuer certificate")

    monkeypatch.setattr("backend.security.threat_intel.dns.resolver.Resolver", lambda: FakeResolver())
    monkeypatch.setattr("backend.security.threat_intel.socket.create_connection", lambda *a, **kw: FailingSocket())
    monkeypatch.setattr("backend.security.threat_intel.ssl.create_default_context", lambda *a, **kw: FailingCtx())

    intel_res = client.post("/api/intelligence/lookup", headers=headers, json={"query": "example.com"})
    assert intel_res.status_code == 200
    intel_data = intel_res.get_json()
    assert intel_data["check"]["risk_classification"] == "Safe"
    assert intel_data["check"]["local_analysis"]["tls_valid"] is False
    assert intel_data["alert"] is None


def test_duplicate_alert_prevention_for_same_url_and_reason(client, monkeypatch):
    token, _ = register_and_login(client)
    headers = {"Authorization": f"Bearer {token}"}
    target_url = "https://phish-verify-login.com"

    # 1. First scan creates an alert
    first = client.post("/api/scanner/scan", headers=headers, json={"url": target_url})
    assert first.status_code == 200
    first_data = first.get_json()
    assert first_data["alert"] is not None
    assert first_data["alert_deduplicated"] is False
    first_alert_id = first_data["alert"]["id"]

    # 2. Second scan of identical URL and detection reason does NOT create a duplicate alert
    second = client.post("/api/scanner/scan", headers=headers, json={"url": target_url})
    assert second.status_code == 200
    second_data = second.get_json()
    assert second_data["alert"] is None
    assert second_data["alert_deduplicated"] is True

    alerts_after_second = client.get("/api/alerts", headers=headers).get_json()["alerts"]
    assert len(alerts_after_second) == 1

    # 3. Even if marked read, re-scanning within cooldown prevents duplicate alert spam
    assert client.patch(f"/api/alerts/{first_alert_id}/read", headers=headers, json={"is_read": True}).status_code == 200
    third = client.post("/api/scanner/scan", headers=headers, json={"url": target_url})
    assert third.status_code == 200
    assert third.get_json()["alert"] is None
    assert third.get_json()["alert_deduplicated"] is True

    # 4. Different URL creates a separate alert
    diff_url = client.post("/api/scanner/scan", headers=headers, json={"url": f"{target_url}/reset"})
    assert diff_url.status_code == 200
    assert diff_url.get_json()["alert"] is not None
    assert diff_url.get_json()["alert_deduplicated"] is False

    # 4b. Same URL with a different detection reason creates a separate alert
    monkeypatch.setattr(
        "backend.security.threat_detector._check_virustotal_url",
        lambda url: {"configured": True, "checked": True, "malicious_votes": 5, "suspicious_votes": 0, "harmless_votes": 60},
    )
    diff_reason = client.post("/api/scanner/scan", headers=headers, json={"url": target_url})
    assert diff_reason.status_code == 200
    assert diff_reason.get_json()["alert"] is not None
    assert diff_reason.get_json()["alert_deduplicated"] is False
    monkeypatch.undo()

    # 5. Deleting the first alert allows a fresh alert on re-scan for the original reason
    assert client.delete(f"/api/alerts/{first_alert_id}", headers=headers).status_code == 200
    rescan = client.post("/api/scanner/scan", headers=headers, json={"url": target_url})
    assert rescan.status_code == 200
    assert rescan.get_json()["alert"] is not None
    assert rescan.get_json()["alert_deduplicated"] is False

    # 6. IP/Domain Intel lookup also prevents duplicate alerts for identical target + reason
    ip_one = client.post("/api/intelligence/lookup", headers=headers, json={"query": "198.51.100.66"})
    assert ip_one.status_code == 200
    assert ip_one.get_json()["alert"] is not None
    assert ip_one.get_json()["alert_deduplicated"] is False

    ip_two = client.post("/api/intelligence/lookup", headers=headers, json={"query": "198.51.100.66"})
    assert ip_two.status_code == 200
    assert ip_two.get_json()["alert"] is None
    assert ip_two.get_json()["alert_deduplicated"] is True
