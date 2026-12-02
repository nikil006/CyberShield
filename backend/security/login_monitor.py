import uuid
from datetime import datetime, timedelta, timezone
from flask import current_app
from ..database import db
from ..models import LoginActivity, SecurityAlert, Threat, UserSetting


def _generate_threat_code() -> str:
    return f"THR-{uuid.uuid4().hex[:8].upper()}"


def record_login_attempt(
    email_attempted: str,
    ip_address: str,
    user_agent: str,
    status: str,
    user=None,
    failure_reason: str | None = None,
) -> dict:
    """
    Record an authentication attempt inside CyberShield and evaluate
    repeated failed attempts or unusual session patterns.
    Generates Threat and SecurityAlert rows when thresholds are met.
    """
    now = datetime.now(timezone.utc)
    window_start = now - timedelta(minutes=15)

    threshold = current_app.config.get("DEFAULT_FAILED_LOGIN_THRESHOLD", 3)
    monitor_new_sessions = True
    if user is not None:
        settings = UserSetting.query.filter_by(user_id=user.id).first()
        if settings:
            threshold = max(2, int(settings.failed_login_threshold or threshold))
            monitor_new_sessions = bool(settings.monitor_new_sessions)

    is_suspicious = False
    generated_alerts = []

    activity = LoginActivity(
        user_id=user.id if user else None,
        email_attempted=email_attempted,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:512],
        status=status,
        failure_reason=failure_reason,
        is_suspicious=False,
        created_at=now,
    )
    db.session.add(activity)
    db.session.flush()

    if status == "FAILED":
        # Count recent failed attempts for this email or from this IP
        recent_email_failures = LoginActivity.query.filter(
            LoginActivity.email_attempted == email_attempted,
            LoginActivity.status == "FAILED",
            LoginActivity.created_at >= window_start,
        ).count()

        recent_ip_failures = LoginActivity.query.filter(
            LoginActivity.ip_address == ip_address,
            LoginActivity.status == "FAILED",
            LoginActivity.created_at >= window_start,
        ).count()

        if recent_email_failures >= threshold or recent_ip_failures >= threshold:
            is_suspicious = True
            activity.is_suspicious = True

            if user is not None:
                count_val = max(recent_email_failures, recent_ip_failures)
                risk_level = "Critical" if count_val >= threshold + 2 else "High"
                threat = Threat(
                    user_id=user.id,
                    threat_code=_generate_threat_code(),
                    threat_type="Brute-Force / Repeated Failed Login",
                    target=f"{email_attempted} ({ip_address})",
                    risk_level=risk_level,
                    status="Active",
                    source="Login Monitor",
                    details=(
                        f"Detected {count_val} failed CyberShield login attempts within 15 minutes "
                        f"from IP {ip_address}."
                    ),
                )
                db.session.add(threat)
                db.session.flush()

                alert = SecurityAlert(
                    user_id=user.id,
                    threat_id=threat.id,
                    threat_name="Repeated Failed Login Attempts",
                    threat_category="Authentication Anomaly",
                    risk_level=risk_level,
                    related_target=f"{email_attempted} @ {ip_address}",
                    detection_reason=(
                        f"{count_val} failed login attempts reached the configured threshold ({threshold}) "
                        f"in the last 15 minutes."
                    ),
                    recommended_action=(
                        "Verify whether you initiated these login attempts. If not, change your CyberShield "
                        "password immediately and review recent login activity."
                    ),
                )
                db.session.add(alert)
                generated_alerts.append(alert)

    elif status == "SUCCESS" and user is not None:
        # Check for recent failed attempts immediately prior to a successful login
        prior_failures = LoginActivity.query.filter(
            LoginActivity.user_id == user.id,
            LoginActivity.status == "FAILED",
            LoginActivity.created_at >= window_start,
        ).count()

        if prior_failures >= 2:
            is_suspicious = True
            activity.is_suspicious = True
            alert = SecurityAlert(
                user_id=user.id,
                threat_name="Successful Login After Multiple Failures",
                threat_category="Authentication Anomaly",
                risk_level="Medium",
                related_target=f"{email_attempted} @ {ip_address}",
                detection_reason=(
                    f"Account logged in successfully from {ip_address} after {prior_failures} recent failed attempts."
                ),
                recommended_action="Confirm this login was authorized and consider updating your password.",
            )
            db.session.add(alert)
            generated_alerts.append(alert)

        # Check for new IP or new device/user-agent session if user already has prior successful logins
        if monitor_new_sessions:
            prior_successes = LoginActivity.query.filter(
                LoginActivity.user_id == user.id,
                LoginActivity.status == "SUCCESS",
                LoginActivity.id != activity.id,
            ).all()

            if prior_successes:
                known_ips = {row.ip_address for row in prior_successes}
                known_agents = {row.user_agent for row in prior_successes if row.user_agent}
                is_new_ip = ip_address not in known_ips
                is_new_agent = bool(user_agent) and bool(known_agents) and user_agent[:512] not in known_agents

                if is_new_ip or is_new_agent:
                    is_suspicious = True
                    activity.is_suspicious = True
                    reason_parts = []
                    if is_new_ip:
                        reason_parts.append(f"unrecognized IP address ({ip_address})")
                    if is_new_agent:
                        reason_parts.append("new browser/device user-agent")

                    alert = SecurityAlert(
                        user_id=user.id,
                        threat_name="New CyberShield Session Detected",
                        threat_category="Session Security",
                        risk_level="Low" if not is_new_ip else "Medium",
                        related_target=f"{email_attempted} @ {ip_address}",
                        detection_reason=f"Successful sign-in from {' and '.join(reason_parts)}.",
                        recommended_action="If this sign-in was not from your own device, rotate your password immediately.",
                    )
                    db.session.add(alert)
                    generated_alerts.append(alert)

    db.session.commit()
    return {
        "activity_id": activity.id,
        "is_suspicious": is_suspicious,
        "alerts_created": len(generated_alerts),
    }
