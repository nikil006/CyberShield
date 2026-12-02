import uuid
from datetime import datetime, timedelta, timezone
from sqlalchemy import or_

from ..database import db
from ..models import SecurityAlert, Threat


def get_or_create_active_threat(
    user_id: int,
    threat_type: str,
    target: str,
    risk_level: str,
    source: str,
    details: str,
) -> tuple[Threat, bool]:
    """Return an existing active Threat for the same target/type/details, or create one."""
    existing = (
        Threat.query.filter_by(
            user_id=user_id,
            threat_type=threat_type,
            target=target,
            status="Active",
            details=details,
        )
        .order_by(Threat.detected_at.desc())
        .first()
    )
    if existing:
        return existing, False

    threat = Threat(
        user_id=user_id,
        threat_code=f"THR-{uuid.uuid4().hex[:8].upper()}",
        threat_type=threat_type,
        target=target,
        risk_level=risk_level,
        status="Active",
        source=source,
        details=details,
    )
    db.session.add(threat)
    db.session.flush()
    return threat, True


def create_alert_if_not_duplicate(
    user_id: int,
    threat_id: int | None,
    threat_name: str,
    threat_category: str,
    risk_level: str,
    related_target: str,
    detection_reason: str,
    recommended_action: str,
    dedup_hours: int = 24,
) -> tuple[SecurityAlert | None, bool]:
    """
    Create a SecurityAlert unless an identical alert for the same user, target,
    and detection_reason is already unread or was created within `dedup_hours`.
    Returns (created_alert_or_none, was_deduplicated).
    """
    cutoff = datetime.now(timezone.utc) - timedelta(hours=dedup_hours)
    existing = (
        SecurityAlert.query.filter(
            SecurityAlert.user_id == user_id,
            SecurityAlert.related_target == related_target,
            SecurityAlert.detection_reason == detection_reason,
            or_(
                SecurityAlert.is_read.is_(False),
                SecurityAlert.detected_at >= cutoff,
            ),
        )
        .order_by(SecurityAlert.detected_at.desc())
        .first()
    )
    if existing:
        return None, True

    alert = SecurityAlert(
        user_id=user_id,
        threat_id=threat_id,
        threat_name=threat_name,
        threat_category=threat_category,
        risk_level=risk_level,
        related_target=related_target,
        detection_reason=detection_reason,
        recommended_action=recommended_action,
    )
    db.session.add(alert)
    db.session.flush()
    return alert, False
