from flask import Blueprint, request, jsonify, g

from ..database import db
from ..models import SecurityAlert
from ..security.auth_utils import require_auth

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alerts_bp.route("", methods=["GET"])
@require_auth
def list_alerts():
    user = g.current_user
    severity = (request.args.get("severity") or "").strip()
    read_filter = (request.args.get("is_read") or "").strip().lower()
    search = (request.args.get("search") or "").strip()

    query = SecurityAlert.query.filter_by(user_id=user.id)
    if severity and severity in ("Low", "Medium", "High", "Critical"):
        query = query.filter(SecurityAlert.risk_level == severity)
    if read_filter == "true":
        query = query.filter(SecurityAlert.is_read.is_(True))
    elif read_filter == "false":
        query = query.filter(SecurityAlert.is_read.is_(False))
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (SecurityAlert.threat_name.ilike(like_term))
            | (SecurityAlert.related_target.ilike(like_term))
            | (SecurityAlert.threat_category.ilike(like_term))
        )

    alerts = query.order_by(SecurityAlert.detected_at.desc()).limit(200).all()
    unread_count = SecurityAlert.query.filter_by(user_id=user.id, is_read=False).count()

    return jsonify({
        "alerts": [a.to_dict() for a in alerts],
        "unread_count": unread_count,
        "total": len(alerts),
    }), 200


@alerts_bp.route("/poll", methods=["GET"])
@require_auth
def poll_alerts():
    user = g.current_user
    unread_count = SecurityAlert.query.filter_by(user_id=user.id, is_read=False).count()
    latest = (
        SecurityAlert.query.filter_by(user_id=user.id)
        .order_by(SecurityAlert.detected_at.desc())
        .limit(5)
        .all()
    )
    return jsonify({
        "unread_count": unread_count,
        "latest_alerts": [a.to_dict() for a in latest],
    }), 200


@alerts_bp.route("/<int:alert_id>/read", methods=["PATCH"])
@require_auth
def mark_alert_read(alert_id: int):
    user = g.current_user
    alert = SecurityAlert.query.filter_by(id=alert_id, user_id=user.id).first()
    if not alert:
        return jsonify({"error": "Security alert not found."}), 404

    data = request.get_json(silent=True) or {}
    alert.is_read = bool(data.get("is_read", True))
    db.session.commit()
    return jsonify({"alert": alert.to_dict()}), 200


@alerts_bp.route("/mark-all-read", methods=["POST"])
@require_auth
def mark_all_read():
    user = g.current_user
    SecurityAlert.query.filter_by(user_id=user.id, is_read=False).update({"is_read": True})
    db.session.commit()
    return jsonify({"message": "All alerts marked as read."}), 200


@alerts_bp.route("/<int:alert_id>", methods=["DELETE"])
@require_auth
def delete_alert(alert_id: int):
    user = g.current_user
    alert = SecurityAlert.query.filter_by(id=alert_id, user_id=user.id).first()
    if not alert:
        return jsonify({"error": "Security alert not found."}), 404

    db.session.delete(alert)
    db.session.commit()
    return jsonify({"message": "Alert deleted."}), 200
