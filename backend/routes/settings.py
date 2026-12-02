from flask import Blueprint, request, jsonify, g

from ..database import db
from ..models import UserSetting, LoginActivity
from ..security.auth_utils import require_auth, generate_extension_token

settings_bp = Blueprint("settings", __name__, url_prefix="/api/settings")


def _get_or_create_settings(user_id: int) -> UserSetting:
    settings = UserSetting.query.filter_by(user_id=user_id).first()
    if not settings:
        settings = UserSetting(user_id=user_id)
        db.session.add(settings)
        db.session.commit()
    return settings


@settings_bp.route("", methods=["GET"])
@require_auth
def get_settings():
    user = g.current_user
    settings = _get_or_create_settings(user.id)
    return jsonify({
        "user": user.to_dict(),
        "settings": settings.to_dict(),
    }), 200


@settings_bp.route("", methods=["PUT"])
@require_auth
def update_settings():
    user = g.current_user
    settings = _get_or_create_settings(user.id)
    data = request.get_json(silent=True) or {}

    if "email_alerts" in data:
        settings.email_alerts = bool(data["email_alerts"])
    if "browser_notifications" in data:
        settings.browser_notifications = bool(data["browser_notifications"])
    if "monitor_new_sessions" in data:
        settings.monitor_new_sessions = bool(data["monitor_new_sessions"])
    if "extension_enabled" in data:
        settings.extension_enabled = bool(data["extension_enabled"])
        if settings.extension_enabled and not settings.extension_api_token:
            settings.extension_api_token = generate_extension_token()

    if "auto_poll_interval_sec" in data:
        try:
            interval = int(data["auto_poll_interval_sec"])
        except (ValueError, TypeError):
            return jsonify({"error": "Polling interval must be an integer."}), 400
        if interval < 5 or interval > 300:
            return jsonify({"error": "Polling interval must be between 5 and 300 seconds."}), 400
        settings.auto_poll_interval_sec = interval

    if "failed_login_threshold" in data:
        try:
            threshold = int(data["failed_login_threshold"])
        except (ValueError, TypeError):
            return jsonify({"error": "Failed login threshold must be an integer."}), 400
        if threshold < 2 or threshold > 20:
            return jsonify({"error": "Failed login threshold must be between 2 and 20 attempts."}), 400
        settings.failed_login_threshold = threshold

    db.session.commit()
    return jsonify({
        "message": "Settings saved successfully.",
        "settings": settings.to_dict(),
    }), 200


@settings_bp.route("/extension-token", methods=["POST"])
@require_auth
def regenerate_extension_token():
    user = g.current_user
    settings = _get_or_create_settings(user.id)
    settings.extension_api_token = generate_extension_token()
    settings.extension_enabled = True
    db.session.commit()
    return jsonify({
        "message": "Browser extension API token generated.",
        "settings": settings.to_dict(),
    }), 200


@settings_bp.route("/login-activities", methods=["GET"])
@require_auth
def get_login_activities():
    user = g.current_user
    limit = min(100, max(1, request.args.get("limit", default=30, type=int)))
    rows = (
        LoginActivity.query.filter_by(user_id=user.id)
        .order_by(LoginActivity.created_at.desc())
        .limit(limit)
        .all()
    )
    return jsonify({"activities": [r.to_dict() for r in rows]}), 200
