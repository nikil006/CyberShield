import secrets
from datetime import datetime, timedelta, timezone
from flask import Blueprint, request, jsonify, current_app, g

from ..database import db
from ..models import User, UserSetting, PasswordResetToken, LoginActivity
from ..security.auth_utils import (
    hash_password,
    verify_password,
    validate_email,
    validate_password,
    generate_jwt_token,
    hash_reset_token,
    get_client_ip,
    require_auth,
    rate_limiter,
)
from ..security.login_monitor import record_login_attempt

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    email_raw = data.get("email") or ""
    password = data.get("password") or ""

    if not full_name or len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400

    email_ok, email_result = validate_email(email_raw)
    if not email_ok:
        return jsonify({"error": email_result}), 400

    pw_ok, pw_err = validate_password(password)
    if not pw_ok:
        return jsonify({"error": pw_err}), 400

    existing = User.query.filter_by(email=email_result).first()
    if existing:
        return jsonify({"error": "An account with this email address already exists."}), 409

    user = User(
        full_name=full_name,
        email=email_result,
        password_hash=hash_password(password),
        role="Security Analyst",
        last_login_at=datetime.now(timezone.utc),
    )
    db.session.add(user)
    db.session.flush()

    settings = UserSetting(
        user_id=user.id,
        failed_login_threshold=current_app.config.get("DEFAULT_FAILED_LOGIN_THRESHOLD", 3),
    )
    db.session.add(settings)
    db.session.commit()

    # Record initial registration login activity cleanly
    record_login_attempt(
        email_attempted=user.email,
        ip_address=get_client_ip(),
        user_agent=request.headers.get("User-Agent", ""),
        status="SUCCESS",
        user=user,
    )

    token = generate_jwt_token(user)
    return jsonify({
        "message": "Registration successful.",
        "token": token,
        "user": user.to_dict(),
        "settings": settings.to_dict(),
    }), 201


@auth_bp.route("/login", methods=["POST"])
def login():
    ip_address = get_client_ip()
    max_attempts = current_app.config.get("LOGIN_RATE_LIMIT_MAX", 10)
    window_sec = current_app.config.get("LOGIN_RATE_LIMIT_WINDOW_SEC", 300)

    allowed, retry_after = rate_limiter.is_allowed(f"login:{ip_address}", max_attempts, window_sec)
    if not allowed:
        return jsonify({
            "error": f"Too many login attempts. Please wait {retry_after} seconds before trying again.",
            "retry_after": retry_after,
        }), 429

    data = request.get_json(silent=True) or {}
    email_raw = data.get("email") or ""
    password = data.get("password") or ""

    email_ok, email_result = validate_email(email_raw)
    if not email_ok:
        return jsonify({"error": email_result}), 400

    if not password:
        return jsonify({"error": "Password is required."}), 400

    user = User.query.filter_by(email=email_result).first()
    user_agent = request.headers.get("User-Agent", "")

    if not user or not verify_password(user.password_hash, password):
        record_login_attempt(
            email_attempted=email_result,
            ip_address=ip_address,
            user_agent=user_agent,
            status="FAILED",
            user=user,
            failure_reason="Invalid credentials" if user else "Unknown account",
        )
        return jsonify({"error": "Invalid email address or password."}), 401

    if not user.is_active:
        return jsonify({"error": "This account has been deactivated."}), 403

    user.last_login_at = datetime.now(timezone.utc)
    db.session.commit()

    monitor_result = record_login_attempt(
        email_attempted=user.email,
        ip_address=ip_address,
        user_agent=user_agent,
        status="SUCCESS",
        user=user,
    )

    settings = UserSetting.query.filter_by(user_id=user.id).first()
    if not settings:
        settings = UserSetting(user_id=user.id)
        db.session.add(settings)
        db.session.commit()

    token = generate_jwt_token(user)
    return jsonify({
        "message": "Login successful.",
        "token": token,
        "user": user.to_dict(),
        "settings": settings.to_dict(),
        "security_notice": (
            "New or unusual session detected. A security alert has been logged."
            if monitor_result.get("alerts_created", 0) > 0
            else None
        ),
    }), 200


@auth_bp.route("/logout", methods=["POST"])
@require_auth
def logout():
    # Stateless JWT logout acknowledgement; frontend clears stored token.
    return jsonify({"message": "Logged out successfully."}), 200


@auth_bp.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    email_ok, email_result = validate_email(data.get("email") or "")
    if not email_ok:
        return jsonify({"error": email_result}), 400

    user = User.query.filter_by(email=email_result).first()
    response_payload = {
        "message": "If an account exists for that email, a password reset verification code has been generated."
    }

    if user:
        # Invalidate previous unused tokens
        PasswordResetToken.query.filter_by(user_id=user.id, used=False).update({"used": True})
        raw_code = f"{secrets.randbelow(900000) + 100000}"
        reset_entry = PasswordResetToken(
            user_id=user.id,
            token_hash=hash_reset_token(raw_code),
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=current_app.config.get("PASSWORD_RESET_EXPIRY_MINUTES", 15)),
        )
        db.session.add(reset_entry)
        db.session.commit()

        # In local development / testing without an email provider, expose the verification code cleanly
        if current_app.config.get("TESTING") or current_app.config.get("ENV") == "development" or not current_app.config.get("MAIL_SERVER"):
            response_payload["dev_reset_code"] = raw_code
            response_payload["expires_in_minutes"] = 15

    return jsonify(response_payload), 200


@auth_bp.route("/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}
    email_ok, email_result = validate_email(data.get("email") or "")
    if not email_ok:
        return jsonify({"error": email_result}), 400

    reset_code = (data.get("reset_code") or "").strip()
    new_password = data.get("new_password") or ""
    if not reset_code:
        return jsonify({"error": "Verification code is required."}), 400

    pw_ok, pw_err = validate_password(new_password)
    if not pw_ok:
        return jsonify({"error": pw_err}), 400

    user = User.query.filter_by(email=email_result).first()
    if not user:
        return jsonify({"error": "Invalid verification code or email address."}), 400

    now = datetime.now(timezone.utc)
    token_row = (
        PasswordResetToken.query.filter_by(
            user_id=user.id,
            token_hash=hash_reset_token(reset_code),
            used=False,
        )
        .order_by(PasswordResetToken.created_at.desc())
        .first()
    )

    if not token_row:
        return jsonify({"error": "Invalid or already used verification code."}), 400

    expires_at = token_row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at < now:
        return jsonify({"error": "Verification code has expired. Please request a new one."}), 400

    user.password_hash = hash_password(new_password)
    token_row.used = True
    db.session.commit()

    return jsonify({"message": "Password has been reset successfully. You may now sign in."}), 200


@auth_bp.route("/me", methods=["GET"])
@require_auth
def get_me():
    user = g.current_user
    settings = UserSetting.query.filter_by(user_id=user.id).first()
    recent_logins = (
        LoginActivity.query.filter_by(user_id=user.id)
        .order_by(LoginActivity.created_at.desc())
        .limit(10)
        .all()
    )
    return jsonify({
        "user": user.to_dict(),
        "settings": settings.to_dict() if settings else None,
        "recent_logins": [item.to_dict() for item in recent_logins],
    }), 200


@auth_bp.route("/profile", methods=["PUT"])
@require_auth
def update_profile():
    user = g.current_user
    data = request.get_json(silent=True) or {}
    full_name = (data.get("full_name") or "").strip()
    role = (data.get("role") or user.role).strip()

    if not full_name or len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400

    if len(role) > 50:
        return jsonify({"error": "Role must be 50 characters or fewer."}), 400

    user.full_name = full_name
    user.role = role or "Security Analyst"
    db.session.commit()

    return jsonify({"message": "Profile updated successfully.", "user": user.to_dict()}), 200


@auth_bp.route("/change-password", methods=["PUT"])
@require_auth
def change_password():
    user = g.current_user
    data = request.get_json(silent=True) or {}
    current_password = data.get("current_password") or ""
    new_password = data.get("new_password") or ""

    if not current_password:
        return jsonify({"error": "Current password is required."}), 400
    if not verify_password(user.password_hash, current_password):
        return jsonify({"error": "Current password is incorrect."}), 400

    pw_ok, pw_err = validate_password(new_password)
    if not pw_ok:
        return jsonify({"error": pw_err}), 400

    if verify_password(user.password_hash, new_password):
        return jsonify({"error": "New password must differ from your current password."}), 400

    user.password_hash = hash_password(new_password)
    db.session.commit()
    return jsonify({"message": "Password changed successfully."}), 200
