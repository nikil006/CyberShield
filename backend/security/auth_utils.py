import re
import time
import secrets
import hashlib
from collections import defaultdict
from threading import Lock
from functools import wraps
from datetime import datetime, timezone

import jwt
from flask import request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash

from ..database import db
from ..models import User, UserSetting


EMAIL_REGEX = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")


def hash_password(password: str) -> str:
    return generate_password_hash(password, method="pbkdf2:sha256", salt_length=16)


def verify_password(password_hash: str, password: str) -> bool:
    if not password_hash or not password:
        return False
    return check_password_hash(password_hash, password)


def validate_email(email: str) -> tuple[bool, str]:
    if not email or not isinstance(email, str):
        return False, "Email address is required."
    cleaned = email.strip().lower()
    if len(cleaned) > 255:
        return False, "Email address is too long."
    if not EMAIL_REGEX.match(cleaned):
        return False, "Please enter a valid email address."
    return True, cleaned


def validate_password(password: str) -> tuple[bool, str]:
    if not password or not isinstance(password, str):
        return False, "Password is required."
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if len(password) > 128:
        return False, "Password must be at most 128 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    return True, ""


def generate_jwt_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "iat": int(now.timestamp()),
        "exp": int((now + current_app.config["JWT_EXPIRY_DELTA"]).timestamp()),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def decode_jwt_token(token: str) -> dict | None:
    try:
        return jwt.decode(
            token,
            current_app.config["JWT_SECRET_KEY"],
            algorithms=["HS256"],
        )
    except jwt.PyJWTError:
        return None


def generate_extension_token() -> str:
    return f"cs_ext_{secrets.token_urlsafe(32)}"


def hash_reset_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    if forwarded:
        return forwarded[:64]
    return (request.remote_addr or "127.0.0.1")[:64]


def require_auth(fn):
    """Protect routes with Bearer JWT authentication."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Authentication required.", "code": "AUTH_REQUIRED"}), 401

        token = auth_header[len("Bearer "):].strip()
        if not token:
            return jsonify({"error": "Authentication token is missing.", "code": "AUTH_MISSING"}), 401

        payload = decode_jwt_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired session token. Please log in again.", "code": "AUTH_INVALID"}), 401

        try:
            user_id = int(payload["sub"])
        except (KeyError, ValueError, TypeError):
            return jsonify({"error": "Invalid authentication token payload.", "code": "AUTH_INVALID"}), 401

        user = db.session.get(User, user_id)
        if not user or not user.is_active:
            return jsonify({"error": "User account not found or inactive.", "code": "USER_INACTIVE"}), 401

        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def require_auth_or_extension(fn):
    """Allow authenticated web users (JWT) OR opted-in browser extension token."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        ext_token = request.headers.get("X-Extension-Token", "").strip()
        if ext_token:
            setting = UserSetting.query.filter_by(extension_api_token=ext_token, extension_enabled=True).first()
            if not setting or not setting.user or not setting.user.is_active:
                return jsonify({"error": "Invalid or disabled browser extension token.", "code": "EXT_AUTH_INVALID"}), 401
            g.current_user = setting.user
            g.auth_source = "Browser Extension"
            return fn(*args, **kwargs)

        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Authentication required.", "code": "AUTH_REQUIRED"}), 401

        token = auth_header[len("Bearer "):].strip()
        payload = decode_jwt_token(token)
        if not payload:
            return jsonify({"error": "Invalid or expired session token.", "code": "AUTH_INVALID"}), 401

        try:
            user_id = int(payload["sub"])
        except (KeyError, ValueError, TypeError):
            return jsonify({"error": "Invalid authentication token.", "code": "AUTH_INVALID"}), 401

        user = db.session.get(User, user_id)
        if not user or not user.is_active:
            return jsonify({"error": "User account not found or inactive.", "code": "USER_INACTIVE"}), 401

        g.current_user = user
        g.auth_source = "URL Scanner"
        return fn(*args, **kwargs)

    return wrapper


class SlidingWindowRateLimiter:
    """In-memory sliding window rate limiter for login and API protection."""

    def __init__(self):
        self._hits = defaultdict(list)
        self._lock = Lock()

    def is_allowed(self, key: str, max_requests: int, window_sec: int) -> tuple[bool, int]:
        now = time.time()
        cutoff = now - window_sec
        with self._lock:
            timestamps = [ts for ts in self._hits[key] if ts > cutoff]
            if len(timestamps) >= max_requests:
                self._hits[key] = timestamps
                retry_after = max(1, int(timestamps[0] + window_sec - now))
                return False, retry_after
            timestamps.append(now)
            self._hits[key] = timestamps
            return True, 0

    def reset(self):
        with self._lock:
            self._hits.clear()


rate_limiter = SlidingWindowRateLimiter()
