import json
from datetime import datetime, timezone
from .database import db


def utc_now():
    return datetime.now(timezone.utc)


def iso_utc(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), nullable=False, default="Security Analyst")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)
    last_login_at = db.Column(db.DateTime(timezone=True), nullable=True)

    url_scans = db.relationship("URLScan", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    threats = db.relationship("Threat", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    alerts = db.relationship("SecurityAlert", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    login_activities = db.relationship("LoginActivity", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    ip_checks = db.relationship("IPReputationCheck", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    settings = db.relationship("UserSetting", backref="user", uselist=False, cascade="all, delete-orphan")
    reset_tokens = db.relationship("PasswordResetToken", backref="user", lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "role": self.role,
            "is_active": self.is_active,
            "created_at": iso_utc(self.created_at),
            "updated_at": iso_utc(self.updated_at),
            "last_login_at": iso_utc(self.last_login_at),
        }


class URLScan(db.Model):
    __tablename__ = "url_scans"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    url = db.Column(db.String(2048), nullable=False)
    normalized_url = db.Column(db.String(2048), nullable=False)
    domain = db.Column(db.String(255), nullable=False, index=True)
    status_category = db.Column(db.String(20), nullable=False, index=True)  # GREEN, YELLOW, RED, GRAY
    risk_level = db.Column(db.String(30), nullable=False)  # Safe, Low, Medium, High, Critical, Unverified
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    summary = db.Column(db.String(500), nullable=False)
    detection_reasons = db.Column(db.Text, nullable=False, default="[]")
    technical_details = db.Column(db.Text, nullable=False, default="{}")
    scan_duration_ms = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "url": self.url,
            "normalized_url": self.normalized_url,
            "domain": self.domain,
            "status_category": self.status_category,
            "risk_level": self.risk_level,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "detection_reasons": json.loads(self.detection_reasons or "[]"),
            "technical_details": json.loads(self.technical_details or "{}"),
            "scan_duration_ms": self.scan_duration_ms,
            "created_at": iso_utc(self.created_at),
        }


class Threat(db.Model):
    __tablename__ = "threats"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_code = db.Column(db.String(40), unique=True, nullable=False, index=True)
    threat_type = db.Column(db.String(100), nullable=False, index=True)
    target = db.Column(db.String(500), nullable=False, index=True)
    risk_level = db.Column(db.String(30), nullable=False, index=True)  # Low, Medium, High, Critical
    status = db.Column(db.String(30), nullable=False, default="Active", index=True)  # Active, Investigating, Resolved
    source = db.Column(db.String(60), nullable=False)  # URL Scanner, Login Monitor, Threat Intelligence, Browser Extension
    details = db.Column(db.Text, nullable=False, default="")
    detected_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    alerts = db.relationship("SecurityAlert", backref="threat", lazy="dynamic", cascade="all, delete-orphan")

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "threat_code": self.threat_code,
            "threat_type": self.threat_type,
            "target": self.target,
            "risk_level": self.risk_level,
            "status": self.status,
            "source": self.source,
            "details": self.details,
            "detected_at": iso_utc(self.detected_at),
            "updated_at": iso_utc(self.updated_at),
        }


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    threat_id = db.Column(db.Integer, db.ForeignKey("threats.id", ondelete="SET NULL"), nullable=True, index=True)
    threat_name = db.Column(db.String(160), nullable=False)
    threat_category = db.Column(db.String(80), nullable=False, index=True)
    risk_level = db.Column(db.String(30), nullable=False, index=True)  # Low, Medium, High, Critical
    related_target = db.Column(db.String(500), nullable=False)
    detection_reason = db.Column(db.Text, nullable=False)
    recommended_action = db.Column(db.Text, nullable=False)
    is_read = db.Column(db.Boolean, nullable=False, default=False, index=True)
    detected_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "threat_id": self.threat_id,
            "threat_name": self.threat_name,
            "threat_category": self.threat_category,
            "risk_level": self.risk_level,
            "related_target": self.related_target,
            "detection_reason": self.detection_reason,
            "recommended_action": self.recommended_action,
            "is_read": self.is_read,
            "detected_at": iso_utc(self.detected_at),
        }


class LoginActivity(db.Model):
    __tablename__ = "login_activities"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    email_attempted = db.Column(db.String(255), nullable=False, index=True)
    ip_address = db.Column(db.String(64), nullable=False)
    user_agent = db.Column(db.String(512), nullable=False, default="")
    status = db.Column(db.String(20), nullable=False, index=True)  # SUCCESS, FAILED
    failure_reason = db.Column(db.String(255), nullable=True)
    is_suspicious = db.Column(db.Boolean, nullable=False, default=False, index=True)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "email_attempted": self.email_attempted,
            "ip_address": self.ip_address,
            "user_agent": self.user_agent,
            "status": self.status,
            "failure_reason": self.failure_reason,
            "is_suspicious": self.is_suspicious,
            "created_at": iso_utc(self.created_at),
        }


class IPReputationCheck(db.Model):
    __tablename__ = "ip_reputation_checks"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    query_value = db.Column(db.String(255), nullable=False, index=True)
    query_type = db.Column(db.String(20), nullable=False)  # IP, DOMAIN
    risk_classification = db.Column(db.String(40), nullable=False)  # Safe, Suspicious, Malicious, Unverified
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    local_analysis = db.Column(db.Text, nullable=False, default="{}")
    external_intel = db.Column(db.Text, nullable=False, default="{}")
    external_sources_configured = db.Column(db.Text, nullable=False, default="{}")
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "query_value": self.query_value,
            "query_type": self.query_type,
            "risk_classification": self.risk_classification,
            "risk_score": self.risk_score,
            "local_analysis": json.loads(self.local_analysis or "{}"),
            "external_intel": json.loads(self.external_intel or "{}"),
            "external_sources_configured": json.loads(self.external_sources_configured or "{}"),
            "created_at": iso_utc(self.created_at),
        }


class UserSetting(db.Model):
    __tablename__ = "user_settings"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    email_alerts = db.Column(db.Boolean, nullable=False, default=True)
    browser_notifications = db.Column(db.Boolean, nullable=False, default=False)
    auto_poll_interval_sec = db.Column(db.Integer, nullable=False, default=15)
    failed_login_threshold = db.Column(db.Integer, nullable=False, default=3)
    monitor_new_sessions = db.Column(db.Boolean, nullable=False, default=True)
    extension_enabled = db.Column(db.Boolean, nullable=False, default=False)
    extension_api_token = db.Column(db.String(128), nullable=True)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "email_alerts": self.email_alerts,
            "browser_notifications": self.browser_notifications,
            "auto_poll_interval_sec": self.auto_poll_interval_sec,
            "failed_login_threshold": self.failed_login_threshold,
            "monitor_new_sessions": self.monitor_new_sessions,
            "extension_enabled": self.extension_enabled,
            "extension_api_token": self.extension_api_token,
            "updated_at": iso_utc(self.updated_at),
        }


class PasswordResetToken(db.Model):
    __tablename__ = "password_reset_tokens"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = db.Column(db.String(255), nullable=False, index=True)
    expires_at = db.Column(db.DateTime(timezone=True), nullable=False)
    used = db.Column(db.Boolean, nullable=False, default=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utc_now)
