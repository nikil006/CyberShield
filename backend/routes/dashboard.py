from datetime import datetime, timedelta, timezone
from collections import Counter, defaultdict
from flask import Blueprint, request, jsonify, current_app, g

from ..models import URLScan, Threat, SecurityAlert, LoginActivity, IPReputationCheck, UserSetting
from ..security.auth_utils import require_auth

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")


def _parse_date_range(range_param: str, start_str: str | None, end_str: str | None):
    now = datetime.now(timezone.utc)
    if start_str or end_str:
        try:
            start_dt = (
                datetime.fromisoformat(start_str).replace(tzinfo=timezone.utc)
                if start_str
                else now - timedelta(days=30)
            )
            end_dt = (
                datetime.fromisoformat(end_str).replace(hour=23, minute=59, second=59, tzinfo=timezone.utc)
                if end_str
                else now
            )
            return start_dt, end_dt
        except ValueError:
            pass

    if range_param == "7d":
        return now - timedelta(days=7), now
    if range_param == "30d":
        return now - timedelta(days=30), now
    if range_param == "90d":
        return now - timedelta(days=90), now
    if range_param == "all":
        return None, now
    return now - timedelta(days=7), now


@dashboard_bp.route("", methods=["GET"])
@require_auth
def get_dashboard():
    user = g.current_user
    range_param = request.args.get("range", "7d")
    start_str = request.args.get("start_date")
    end_str = request.args.get("end_date")
    start_dt, end_dt = _parse_date_range(range_param, start_str, end_str)

    scans_q = URLScan.query.filter(URLScan.user_id == user.id)
    threats_q = Threat.query.filter(Threat.user_id == user.id)
    alerts_q = SecurityAlert.query.filter(SecurityAlert.user_id == user.id)
    logins_q = LoginActivity.query.filter(LoginActivity.user_id == user.id)
    ip_q = IPReputationCheck.query.filter(IPReputationCheck.user_id == user.id)

    if start_dt:
        scans_q = scans_q.filter(URLScan.created_at >= start_dt, URLScan.created_at <= end_dt)
        threats_q = threats_q.filter(Threat.detected_at >= start_dt, Threat.detected_at <= end_dt)
        alerts_q = alerts_q.filter(SecurityAlert.detected_at >= start_dt, SecurityAlert.detected_at <= end_dt)
        logins_q = logins_q.filter(LoginActivity.created_at >= start_dt, LoginActivity.created_at <= end_dt)
        ip_q = ip_q.filter(IPReputationCheck.created_at >= start_dt, IPReputationCheck.created_at <= end_dt)

    scans = scans_q.all()
    threats = threats_q.all()
    alerts = alerts_q.all()
    logins = logins_q.order_by(LoginActivity.created_at.desc()).limit(10).all()
    ip_checks = ip_q.order_by(IPReputationCheck.created_at.desc()).limit(10).all()

    safe_websites = sum(1 for s in scans if s.status_category == "GREEN")
    suspicious_websites = sum(1 for s in scans if s.status_category in ("YELLOW", "RED"))
    unverified_websites = sum(1 for s in scans if s.status_category == "GRAY")
    critical_alerts = sum(1 for a in alerts if a.risk_level in ("Critical", "High"))
    unread_alerts = SecurityAlert.query.filter_by(user_id=user.id, is_read=False).count()

    # Threat distribution by threat_type
    type_counts = Counter(t.threat_type for t in threats)
    threat_distribution = [
        {"name": name, "value": count}
        for name, count in type_counts.most_common(6)
    ]

    # Weekly Threat Activity (last 7 days anchored to end_dt)
    day_buckets = defaultdict(lambda: {"threats": 0, "safe_scans": 0, "suspicious_scans": 0})
    anchor = end_dt.date()
    ordered_days = [(anchor - timedelta(days=offset)) for offset in range(6, -1, -1)]
    for d in ordered_days:
        _ = day_buckets[d.isoformat()]

    for t in threats:
        d_key = t.detected_at.date().isoformat()
        if d_key in day_buckets:
            day_buckets[d_key]["threats"] += 1

    for s in scans:
        d_key = s.created_at.date().isoformat()
        if d_key in day_buckets:
            if s.status_category == "GREEN":
                day_buckets[d_key]["safe_scans"] += 1
            elif s.status_category in ("YELLOW", "RED"):
                day_buckets[d_key]["suspicious_scans"] += 1

    weekly_activity = [
        {
            "date": d.isoformat(),
            "label": d.strftime("%a %d"),
            "threats": day_buckets[d.isoformat()]["threats"],
            "safe_scans": day_buckets[d.isoformat()]["safe_scans"],
            "suspicious_scans": day_buckets[d.isoformat()]["suspicious_scans"],
        }
        for d in ordered_days
    ]

    # Recent Security Activities (unified feed from real DB tables)
    activities = []
    for s in sorted(scans, key=lambda x: x.created_at, reverse=True)[:6]:
        activities.append({
            "id": f"scan-{s.id}",
            "type": "URL Scan",
            "title": f"Scanned {s.domain}",
            "status": s.status_category,
            "risk_level": s.risk_level,
            "timestamp": s.created_at.isoformat(),
        })
    for l in logins[:5]:
        activities.append({
            "id": f"login-{l.id}",
            "type": "Login Monitor",
            "title": f"{l.status} login for {l.email_attempted} ({l.ip_address})",
            "status": "WARNING" if l.is_suspicious or l.status == "FAILED" else "OK",
            "risk_level": "High" if l.is_suspicious else "Low",
            "timestamp": l.created_at.isoformat(),
        })
    for ip_row in ip_checks[:4]:
        activities.append({
            "id": f"intel-{ip_row.id}",
            "type": "Threat Intel",
            "title": f"{ip_row.query_type} lookup: {ip_row.query_value}",
            "status": ip_row.risk_classification,
            "risk_level": ip_row.risk_classification,
            "timestamp": ip_row.created_at.isoformat(),
        })

    activities.sort(key=lambda item: item["timestamp"], reverse=True)

    recent_alerts = [
        a.to_dict()
        for a in SecurityAlert.query.filter_by(user_id=user.id)
        .order_by(SecurityAlert.detected_at.desc())
        .limit(5)
        .all()
    ]

    settings = UserSetting.query.filter_by(user_id=user.id).first()
    active_threats_count = Threat.query.filter_by(user_id=user.id, status="Active").count()

    system_status = {
        "overall": "Attention Required" if active_threats_count > 0 else "Protected",
        "database_connected": True,
        "url_scanner_active": True,
        "login_monitoring_active": True,
        "external_intel_configured": {
            "virustotal": bool(current_app.config.get("VIRUSTOTAL_API_KEY")),
            "abuseipdb": bool(current_app.config.get("ABUSEIPDB_API_KEY")),
        },
        "browser_extension_enabled": bool(settings.extension_enabled) if settings else False,
        "active_threats": active_threats_count,
    }

    return jsonify({
        "summary": {
            "total_threats": len(threats),
            "active_threats": active_threats_count,
            "safe_websites": safe_websites,
            "suspicious_websites": suspicious_websites,
            "unverified_websites": unverified_websites,
            "critical_alerts": critical_alerts,
            "unread_alerts": unread_alerts,
            "total_scans": len(scans),
        },
        "threat_distribution": threat_distribution,
        "weekly_activity": weekly_activity,
        "recent_activities": activities[:10],
        "recent_alerts": recent_alerts,
        "system_status": system_status,
        "filter_range": range_param,
    }), 200
