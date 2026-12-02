import csv
import io
from datetime import datetime, timedelta, timezone
from collections import Counter, defaultdict
from flask import Blueprint, request, jsonify, Response, g

from ..models import Threat, URLScan, SecurityAlert, LoginActivity
from ..security.auth_utils import require_auth
from .dashboard import _parse_date_range
from .threats import _csv_safe

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


@reports_bp.route("", methods=["GET"])
@require_auth
def get_reports():
    user = g.current_user
    range_param = request.args.get("range", "30d")
    start_str = request.args.get("start_date")
    end_str = request.args.get("end_date")
    start_dt, end_dt = _parse_date_range(range_param, start_str, end_str)

    threats_q = Threat.query.filter(Threat.user_id == user.id)
    scans_q = URLScan.query.filter(URLScan.user_id == user.id)
    alerts_q = SecurityAlert.query.filter(SecurityAlert.user_id == user.id)
    logins_q = LoginActivity.query.filter(LoginActivity.user_id == user.id)

    if start_dt:
        threats_q = threats_q.filter(Threat.detected_at >= start_dt, Threat.detected_at <= end_dt)
        scans_q = scans_q.filter(URLScan.created_at >= start_dt, URLScan.created_at <= end_dt)
        alerts_q = alerts_q.filter(SecurityAlert.detected_at >= start_dt, SecurityAlert.detected_at <= end_dt)
        logins_q = logins_q.filter(LoginActivity.created_at >= start_dt, LoginActivity.created_at <= end_dt)

    threats = threats_q.order_by(Threat.detected_at.desc()).all()
    scans = scans_q.order_by(URLScan.created_at.desc()).all()
    alerts = alerts_q.order_by(SecurityAlert.detected_at.desc()).all()
    logins = logins_q.order_by(LoginActivity.created_at.desc()).all()

    category_counts = Counter(t.threat_type for t in threats)
    severity_counts = Counter(t.risk_level for t in threats)

    # Weekly activity (last 7 days)
    anchor = end_dt.date()
    weekly_buckets = defaultdict(lambda: {"threats": 0, "scans": 0, "alerts": 0})
    days_7 = [anchor - timedelta(days=offset) for offset in range(6, -1, -1)]
    for d in days_7:
        _ = weekly_buckets[d.isoformat()]

    for t in threats:
        key = t.detected_at.date().isoformat()
        if key in weekly_buckets:
            weekly_buckets[key]["threats"] += 1
    for s in scans:
        key = s.created_at.date().isoformat()
        if key in weekly_buckets:
            weekly_buckets[key]["scans"] += 1
    for a in alerts:
        key = a.detected_at.date().isoformat()
        if key in weekly_buckets:
            weekly_buckets[key]["alerts"] += 1

    weekly_activity = [
        {"date": d.isoformat(), "label": d.strftime("%b %d"), **weekly_buckets[d.isoformat()]}
        for d in days_7
    ]

    # Monthly activity (last 4 weeks grouped by week)
    monthly_activity = []
    for week_idx in range(3, -1, -1):
        w_end = anchor - timedelta(days=week_idx * 7)
        w_start = w_end - timedelta(days=6)
        w_threats = sum(1 for t in threats if w_start <= t.detected_at.date() <= w_end)
        w_scans = sum(1 for s in scans if w_start <= s.created_at.date() <= w_end)
        monthly_activity.append({
            "label": f"{w_start.strftime('%b %d')} - {w_end.strftime('%b %d')}",
            "threats": w_threats,
            "scans": w_scans,
        })

    recent_events = []
    for t in threats[:15]:
        recent_events.append({
            "id": f"thr-{t.id}",
            "event_type": "Threat",
            "title": t.threat_type,
            "target": t.target,
            "severity": t.risk_level,
            "status": t.status,
            "timestamp": t.detected_at.isoformat(),
        })
    for a in alerts[:10]:
        recent_events.append({
            "id": f"alt-{a.id}",
            "event_type": "Alert",
            "title": a.threat_name,
            "target": a.related_target,
            "severity": a.risk_level,
            "status": "Read" if a.is_read else "Unread",
            "timestamp": a.detected_at.isoformat(),
        })
    recent_events.sort(key=lambda e: e["timestamp"], reverse=True)

    return jsonify({
        "summary": {
            "total_threats": len(threats),
            "total_scans": len(scans),
            "total_alerts": len(alerts),
            "failed_logins": sum(1 for l in logins if l.status == "FAILED"),
            "active_threats": sum(1 for t in threats if t.status == "Active"),
            "resolved_threats": sum(1 for t in threats if t.status == "Resolved"),
        },
        "threat_categories": [{"name": k, "count": v} for k, v in category_counts.most_common()],
        "severity_distribution": [
            {"severity": level, "count": severity_counts.get(level, 0)}
            for level in ("Critical", "High", "Medium", "Low")
        ],
        "weekly_activity": weekly_activity,
        "monthly_activity": monthly_activity,
        "recent_events": recent_events[:20],
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }), 200


@reports_bp.route("/export", methods=["GET"])
@require_auth
def export_report_csv():
    user = g.current_user
    range_param = request.args.get("range", "30d")
    start_str = request.args.get("start_date")
    end_str = request.args.get("end_date")
    start_dt, end_dt = _parse_date_range(range_param, start_str, end_str)

    threats_q = Threat.query.filter(Threat.user_id == user.id)
    if start_dt:
        threats_q = threats_q.filter(Threat.detected_at >= start_dt, Threat.detected_at <= end_dt)
    threats = threats_q.order_by(Threat.detected_at.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["CyberShield Security Report", f"User: {user.email}", f"Range: {range_param}"])
    writer.writerow([])
    writer.writerow(["Threat Code", "Category / Type", "Target", "Severity", "Status", "Source", "Detected At", "Details"])
    for t in threats:
        writer.writerow([
            _csv_safe(t.threat_code),
            _csv_safe(t.threat_type),
            _csv_safe(t.target),
            _csv_safe(t.risk_level),
            _csv_safe(t.status),
            _csv_safe(t.source),
            _csv_safe(t.detected_at.isoformat() if t.detected_at else ""),
            _csv_safe(t.details),
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_security_report.csv"},
    )
