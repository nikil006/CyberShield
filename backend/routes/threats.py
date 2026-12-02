import csv
import io
from flask import Blueprint, request, jsonify, Response, g

from ..database import db
from ..models import Threat
from ..security.auth_utils import require_auth

threats_bp = Blueprint("threats", __name__, url_prefix="/api/threats")

RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _build_filtered_query(user_id: int):
    search = (request.args.get("search") or "").strip()
    risk_level = (request.args.get("risk_level") or "").strip()
    status = (request.args.get("status") or "").strip()
    threat_type = (request.args.get("threat_type") or "").strip()

    query = Threat.query.filter_by(user_id=user_id)
    if risk_level in ("Low", "Medium", "High", "Critical"):
        query = query.filter(Threat.risk_level == risk_level)
    if status in ("Active", "Investigating", "Resolved"):
        query = query.filter(Threat.status == status)
    if threat_type:
        query = query.filter(Threat.threat_type.ilike(f"%{threat_type}%"))
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (Threat.threat_code.ilike(like_term))
            | (Threat.target.ilike(like_term))
            | (Threat.threat_type.ilike(like_term))
            | (Threat.details.ilike(like_term))
        )
    return query


@threats_bp.route("", methods=["GET"])
@require_auth
def list_threats():
    user = g.current_user
    sort_by = request.args.get("sort_by", "detected_at")
    sort_dir = request.args.get("sort_dir", "desc").lower()
    page = max(1, request.args.get("page", default=1, type=int))
    per_page = min(100, max(1, request.args.get("per_page", default=10, type=int)))

    query = _build_filtered_query(user.id)

    if sort_by == "risk_level":
        rows = query.all()
        reverse = sort_dir != "asc"
        rows.sort(key=lambda t: (RISK_ORDER.get(t.risk_level, 0), t.detected_at), reverse=reverse)
        total = len(rows)
        start = (page - 1) * per_page
        items = [r.to_dict() for r in rows[start : start + per_page]]
    else:
        col_map = {
            "detected_at": Threat.detected_at,
            "threat_type": Threat.threat_type,
            "status": Threat.status,
            "target": Threat.target,
            "threat_code": Threat.threat_code,
        }
        col = col_map.get(sort_by, Threat.detected_at)
        order_expr = col.asc() if sort_dir == "asc" else col.desc()
        pagination = query.order_by(order_expr).paginate(page=page, per_page=per_page, error_out=False)
        total = pagination.total
        items = [r.to_dict() for r in pagination.items]

    total_pages = max(1, (total + per_page - 1) // per_page)
    return jsonify({
        "threats": items,
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total,
            "total_pages": total_pages,
        },
    }), 200


@threats_bp.route("/<int:threat_id>/status", methods=["PATCH"])
@require_auth
def update_threat_status(threat_id: int):
    user = g.current_user
    threat = Threat.query.filter_by(id=threat_id, user_id=user.id).first()
    if not threat:
        return jsonify({"error": "Threat record not found."}), 404

    data = request.get_json(silent=True) or {}
    new_status = (data.get("status") or "").strip()
    if new_status not in ("Active", "Investigating", "Resolved"):
        return jsonify({"error": "Invalid status. Must be Active, Investigating, or Resolved."}), 400

    threat.status = new_status
    db.session.commit()
    return jsonify({"threat": threat.to_dict()}), 200


@threats_bp.route("/export", methods=["GET"])
@require_auth
def export_threats_csv():
    user = g.current_user
    rows = _build_filtered_query(user.id).order_by(Threat.detected_at.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Threat ID", "Threat Type", "Domain or IP", "Risk Level", "Detection Date", "Status", "Source", "Details"])
    for row in rows:
        writer.writerow([
            _csv_safe(row.threat_code),
            _csv_safe(row.threat_type),
            _csv_safe(row.target),
            _csv_safe(row.risk_level),
            _csv_safe(row.detected_at.isoformat() if row.detected_at else ""),
            _csv_safe(row.status),
            _csv_safe(row.source),
            _csv_safe(row.details),
        ])

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=cybershield_threats_report.csv"},
    )
