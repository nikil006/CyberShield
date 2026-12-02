import json
from flask import Blueprint, request, jsonify, g

from ..database import db
from ..models import URLScan
from ..security.auth_utils import require_auth, require_auth_or_extension
from ..security.threat_detector import analyze_url
from ..security.alert_utils import get_or_create_active_threat, create_alert_if_not_duplicate

scanner_bp = Blueprint("scanner", __name__, url_prefix="/api/scanner")


@scanner_bp.route("/scan", methods=["POST"])
@require_auth_or_extension
def scan_url():
    user = g.current_user
    source = getattr(g, "auth_source", "URL Scanner")
    data = request.get_json(silent=True) or {}
    raw_url = data.get("url") or ""

    try:
        result = analyze_url(raw_url)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "URL analysis encountered an unexpected error. Please verify the URL and try again."}), 500

    scan_record = URLScan(
        user_id=user.id,
        url=result["url"],
        normalized_url=result["normalized_url"],
        domain=result["domain"],
        status_category=result["status_category"],
        risk_level=result["risk_level"],
        risk_score=result["risk_score"],
        summary=result["summary"],
        detection_reasons=json.dumps(result["detection_reasons"]),
        technical_details=json.dumps(result["technical_details"]),
        scan_duration_ms=result["scan_duration_ms"],
    )
    db.session.add(scan_record)
    db.session.flush()

    created_threat = None
    created_alert = None
    alert_deduplicated = False

    if result["status_category"] in ("YELLOW", "RED"):
        threat_type = (
            "Malicious URL / Phishing"
            if result["status_category"] == "RED"
            else "Suspicious URL Indicators"
        )
        threat_risk = (
            result["risk_level"]
            if result.get("risk_level") in ("Medium", "High", "Critical")
            else "Medium"
        )
        threat_details = "; ".join(result["detection_reasons"][:3])
        detection_reason = "; ".join(result["detection_reasons"])

        created_threat, _ = get_or_create_active_threat(
            user_id=user.id,
            threat_type=threat_type,
            target=result["domain"],
            risk_level=threat_risk,
            source=source,
            details=threat_details,
        )

        created_alert, alert_deduplicated = create_alert_if_not_duplicate(
            user_id=user.id,
            threat_id=created_threat.id,
            threat_name=f"{threat_type}: {result['domain']}",
            threat_category="URL Threat Detection",
            risk_level=threat_risk,
            related_target=result["normalized_url"],
            detection_reason=detection_reason,
            recommended_action=result["recommended_action"],
        )

    db.session.commit()

    return jsonify({
        "scan": scan_record.to_dict(),
        "recommended_action": result["recommended_action"],
        "threat": created_threat.to_dict() if created_threat else None,
        "alert": created_alert.to_dict() if created_alert else None,
        "alert_deduplicated": alert_deduplicated,
    }), 200


@scanner_bp.route("/history", methods=["GET"])
@require_auth
def get_scan_history():
    user = g.current_user
    category = (request.args.get("category") or "").strip().upper()
    search = (request.args.get("search") or "").strip().lower()
    limit = min(100, max(1, request.args.get("limit", default=30, type=int)))

    query = URLScan.query.filter_by(user_id=user.id)
    if category in ("GREEN", "YELLOW", "RED", "GRAY"):
        query = query.filter(URLScan.status_category == category)
    if search:
        like_term = f"%{search}%"
        query = query.filter(
            (URLScan.domain.ilike(like_term)) | (URLScan.normalized_url.ilike(like_term))
        )

    scans = query.order_by(URLScan.created_at.desc()).limit(limit).all()
    return jsonify({"scans": [s.to_dict() for s in scans]}), 200


@scanner_bp.route("/history/<int:scan_id>", methods=["DELETE"])
@require_auth
def delete_scan(scan_id: int):
    user = g.current_user
    scan = URLScan.query.filter_by(id=scan_id, user_id=user.id).first()
    if not scan:
        return jsonify({"error": "Scan record not found."}), 404

    db.session.delete(scan)
    db.session.commit()
    return jsonify({"message": "Scan record deleted."}), 200
