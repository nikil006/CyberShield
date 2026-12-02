import json
from flask import Blueprint, request, jsonify, current_app, g

from ..database import db
from ..models import IPReputationCheck
from ..security.auth_utils import require_auth
from ..security.threat_intel import lookup_reputation
from ..security.alert_utils import get_or_create_active_threat, create_alert_if_not_duplicate

intelligence_bp = Blueprint("intelligence", __name__, url_prefix="/api/intelligence")


@intelligence_bp.route("/status", methods=["GET"])
@require_auth
def intel_status():
    return jsonify({
        "sources": {
            "virustotal": {
                "configured": bool(current_app.config.get("VIRUSTOTAL_API_KEY")),
                "label": "VirusTotal v3",
            },
            "abuseipdb": {
                "configured": bool(current_app.config.get("ABUSEIPDB_API_KEY")),
                "label": "AbuseIPDB v2",
            },
        }
    }), 200


@intelligence_bp.route("/lookup", methods=["POST"])
@require_auth
def perform_lookup():
    user = g.current_user
    data = request.get_json(silent=True) or {}
    raw_query = data.get("query") or ""

    try:
        result = lookup_reputation(raw_query)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception:
        return jsonify({"error": "Threat intelligence lookup failed unexpectedly. Please try again."}), 500

    record = IPReputationCheck(
        user_id=user.id,
        query_value=result["query_value"],
        query_type=result["query_type"],
        risk_classification=result["risk_classification"],
        risk_score=result["risk_score"],
        local_analysis=json.dumps(result["local_analysis"]),
        external_intel=json.dumps(result["external_intel"]),
        external_sources_configured=json.dumps(result["external_sources_configured"]),
    )
    db.session.add(record)
    db.session.flush()

    created_alert = None
    alert_deduplicated = False
    if result["risk_classification"] in ("Malicious", "Suspicious"):
        risk_level = (
            "Critical"
            if result["risk_score"] >= 85
            else ("High" if result["risk_classification"] == "Malicious" else "Medium")
        )
        reasons = result["local_analysis"].get("reasons", [])
        reason_text = "; ".join(reasons)
        threat, _ = get_or_create_active_threat(
            user_id=user.id,
            threat_type=f"{result['risk_classification']} {result['query_type']}",
            target=result["query_value"],
            risk_level=risk_level,
            source="Threat Intelligence",
            details="; ".join(reasons[:3]),
        )

        created_alert, alert_deduplicated = create_alert_if_not_duplicate(
            user_id=user.id,
            threat_id=threat.id,
            threat_name=f"{result['risk_classification']} {result['query_type']} Detected: {result['query_value']}",
            threat_category="Network & IP Intelligence",
            risk_level=risk_level,
            related_target=result["query_value"],
            detection_reason=reason_text,
            recommended_action=(
                f"Review connections involving {result['query_value']} and block at the perimeter firewall if unauthorized."
            ),
        )

    db.session.commit()

    return jsonify({
        "check": record.to_dict(),
        "alert": created_alert.to_dict() if created_alert else None,
        "alert_deduplicated": alert_deduplicated,
    }), 200


@intelligence_bp.route("/history", methods=["GET"])
@require_auth
def get_history():
    user = g.current_user
    limit = min(50, max(1, request.args.get("limit", default=20, type=int)))
    rows = (
        IPReputationCheck.query.filter_by(user_id=user.id)
        .order_by(IPReputationCheck.created_at.desc())
        .limit(limit)
        .all()
    )
    return jsonify({"history": [r.to_dict() for r in rows]}), 200
