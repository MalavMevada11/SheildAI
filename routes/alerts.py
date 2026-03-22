"""
Alert management routes.
"""

from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required
from models import Alert
from database import db

alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/api/alerts", methods=["GET"])
@jwt_required()
def list_alerts():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 50, type=int)

    query = Alert.query

    if request.args.get("severity"):
        query = query.filter(Alert.severity.in_(request.args["severity"].split(",")))
    if request.args.get("status"):
        query = query.filter(Alert.status.in_(request.args["status"].split(",")))
    if request.args.get("rule_name"):
        query = query.filter(Alert.rule_name == request.args["rule_name"])

    query = query.order_by(Alert.created_at.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "alerts": [a.to_dict() for a in pagination.items],
        "total": pagination.total,
        "page": page,
        "per_page": per_page,
        "pages": pagination.pages,
    })


@alerts_bp.route("/api/alerts/<int:alert_id>", methods=["GET"])
@jwt_required()
def get_alert(alert_id):
    alert = Alert.query.get(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404
    return jsonify({"alert": alert.to_dict()})


@alerts_bp.route("/api/alerts/<int:alert_id>", methods=["PATCH"])
@jwt_required()
def update_alert(alert_id):
    alert = Alert.query.get(alert_id)
    if not alert:
        return jsonify({"error": "Alert not found"}), 404

    data = request.get_json()
    if "status" in data:
        alert.status = data["status"]
        if data["status"] == "acknowledged":
            alert.acknowledged_at = datetime.now(timezone.utc)
        elif data["status"] == "resolved":
            alert.resolved_at = datetime.now(timezone.utc)

    db.session.commit()
    return jsonify({"alert": alert.to_dict()})


@alerts_bp.route("/api/alerts/stats", methods=["GET"])
@jwt_required()
def alert_stats():
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)
    week_ago = now - timedelta(days=7)

    total = Alert.query.count()
    open_alerts = Alert.query.filter_by(status="open").count()
    acknowledged = Alert.query.filter_by(status="acknowledged").count()
    resolved = Alert.query.filter_by(status="resolved").count()
    last_24h = Alert.query.filter(Alert.created_at >= day_ago).count()
    last_7d = Alert.query.filter(Alert.created_at >= week_ago).count()

    by_severity = {}
    for sev in ["critical", "high", "medium", "low", "informational"]:
        by_severity[sev] = Alert.query.filter_by(severity=sev, status="open").count()

    by_rule = db.session.query(
        Alert.rule_name, db.func.count(Alert.id)
    ).group_by(Alert.rule_name).all()

    return jsonify({
        "total": total,
        "open": open_alerts,
        "acknowledged": acknowledged,
        "resolved": resolved,
        "last_24h": last_24h,
        "last_7d": last_7d,
        "by_severity": by_severity,
        "by_rule": {name: count for name, count in by_rule if name},
    })
