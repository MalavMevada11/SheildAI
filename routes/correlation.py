"""
Correlation rule management routes.
"""

from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required
from models import CorrelationRule
from database import db
from correlation.engine import run_correlation

rules_bp = Blueprint("rules", __name__)


@rules_bp.route("/api/rules", methods=["GET"])
@jwt_required()
def list_rules():
    rules = CorrelationRule.query.order_by(CorrelationRule.name).all()
    return jsonify({"rules": [r.to_dict() for r in rules]})


@rules_bp.route("/api/rules/<int:rule_id>", methods=["GET"])
@jwt_required()
def get_rule(rule_id):
    rule = CorrelationRule.query.get(rule_id)
    if not rule:
        return jsonify({"error": "Rule not found"}), 404
    return jsonify({"rule": rule.to_dict()})


@rules_bp.route("/api/rules", methods=["POST"])
@jwt_required()
def create_rule():
    data = request.get_json()
    if not data or not data.get("name"):
        return jsonify({"error": "Rule name required"}), 400

    if CorrelationRule.query.filter_by(name=data["name"]).first():
        return jsonify({"error": "Rule name already exists"}), 409

    rule = CorrelationRule(
        name=data["name"],
        description=data.get("description", ""),
        rule_type=data.get("rule_type", "threshold"),
        severity=data.get("severity", "medium"),
        risk_score=data.get("risk_score", 50.0),
        enabled=data.get("enabled", True),
    )
    rule.set_conditions(data.get("conditions", {}))
    db.session.add(rule)
    db.session.commit()

    return jsonify({"rule": rule.to_dict()}), 201


@rules_bp.route("/api/rules/<int:rule_id>", methods=["PUT"])
@jwt_required()
def update_rule(rule_id):
    rule = CorrelationRule.query.get(rule_id)
    if not rule:
        return jsonify({"error": "Rule not found"}), 404

    data = request.get_json()
    if "name" in data:
        rule.name = data["name"]
    if "description" in data:
        rule.description = data["description"]
    if "rule_type" in data:
        rule.rule_type = data["rule_type"]
    if "severity" in data:
        rule.severity = data["severity"]
    if "risk_score" in data:
        rule.risk_score = data["risk_score"]
    if "enabled" in data:
        rule.enabled = data["enabled"]
    if "conditions" in data:
        rule.set_conditions(data["conditions"])

    db.session.commit()
    return jsonify({"rule": rule.to_dict()})


@rules_bp.route("/api/rules/<int:rule_id>", methods=["DELETE"])
@jwt_required()
def delete_rule(rule_id):
    rule = CorrelationRule.query.get(rule_id)
    if not rule:
        return jsonify({"error": "Rule not found"}), 404

    db.session.delete(rule)
    db.session.commit()
    return jsonify({"message": "Rule deleted"})


@rules_bp.route("/api/rules/run", methods=["POST"])
@jwt_required()
def trigger_correlation():
    """Manually trigger correlation engine run."""
    alerts = run_correlation()
    return jsonify({
        "message": f"Correlation complete: {len(alerts)} new alerts",
        "alerts": [a.to_dict() for a in alerts],
    })
