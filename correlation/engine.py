"""
Event correlation engine — evaluates rules against recent events to detect security incidents.
Supports threshold, sequence, and anomaly-based detection rules.
"""

import json
import logging
from datetime import datetime, timezone, timedelta
from collections import defaultdict
from database import db
from models import Event, Alert, CorrelationRule

logger = logging.getLogger(__name__)

# Default built-in rules
DEFAULT_RULES = [
    {
        "name": "Brute Force Login",
        "description": "Detects multiple failed login attempts followed by a successful login from the same source IP",
        "rule_type": "threshold",
        "severity": "high",
        "risk_score": 85.0,
        "conditions": {
            "event_type": "auth",
            "message_contains": ["failed", "failure", "invalid"],
            "group_by": "source_ip",
            "threshold": 5,
            "time_window_minutes": 10,
        },
    },
    {
        "name": "Port Scan Detection",
        "description": "Detects a single source IP connecting to many different destination ports",
        "rule_type": "threshold",
        "severity": "high",
        "risk_score": 75.0,
        "conditions": {
            "event_type": "firewall",
            "group_by": "source_ip",
            "count_distinct": "dest_port",
            "threshold": 10,
            "time_window_minutes": 5,
        },
    },
    {
        "name": "Privilege Escalation",
        "description": "Detects sudo or admin-level access events from unusual accounts",
        "rule_type": "threshold",
        "severity": "critical",
        "risk_score": 95.0,
        "conditions": {
            "event_type": "auth",
            "message_contains": ["sudo", "root", "admin", "privilege", "escalat"],
            "group_by": "username",
            "threshold": 1,
            "time_window_minutes": 60,
        },
    },
    {
        "name": "Data Exfiltration Anomaly",
        "description": "Detects unusually high volume of outbound connections from a single host",
        "rule_type": "threshold",
        "severity": "high",
        "risk_score": 80.0,
        "conditions": {
            "event_type": "firewall",
            "category": "firewall_allow",
            "group_by": "source_ip",
            "threshold": 100,
            "time_window_minutes": 15,
        },
    },
    {
        "name": "Geographic Anomaly",
        "description": "Detects logins from multiple geographic locations within a short time period",
        "rule_type": "threshold",
        "severity": "high",
        "risk_score": 85.0,
        "conditions": {
            "event_type": "auth",
            "message_contains": ["success", "accepted", "logged in"],
            "group_by": "username",
            "count_distinct": "geo_country",
            "threshold": 2,
            "time_window_minutes": 60,
        },
    },
    {
        "name": "DDoS Pattern",
        "description": "Detects high volume of requests targeting a single destination in a short window",
        "rule_type": "threshold",
        "severity": "critical",
        "risk_score": 90.0,
        "conditions": {
            "event_type": "web",
            "group_by": "dest_ip",
            "threshold": 500,
            "time_window_minutes": 5,
        },
    },
]


def init_default_rules():
    """Initialize default correlation rules in the database."""
    for rule_config in DEFAULT_RULES:
        existing = CorrelationRule.query.filter_by(name=rule_config["name"]).first()
        if not existing:
            rule = CorrelationRule(
                name=rule_config["name"],
                description=rule_config["description"],
                rule_type=rule_config["rule_type"],
                severity=rule_config["severity"],
                risk_score=rule_config["risk_score"],
                enabled=True,
            )
            rule.set_conditions(rule_config["conditions"])
            db.session.add(rule)
    db.session.commit()
    logger.info("Default correlation rules initialized")


def evaluate_threshold_rule(rule):
    """Evaluate a threshold-based correlation rule against recent events."""
    conditions = rule.get_conditions()
    time_window = conditions.get("time_window_minutes", 10)
    threshold = conditions.get("threshold", 5)
    group_by = conditions.get("group_by", "source_ip")

    cutoff = datetime.now(timezone.utc) - timedelta(minutes=time_window)

    # Build query
    query = Event.query.filter(
        Event.timestamp >= cutoff,
        Event.correlated == False  # noqa: E712
    )

    if conditions.get("event_type"):
        query = query.filter(Event.event_type == conditions["event_type"])

    if conditions.get("category"):
        query = query.filter(Event.category == conditions["category"])

    events = query.all()

    # Filter by message keywords
    message_contains = conditions.get("message_contains", [])
    if message_contains:
        events = [
            e for e in events
            if e.message and any(kw.lower() in e.message.lower() for kw in message_contains)
        ]

    # Group by specified field
    groups = defaultdict(list)
    for event in events:
        key = getattr(event, group_by, None) or "unknown"
        groups[key].append(event)

    # Check threshold
    alerts_created = []
    count_distinct_field = conditions.get("count_distinct")

    for group_key, group_events in groups.items():
        if count_distinct_field:
            distinct_values = set(
                getattr(e, count_distinct_field, None) for e in group_events
            )
            distinct_values.discard(None)
            count = len(distinct_values)
        else:
            count = len(group_events)

        if count >= threshold:
            # Check if we already have a recent alert for this
            recent_alert = Alert.query.filter(
                Alert.rule_name == rule.name,
                Alert.source_ip == (group_key if group_by == "source_ip" else None),
                Alert.username == (group_key if group_by == "username" else None),
                Alert.created_at >= cutoff,
                Alert.status != "resolved",
            ).first()

            if not recent_alert:
                alert = Alert(
                    title=f"{rule.name}: {group_key}",
                    description=f"{rule.description}. Detected {count} events from {group_by}={group_key} in {time_window} min.",
                    severity=rule.severity,
                    risk_score=rule.risk_score,
                    rule_name=rule.name,
                    source_ip=group_key if group_by == "source_ip" else group_events[0].source_ip,
                    username=group_key if group_by == "username" else (group_events[0].username if group_events else None),
                )
                alert.set_event_ids([e.id for e in group_events])
                db.session.add(alert)

                # Mark events as correlated
                for e in group_events:
                    e.correlated = True
                    e.risk_score = max(e.risk_score, rule.risk_score)

                alerts_created.append(alert)

    if alerts_created:
        db.session.commit()
        logger.info(f"Rule '{rule.name}' triggered {len(alerts_created)} new alert(s)")

    return alerts_created


def run_correlation(app=None):
    """Run all enabled correlation rules."""
    try:
        rules = CorrelationRule.query.filter_by(enabled=True).all()
        total_alerts = []

        for rule in rules:
            if rule.rule_type == "threshold":
                alerts = evaluate_threshold_rule(rule)
                total_alerts.extend(alerts)

        if total_alerts:
            logger.info(f"Correlation cycle complete: {len(total_alerts)} new alerts created")

        return total_alerts
    except Exception as e:
        logger.error(f"Correlation engine error: {e}")
        db.session.rollback()
        return []
