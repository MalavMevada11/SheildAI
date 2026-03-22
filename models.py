import json
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from database import db


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    role = db.Column(db.String(20), default="analyst")  # admin, analyst, viewer
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_dict(self):
        return {
            "id": self.id,
            "username": self.username,
            "role": self.role,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Event(db.Model):
    __tablename__ = "events"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True, default=lambda: datetime.now(timezone.utc))
    source_ip = db.Column(db.String(45), index=True)
    dest_ip = db.Column(db.String(45), index=True)
    source_port = db.Column(db.Integer)
    dest_port = db.Column(db.Integer)
    protocol = db.Column(db.String(10))
    event_type = db.Column(db.String(50), index=True)  # auth, firewall, ids, web, system
    severity = db.Column(db.String(20), index=True)  # critical, high, medium, low, informational
    category = db.Column(db.String(50))  # brute_force, port_scan, malware, policy_violation, etc.
    message = db.Column(db.Text)
    raw_log = db.Column(db.Text)
    hostname = db.Column(db.String(255))
    username = db.Column(db.String(100), index=True)
    geo_country = db.Column(db.String(100))
    geo_city = db.Column(db.String(100))
    risk_score = db.Column(db.Float, default=0.0)
    correlated = db.Column(db.Boolean, default=False)

    def to_dict(self):
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "source_port": self.source_port,
            "dest_port": self.dest_port,
            "protocol": self.protocol,
            "event_type": self.event_type,
            "severity": self.severity,
            "category": self.category,
            "message": self.message,
            "raw_log": self.raw_log,
            "hostname": self.hostname,
            "username": self.username,
            "geo_country": self.geo_country,
            "geo_city": self.geo_city,
            "risk_score": self.risk_score,
            "correlated": self.correlated,
        }


class Alert(db.Model):
    __tablename__ = "alerts"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text)
    severity = db.Column(db.String(20), nullable=False, index=True)
    status = db.Column(db.String(20), default="open", index=True)  # open, acknowledged, resolved
    risk_score = db.Column(db.Float, default=0.0)
    event_ids = db.Column(db.Text)  # JSON array of event IDs
    rule_name = db.Column(db.String(100))
    source_ip = db.Column(db.String(45))
    username = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), index=True)
    acknowledged_at = db.Column(db.DateTime)
    resolved_at = db.Column(db.DateTime)

    def get_event_ids(self):
        if self.event_ids:
            return json.loads(self.event_ids)
        return []

    def set_event_ids(self, ids):
        self.event_ids = json.dumps(ids)

    def to_dict(self):
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "status": self.status,
            "risk_score": self.risk_score,
            "event_ids": self.get_event_ids(),
            "rule_name": self.rule_name,
            "source_ip": self.source_ip,
            "username": self.username,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }


class CorrelationRule(db.Model):
    __tablename__ = "correlation_rules"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    description = db.Column(db.Text)
    rule_type = db.Column(db.String(50))  # threshold, sequence, anomaly
    conditions = db.Column(db.Text)  # JSON configuration
    severity = db.Column(db.String(20), default="medium")
    risk_score = db.Column(db.Float, default=50.0)
    enabled = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    def get_conditions(self):
        if self.conditions:
            return json.loads(self.conditions)
        return {}

    def set_conditions(self, conditions):
        self.conditions = json.dumps(conditions)

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "rule_type": self.rule_type,
            "conditions": self.get_conditions(),
            "severity": self.severity,
            "risk_score": self.risk_score,
            "enabled": self.enabled,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
        }
