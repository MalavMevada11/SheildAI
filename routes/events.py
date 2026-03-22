"""
Event query and export routes.
"""

import csv
import io
import json
from datetime import datetime, timezone, timedelta
from flask import Blueprint, request, jsonify, Response
from flask_jwt_extended import jwt_required
from models import Event
from database import db

events_bp = Blueprint("events", __name__)


def parse_time_range(args):
    """Parse time range from query args."""
    time_range = args.get("range", "24h")
    now = datetime.now(timezone.utc)

    range_map = {
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "12h": timedelta(hours=12),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "30d": timedelta(days=30),
    }

    if time_range in range_map:
        start = now - range_map[time_range]
    elif args.get("start") and args.get("end"):
        from dateutil import parser as dp
        start = dp.parse(args["start"])
        now = dp.parse(args["end"])
    else:
        start = now - timedelta(hours=24)

    return start, now


@events_bp.route("/api/events", methods=["GET"])
@jwt_required()
def list_events():
    page = request.args.get("page", 1, type=int)
    per_page = request.args.get("per_page", 50, type=int)
    per_page = min(per_page, 200)

    start, end = parse_time_range(request.args)
    query = Event.query.filter(Event.timestamp >= start, Event.timestamp <= end)

    # Filters
    if request.args.get("source_ip"):
        query = query.filter(Event.source_ip == request.args["source_ip"])
    if request.args.get("dest_ip"):
        query = query.filter(Event.dest_ip == request.args["dest_ip"])
    if request.args.get("severity"):
        severities = request.args["severity"].split(",")
        query = query.filter(Event.severity.in_(severities))
    if request.args.get("event_type"):
        types = request.args["event_type"].split(",")
        query = query.filter(Event.event_type.in_(types))
    if request.args.get("username"):
        query = query.filter(Event.username == request.args["username"])
    if request.args.get("hostname"):
        query = query.filter(Event.hostname == request.args["hostname"])
    if request.args.get("search"):
        search_term = f"%{request.args['search']}%"
        query = query.filter(
            db.or_(
                Event.message.ilike(search_term),
                Event.source_ip.ilike(search_term),
                Event.username.ilike(search_term),
                Event.hostname.ilike(search_term),
            )
        )

    query = query.order_by(Event.timestamp.desc())
    pagination = query.paginate(page=page, per_page=per_page, error_out=False)

    return jsonify({
        "events": [e.to_dict() for e in pagination.items],
        "total": pagination.total,
        "page": page,
        "per_page": per_page,
        "pages": pagination.pages,
    })


@events_bp.route("/api/events/<int:event_id>", methods=["GET"])
@jwt_required()
def get_event(event_id):
    event = Event.query.get(event_id)
    if not event:
        return jsonify({"error": "Event not found"}), 404
    return jsonify({"event": event.to_dict()})


@events_bp.route("/api/events/pivot", methods=["GET"])
@jwt_required()
def pivot_events():
    """Pivot analysis — get all events for a specific IP, user, or hostname."""
    start, end = parse_time_range(request.args)
    query = Event.query.filter(Event.timestamp >= start, Event.timestamp <= end)

    pivot_type = request.args.get("type", "ip")
    pivot_value = request.args.get("value")

    if not pivot_value:
        return jsonify({"error": "Pivot value required"}), 400

    if pivot_type == "ip":
        query = query.filter(
            db.or_(Event.source_ip == pivot_value, Event.dest_ip == pivot_value)
        )
    elif pivot_type == "user":
        query = query.filter(Event.username == pivot_value)
    elif pivot_type == "host":
        query = query.filter(Event.hostname == pivot_value)
    else:
        return jsonify({"error": f"Invalid pivot type: {pivot_type}"}), 400

    events = query.order_by(Event.timestamp.desc()).limit(500).all()

    # Generate summary
    source_ips = set()
    dest_ips = set()
    event_types = {}
    severities = {}
    for e in events:
        if e.source_ip:
            source_ips.add(e.source_ip)
        if e.dest_ip:
            dest_ips.add(e.dest_ip)
        event_types[e.event_type] = event_types.get(e.event_type, 0) + 1
        severities[e.severity] = severities.get(e.severity, 0) + 1

    return jsonify({
        "events": [e.to_dict() for e in events],
        "summary": {
            "total_events": len(events),
            "unique_source_ips": list(source_ips)[:20],
            "unique_dest_ips": list(dest_ips)[:20],
            "event_types": event_types,
            "severities": severities,
        },
    })


@events_bp.route("/api/events/export", methods=["GET"])
@jwt_required()
def export_events():
    """Export events in CSV or JSON format."""
    fmt = request.args.get("format", "json")
    start, end = parse_time_range(request.args)

    query = Event.query.filter(Event.timestamp >= start, Event.timestamp <= end)

    if request.args.get("severity"):
        query = query.filter(Event.severity.in_(request.args["severity"].split(",")))
    if request.args.get("event_type"):
        query = query.filter(Event.event_type.in_(request.args["event_type"].split(",")))

    events = query.order_by(Event.timestamp.desc()).limit(10000).all()

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "id", "timestamp", "source_ip", "dest_ip", "source_port", "dest_port",
            "protocol", "event_type", "severity", "category", "message",
            "hostname", "username", "geo_country", "geo_city", "risk_score",
        ])
        for e in events:
            writer.writerow([
                e.id, e.timestamp, e.source_ip, e.dest_ip, e.source_port, e.dest_port,
                e.protocol, e.event_type, e.severity, e.category, e.message,
                e.hostname, e.username, e.geo_country, e.geo_city, e.risk_score,
            ])
        return Response(
            output.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": "attachment;filename=events_export.csv"},
        )
    else:
        return jsonify({"events": [e.to_dict() for e in events]})
