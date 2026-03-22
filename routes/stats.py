"""
Statistics and analytics routes.
"""

from datetime import datetime, timezone, timedelta
from collections import defaultdict
from flask import Blueprint, request, jsonify
from flask_jwt_extended import jwt_required
from sqlalchemy import func
from models import Event, Alert
from database import db

stats_bp = Blueprint("stats", __name__)


@stats_bp.route("/api/stats/overview", methods=["GET"])
@jwt_required()
def overview():
    now = datetime.now(timezone.utc)
    day_ago = now - timedelta(hours=24)

    total_events = Event.query.count()
    events_24h = Event.query.filter(Event.timestamp >= day_ago).count()
    open_alerts = Alert.query.filter_by(status="open").count()
    critical_alerts = Alert.query.filter_by(severity="critical", status="open").count()

    # Severity distribution (24h)
    severity_dist = db.session.query(
        Event.severity, func.count(Event.id)
    ).filter(Event.timestamp >= day_ago).group_by(Event.severity).all()

    # Event type distribution (24h)
    type_dist = db.session.query(
        Event.event_type, func.count(Event.id)
    ).filter(Event.timestamp >= day_ago).group_by(Event.event_type).all()

    # Top source IPs (24h)
    top_sources = db.session.query(
        Event.source_ip, func.count(Event.id).label("count")
    ).filter(
        Event.timestamp >= day_ago, Event.source_ip.isnot(None)
    ).group_by(Event.source_ip).order_by(func.count(Event.id).desc()).limit(10).all()

    # Average risk score
    avg_risk = db.session.query(func.avg(Event.risk_score)).filter(
        Event.timestamp >= day_ago
    ).scalar() or 0

    # Unique sources
    unique_sources = db.session.query(func.count(func.distinct(Event.source_ip))).filter(
        Event.timestamp >= day_ago
    ).scalar() or 0

    return jsonify({
        "total_events": total_events,
        "events_24h": events_24h,
        "open_alerts": open_alerts,
        "critical_alerts": critical_alerts,
        "avg_risk_score": round(float(avg_risk), 1),
        "unique_sources": unique_sources,
        "severity_distribution": {sev: cnt for sev, cnt in severity_dist},
        "event_type_distribution": {t: cnt for t, cnt in type_dist},
        "top_sources": [{"ip": ip, "count": cnt} for ip, cnt in top_sources],
    })


@stats_bp.route("/api/stats/timeline", methods=["GET"])
@jwt_required()
def timeline():
    start_str = request.args.get("range", "24h")
    now = datetime.now(timezone.utc)

    range_map = {
        "1h": (timedelta(hours=1), timedelta(minutes=5)),
        "6h": (timedelta(hours=6), timedelta(minutes=30)),
        "12h": (timedelta(hours=12), timedelta(hours=1)),
        "24h": (timedelta(hours=24), timedelta(hours=1)),
        "7d": (timedelta(days=7), timedelta(hours=6)),
        "30d": (timedelta(days=30), timedelta(days=1)),
    }

    total_delta, bucket_delta = range_map.get(start_str, (timedelta(hours=24), timedelta(hours=1)))
    start = now - total_delta

    events = Event.query.filter(Event.timestamp >= start).all()

    # Bucket events by time
    buckets = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0})

    for event in events:
        # Round timestamp to bucket
        ts = event.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        bucket_seconds = int(bucket_delta.total_seconds())
        bucket_ts = datetime.fromtimestamp(
            (int(ts.timestamp()) // bucket_seconds) * bucket_seconds,
            tz=timezone.utc,
        )
        key = bucket_ts.isoformat()
        buckets[key]["total"] += 1
        if event.severity in buckets[key]:
            buckets[key][event.severity] += 1

    # Sort by timestamp
    timeline_data = [
        {"timestamp": k, **v}
        for k, v in sorted(buckets.items())
    ]

    return jsonify({"timeline": timeline_data})


@stats_bp.route("/api/stats/trending", methods=["GET"])
@jwt_required()
def trending():
    now = datetime.now(timezone.utc)
    period_1_start = now - timedelta(hours=24)
    period_2_start = now - timedelta(hours=48)

    # Current period
    current = Event.query.filter(Event.timestamp >= period_1_start).count()
    # Previous period
    previous = Event.query.filter(
        Event.timestamp >= period_2_start, Event.timestamp < period_1_start
    ).count()

    change_pct = 0
    if previous > 0:
        change_pct = round(((current - previous) / previous) * 100, 1)

    # Trending by event type
    type_trends = {}
    for event_type in ["auth", "firewall", "ids", "web", "system"]:
        curr = Event.query.filter(
            Event.timestamp >= period_1_start, Event.event_type == event_type
        ).count()
        prev = Event.query.filter(
            Event.timestamp >= period_2_start, Event.timestamp < period_1_start,
            Event.event_type == event_type
        ).count()
        pct = round(((curr - prev) / prev) * 100, 1) if prev > 0 else (100.0 if curr > 0 else 0)
        type_trends[event_type] = {"current": curr, "previous": prev, "change_pct": pct}

    return jsonify({
        "current_period_events": current,
        "previous_period_events": previous,
        "change_pct": change_pct,
        "trend": "increasing" if change_pct > 10 else ("decreasing" if change_pct < -10 else "stable"),
        "by_type": type_trends,
    })


@stats_bp.route("/api/stats/geo", methods=["GET"])
@jwt_required()
def geo_distribution():
    start_str = request.args.get("range", "24h")
    now = datetime.now(timezone.utc)
    range_map = {
        "1h": timedelta(hours=1), "6h": timedelta(hours=6),
        "12h": timedelta(hours=12), "24h": timedelta(hours=24),
        "7d": timedelta(days=7), "30d": timedelta(days=30),
    }
    start = now - range_map.get(start_str, timedelta(hours=24))

    geo_data = db.session.query(
        Event.geo_country, func.count(Event.id)
    ).filter(
        Event.timestamp >= start,
        Event.geo_country.isnot(None),
        Event.geo_country != "Unknown",
    ).group_by(Event.geo_country).all()

    return jsonify({
        "geo_distribution": [
            {"country": country, "count": count}
            for country, count in geo_data
        ]
    })
