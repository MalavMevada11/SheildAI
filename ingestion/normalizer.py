"""
Event normalizer — converts parsed log data into Event model instances and saves to DB.
"""

import logging
from datetime import datetime, timezone
from dateutil import parser as date_parser
from database import db
from models import Event

logger = logging.getLogger(__name__)

# GeoIP stub — maps IP prefixes to locations for demo
GEO_STUB = {
    "192.168.": ("United States", "Internal Network"),
    "10.": ("United States", "Internal Network"),
    "172.": ("United States", "Internal Network"),
    "203.0.": ("China", "Beijing"),
    "185.": ("Russia", "Moscow"),
    "91.": ("Germany", "Berlin"),
    "45.": ("Brazil", "São Paulo"),
    "103.": ("India", "Mumbai"),
    "41.": ("Nigeria", "Lagos"),
    "78.": ("United Kingdom", "London"),
    "156.": ("Japan", "Tokyo"),
    "89.": ("France", "Paris"),
    "62.": ("Netherlands", "Amsterdam"),
}


def enrich_geo(ip_address):
    """Stub GeoIP enrichment based on IP prefix."""
    if not ip_address:
        return None, None
    for prefix, (country, city) in GEO_STUB.items():
        if ip_address.startswith(prefix):
            return country, city
    return "Unknown", "Unknown"


def normalize_timestamp(ts_value):
    """Parse various timestamp formats into a datetime object."""
    if isinstance(ts_value, datetime):
        return ts_value if ts_value.tzinfo else ts_value.replace(tzinfo=timezone.utc)
    if not ts_value:
        return datetime.now(timezone.utc)
    try:
        dt = date_parser.parse(str(ts_value))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return datetime.now(timezone.utc)


def calculate_base_risk(severity):
    """Base risk score from severity level."""
    risk_map = {
        "critical": 90.0,
        "high": 70.0,
        "medium": 40.0,
        "low": 20.0,
        "informational": 5.0,
    }
    return risk_map.get(severity, 10.0)


def store_normalized_event(parsed_data):
    """Create an Event record from parsed log data and save to DB."""
    try:
        country, city = enrich_geo(parsed_data.get("source_ip"))
        severity = parsed_data.get("severity", "informational").lower()

        event = Event(
            timestamp=normalize_timestamp(parsed_data.get("timestamp")),
            source_ip=parsed_data.get("source_ip"),
            dest_ip=parsed_data.get("dest_ip"),
            source_port=parsed_data.get("source_port"),
            dest_port=parsed_data.get("dest_port"),
            protocol=parsed_data.get("protocol"),
            event_type=parsed_data.get("event_type", "unknown"),
            severity=severity,
            category=parsed_data.get("category"),
            message=parsed_data.get("message", ""),
            raw_log=parsed_data.get("raw_log", ""),
            hostname=parsed_data.get("hostname"),
            username=parsed_data.get("username"),
            geo_country=country,
            geo_city=city,
            risk_score=calculate_base_risk(severity),
            correlated=False,
        )
        db.session.add(event)
        db.session.commit()
        return event
    except Exception as e:
        db.session.rollback()
        logger.error(f"Error storing event: {e}")
        return None
