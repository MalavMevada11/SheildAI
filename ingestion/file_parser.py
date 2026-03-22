"""
File-based log parser with pluggable format support.
Parses: generic syslog, Apache/Nginx access logs, firewall logs, JSON logs.
"""

import re
import json
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# Apache/Nginx combined log format
APACHE_PATTERN = re.compile(
    r'(\S+)\s+\S+\s+(\S+)\s+'
    r'\[([^\]]+)\]\s+'
    r'"(\S+)\s+(\S+)\s+\S+"\s+'
    r'(\d{3})\s+(\d+|-)\s*'
    r'(?:"([^"]*)"\s+"([^"]*)")?'
)

# iptables-style firewall log
FIREWALL_PATTERN = re.compile(
    r'(\w+\s+\d+\s+[\d:]+)\s+\S+\s+kernel:.*?'
    r'(?:SRC=([\d.]+))?\s*'
    r'(?:DST=([\d.]+))?\s*'
    r'(?:.*?SPT=(\d+))?\s*'
    r'(?:.*?DPT=(\d+))?\s*'
    r'(?:.*?PROTO=(\w+))?'
)

# Generic syslog line
SYSLOG_LINE_PATTERN = re.compile(
    r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+'
    r'([\w.\-]+)\s+'
    r'([\w.\-/]+)(?:\[(\d+)\])?:\s+'
    r'(.+)'
)


def parse_apache_log(line):
    """Parse Apache/Nginx combined log format."""
    match = APACHE_PATTERN.match(line)
    if not match:
        return None

    source_ip = match.group(1)
    username = match.group(2) if match.group(2) != "-" else None
    status_code = int(match.group(6))

    # Determine severity from HTTP status
    if status_code >= 500:
        severity = "high"
    elif status_code >= 400:
        severity = "medium"
    elif status_code >= 300:
        severity = "low"
    else:
        severity = "informational"

    return {
        "source_ip": source_ip,
        "username": username,
        "event_type": "web",
        "severity": severity,
        "category": "http_access",
        "message": f"{match.group(4)} {match.group(5)} - {status_code}",
        "raw_log": line,
        "dest_port": 80,
        "protocol": "TCP",
    }


def parse_firewall_log(line):
    """Parse iptables/firewall log format."""
    match = FIREWALL_PATTERN.search(line)
    if not match:
        return None

    action = "BLOCK" if "DROP" in line or "REJECT" in line else "ALLOW"
    severity = "medium" if action == "BLOCK" else "low"

    return {
        "source_ip": match.group(2),
        "dest_ip": match.group(3),
        "source_port": int(match.group(4)) if match.group(4) else None,
        "dest_port": int(match.group(5)) if match.group(5) else None,
        "protocol": match.group(6) if match.group(6) else "unknown",
        "event_type": "firewall",
        "severity": severity,
        "category": f"firewall_{action.lower()}",
        "message": f"Firewall {action}: {match.group(2)} -> {match.group(3)}",
        "raw_log": line,
    }


def parse_json_log(line):
    """Parse JSON-structured log lines."""
    try:
        data = json.loads(line)
        return {
            "timestamp": data.get("timestamp") or data.get("@timestamp"),
            "source_ip": data.get("source_ip") or data.get("src_ip") or data.get("clientip"),
            "dest_ip": data.get("dest_ip") or data.get("dst_ip"),
            "event_type": data.get("event_type") or data.get("type") or "application",
            "severity": data.get("severity") or data.get("level") or "informational",
            "category": data.get("category") or "application",
            "message": data.get("message") or data.get("msg") or str(data),
            "hostname": data.get("hostname") or data.get("host"),
            "username": data.get("username") or data.get("user"),
            "raw_log": line,
        }
    except (json.JSONDecodeError, ValueError):
        return None


def parse_syslog_line(line):
    """Parse generic syslog line."""
    match = SYSLOG_LINE_PATTERN.match(line)
    if not match:
        return None

    message = match.group(5)
    severity = "informational"

    # Heuristic severity from keywords
    lower_msg = message.lower()
    if any(w in lower_msg for w in ["error", "fail", "critical", "emergency", "panic"]):
        severity = "high"
    elif any(w in lower_msg for w in ["warning", "warn", "denied", "refused"]):
        severity = "medium"
    elif any(w in lower_msg for w in ["notice", "accepted", "started"]):
        severity = "low"

    # Try to extract IP from message
    ip_match = re.search(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', message)

    return {
        "timestamp": match.group(1),
        "hostname": match.group(2),
        "source_ip": ip_match.group(1) if ip_match else None,
        "event_type": "system",
        "severity": severity,
        "category": match.group(3),
        "message": message,
        "raw_log": line,
    }


def parse_log_line(line):
    """Try all parsers in order and return the first successful result."""
    line = line.strip()
    if not line:
        return None

    # Try JSON first (most specific)
    result = parse_json_log(line)
    if result:
        return result

    # Try firewall
    result = parse_firewall_log(line)
    if result:
        return result

    # Try Apache/Nginx
    result = parse_apache_log(line)
    if result:
        return result

    # Try generic syslog
    result = parse_syslog_line(line)
    if result:
        return result

    # Fallback
    return {
        "event_type": "unknown",
        "severity": "informational",
        "category": "unknown",
        "message": line,
        "raw_log": line,
    }


def parse_log_file(filepath):
    """Parse an entire log file, returning a list of normalized event dicts."""
    events = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                parsed = parse_log_line(line)
                if parsed:
                    events.append(parsed)
    except Exception as e:
        logger.error(f"Error parsing log file {filepath}: {e}")
    return events
