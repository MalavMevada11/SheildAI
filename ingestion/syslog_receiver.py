"""
Syslog receiver — listens on UDP and TCP for incoming syslog messages.
Parses RFC 3164 / RFC 5424 format and normalizes into Event records.
"""

import re
import socket
import threading
import logging
from datetime import datetime, timezone

logger = logging.getLogger(__name__)

# RFC 3164 pattern: <priority>timestamp hostname message
RFC3164_PATTERN = re.compile(
    r"<(\d{1,3})>"
    r"(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"([\w.\-]+)\s+"
    r"(.+)"
)

# RFC 5424 pattern
RFC5424_PATTERN = re.compile(
    r"<(\d{1,3})>\d?\s*"
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+"
    r"([\w.\-]+)\s+"
    r"([\w.\-]+)\s+"
    r"(\d+|-)\s+"
    r"([\w.\-]+|-)\s+"
    r"(.*)"
)

SEVERITY_MAP = {
    0: "critical",   # Emergency
    1: "critical",   # Alert
    2: "critical",   # Critical
    3: "high",       # Error
    4: "medium",     # Warning
    5: "low",        # Notice
    6: "informational",  # Informational
    7: "informational",  # Debug
}

FACILITY_MAP = {
    0: "kernel", 1: "user", 2: "mail", 3: "system",
    4: "auth", 5: "syslog", 6: "printer", 7: "network",
    8: "uucp", 9: "clock", 10: "auth", 11: "ftp",
    12: "ntp", 13: "audit", 14: "alert", 15: "clock2",
    16: "local0", 17: "local1", 18: "local2", 19: "local3",
    20: "local4", 21: "local5", 22: "local6", 23: "local7",
}


def parse_priority(priority_val):
    """Extract facility and severity from syslog priority value."""
    pri = int(priority_val)
    facility = pri >> 3
    severity_num = pri & 0x07
    return FACILITY_MAP.get(facility, "unknown"), SEVERITY_MAP.get(severity_num, "informational")


def parse_syslog_message(raw_message):
    """Parse a raw syslog message into a normalized dict."""
    raw_message = raw_message.strip()

    # Try RFC 5424 first
    match = RFC5424_PATTERN.match(raw_message)
    if match:
        facility, severity = parse_priority(match.group(1))
        return {
            "timestamp": match.group(2),
            "hostname": match.group(3),
            "event_type": "syslog",
            "category": facility,
            "severity": severity,
            "message": match.group(7),
            "raw_log": raw_message,
        }

    # Try RFC 3164
    match = RFC3164_PATTERN.match(raw_message)
    if match:
        facility, severity = parse_priority(match.group(1))
        return {
            "timestamp": match.group(2),
            "hostname": match.group(3),
            "event_type": "syslog",
            "category": facility,
            "severity": severity,
            "message": match.group(4),
            "raw_log": raw_message,
        }

    # Fallback — store as raw
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "hostname": "unknown",
        "event_type": "syslog",
        "category": "unknown",
        "severity": "informational",
        "message": raw_message,
        "raw_log": raw_message,
    }


class SyslogUDPHandler:
    """Threaded UDP syslog receiver."""

    def __init__(self, app, host="0.0.0.0", port=5514):
        self.app = app
        self.host = host
        self.port = port
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        logger.info(f"Syslog UDP listener started on {self.host}:{self.port}")

    def stop(self):
        self._stop_event.set()

    def _listen(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)
        try:
            sock.bind((self.host, self.port))
            while not self._stop_event.is_set():
                try:
                    data, addr = sock.recvfrom(65535)
                    message = data.decode("utf-8", errors="replace")
                    self._process_message(message, addr[0])
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"Syslog UDP error: {e}")
        finally:
            sock.close()

    def _process_message(self, message, source_ip):
        from ingestion.normalizer import store_normalized_event
        parsed = parse_syslog_message(message)
        parsed["source_ip"] = source_ip
        with self.app.app_context():
            store_normalized_event(parsed)


class SyslogTCPHandler:
    """Threaded TCP syslog receiver."""

    def __init__(self, app, host="0.0.0.0", port=5515):
        self.app = app
        self.host = host
        self.port = port
        self._stop_event = threading.Event()
        self._thread = None

    def start(self):
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        logger.info(f"Syslog TCP listener started on {self.host}:{self.port}")

    def stop(self):
        self._stop_event.set()

    def _listen(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.settimeout(1.0)
        try:
            sock.bind((self.host, self.port))
            sock.listen(5)
            while not self._stop_event.is_set():
                try:
                    conn, addr = sock.accept()
                    threading.Thread(
                        target=self._handle_client, args=(conn, addr[0]), daemon=True
                    ).start()
                except socket.timeout:
                    continue
                except Exception as e:
                    logger.error(f"Syslog TCP error: {e}")
        finally:
            sock.close()

    def _handle_client(self, conn, source_ip):
        from ingestion.normalizer import store_normalized_event
        try:
            buffer = ""
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                buffer += data.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    if line.strip():
                        parsed = parse_syslog_message(line)
                        parsed["source_ip"] = source_ip
                        with self.app.app_context():
                            store_normalized_event(parsed)
        except Exception as e:
            logger.error(f"Syslog TCP client error: {e}")
        finally:
            conn.close()
