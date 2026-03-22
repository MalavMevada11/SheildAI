"""
Seed data generator — creates realistic demo data for the SIEM dashboard.
Generates 1500+ events, pre-correlated alerts, and a default admin user.
"""

import random
import json
from datetime import datetime, timezone, timedelta
from app import create_app
from database import db
from models import User, Event, Alert

# Realistic data pools
SOURCE_IPS = [
    "192.168.1.10", "192.168.1.25", "192.168.1.50", "192.168.1.100",
    "10.0.0.5", "10.0.0.15", "10.0.0.30", "10.0.0.80",
    "203.0.113.45", "203.0.113.78", "203.0.113.112",
    "185.220.101.1", "185.220.101.35", "185.100.87.202",
    "91.219.236.100", "91.134.201.42",
    "45.33.32.156", "45.77.65.211",
    "103.41.124.50", "103.255.5.12",
    "41.66.249.10",
    "78.46.89.100", "78.129.202.60",
    "156.146.56.120",
    "89.248.167.131", "89.163.242.80",
    "62.210.180.90",
]

DEST_IPS = [
    "192.168.1.1", "192.168.1.2", "192.168.1.5",
    "10.0.0.1", "10.0.0.2",
    "172.16.0.10", "172.16.0.20",
]

HOSTNAMES = [
    "web-server-01", "web-server-02", "db-server-01", "db-server-02",
    "fw-01", "fw-02", "ids-sensor-01", "mail-server-01",
    "vpn-gateway", "dc-01", "dc-02", "file-server-01",
    "app-server-01", "app-server-02", "proxy-01",
]

USERNAMES = [
    "admin", "jsmith", "mjohnson", "agarcia", "klee",
    "bwilson", "cjones", "dchen", "efischer", "fmartinez",
    "root", "svc_backup", "svc_monitor", "guest",
]

COUNTRIES = {
    "192.168.": ("United States", "Internal"),
    "10.": ("United States", "Internal"),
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


def get_geo(ip):
    for prefix, (country, city) in COUNTRIES.items():
        if ip.startswith(prefix):
            return country, city
    return "Unknown", "Unknown"


def generate_auth_events(now, count=300):
    events = []
    for _ in range(count):
        ts = now - timedelta(
            hours=random.uniform(0, 168),
            minutes=random.randint(0, 59),
        )
        src = random.choice(SOURCE_IPS)
        user = random.choice(USERNAMES)
        success = random.random() > 0.3
        country, city = get_geo(src)

        if success:
            msg = f"Successful login for user '{user}' from {src}"
            severity = "informational"
            risk = 5.0
        else:
            msg = f"Failed login attempt for user '{user}' from {src} - Invalid credentials"
            severity = random.choice(["medium", "low"])
            risk = 35.0

        events.append(Event(
            timestamp=ts, source_ip=src,
            dest_ip=random.choice(DEST_IPS[:3]),
            dest_port=22 if random.random() > 0.5 else 3389,
            protocol="TCP", event_type="auth",
            severity=severity,
            category="authentication",
            message=msg, raw_log=f"<134>{ts.strftime('%b %d %H:%M:%S')} {random.choice(HOSTNAMES)} sshd: {msg}",
            hostname=random.choice(HOSTNAMES),
            username=user,
            geo_country=country, geo_city=city,
            risk_score=risk,
        ))
    return events


def generate_firewall_events(now, count=400):
    events = []
    for _ in range(count):
        ts = now - timedelta(
            hours=random.uniform(0, 168),
            minutes=random.randint(0, 59),
        )
        src = random.choice(SOURCE_IPS)
        dst = random.choice(DEST_IPS)
        dport = random.choice([22, 23, 25, 53, 80, 443, 445, 1433, 3306, 3389, 5432, 8080, 8443])
        action = random.choice(["DROP", "DROP", "DROP", "ACCEPT"])
        country, city = get_geo(src)

        severity = "medium" if action == "DROP" else "low"
        risk = 40.0 if action == "DROP" else 15.0

        events.append(Event(
            timestamp=ts, source_ip=src, dest_ip=dst,
            source_port=random.randint(1024, 65535),
            dest_port=dport,
            protocol=random.choice(["TCP", "UDP"]),
            event_type="firewall",
            severity=severity,
            category=f"firewall_{action.lower()}",
            message=f"Firewall {action}: {src}:{random.randint(1024,65535)} -> {dst}:{dport}",
            raw_log=f"kernel: [UFW {action}] IN=eth0 SRC={src} DST={dst} DPT={dport} PROTO=TCP",
            hostname=random.choice(["fw-01", "fw-02"]),
            geo_country=country, geo_city=city,
            risk_score=risk,
        ))
    return events


def generate_ids_events(now, count=200):
    alerts_pool = [
        ("SQL Injection Attempt", "high", 75.0),
        ("Cross-Site Scripting (XSS) Detected", "high", 70.0),
        ("Command Injection Attempt", "critical", 90.0),
        ("Malware Communication Detected", "critical", 95.0),
        ("Suspicious DNS Query", "medium", 45.0),
        ("Buffer Overflow Attempt", "high", 80.0),
        ("Directory Traversal Attempt", "medium", 55.0),
        ("Shellcode Detected", "critical", 92.0),
        ("Tor Exit Node Connection", "high", 65.0),
        ("Known Bad IP Communication", "high", 70.0),
    ]
    events = []
    for _ in range(count):
        ts = now - timedelta(
            hours=random.uniform(0, 168),
            minutes=random.randint(0, 59),
        )
        alert_name, severity, risk = random.choice(alerts_pool)
        src = random.choice(SOURCE_IPS[8:])  # External IPs
        country, city = get_geo(src)

        events.append(Event(
            timestamp=ts, source_ip=src,
            dest_ip=random.choice(DEST_IPS),
            source_port=random.randint(1024, 65535),
            dest_port=random.choice([80, 443, 8080]),
            protocol="TCP", event_type="ids",
            severity=severity,
            category="intrusion_detection",
            message=f"[IDS] {alert_name} from {src}",
            raw_log=f"suricata: [1:2001:1] {alert_name} {{TCP}} {src} -> {random.choice(DEST_IPS)}",
            hostname=random.choice(["ids-sensor-01"]),
            geo_country=country, geo_city=city,
            risk_score=risk,
        ))
    return events


def generate_web_events(now, count=400):
    paths = [
        "/", "/login", "/api/users", "/api/data", "/admin", "/dashboard",
        "/wp-admin", "/phpmyadmin", "/.env", "/api/v1/config",
        "/search?q=test", "/files/download", "/upload",
    ]
    events = []
    for _ in range(count):
        ts = now - timedelta(
            hours=random.uniform(0, 168),
            minutes=random.randint(0, 59),
        )
        src = random.choice(SOURCE_IPS)
        path = random.choice(paths)
        status = random.choices([200, 301, 403, 404, 500], weights=[50, 10, 15, 15, 10])[0]
        country, city = get_geo(src)

        if status >= 500:
            severity = "high"
            risk = 60.0
        elif status >= 400:
            severity = "medium"
            risk = 35.0
        else:
            severity = "informational"
            risk = 5.0

        events.append(Event(
            timestamp=ts, source_ip=src,
            dest_ip=random.choice(DEST_IPS[:3]),
            dest_port=random.choice([80, 443]),
            protocol="TCP", event_type="web",
            severity=severity,
            category="http_access",
            message=f"GET {path} - {status}",
            raw_log=f'{src} - - [{ts.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "GET {path} HTTP/1.1" {status} {random.randint(100,50000)}',
            hostname=random.choice(["web-server-01", "web-server-02"]),
            geo_country=country, geo_city=city,
            risk_score=risk,
        ))
    return events


def generate_system_events(now, count=200):
    messages = [
        ("Service started: nginx", "informational", 5.0),
        ("Service stopped: mysql", "medium", 30.0),
        ("Disk usage exceeds 90%", "high", 60.0),
        ("Out of memory: killed process", "critical", 85.0),
        ("Cron job completed successfully", "informational", 5.0),
        ("SSL certificate expires in 7 days", "medium", 40.0),
        ("New USB device detected", "low", 20.0),
        ("Kernel update available", "informational", 10.0),
        ("Sudo command executed by user", "medium", 45.0),
        ("File integrity check failed", "high", 75.0),
    ]
    events = []
    for _ in range(count):
        ts = now - timedelta(
            hours=random.uniform(0, 168),
            minutes=random.randint(0, 59),
        )
        msg, severity, risk = random.choice(messages)
        hostname = random.choice(HOSTNAMES)
        user = random.choice(USERNAMES[:6])

        events.append(Event(
            timestamp=ts,
            source_ip=random.choice(SOURCE_IPS[:8]),
            event_type="system",
            severity=severity,
            category="system",
            message=f"[{hostname}] {msg}",
            raw_log=f"<134>{ts.strftime('%b %d %H:%M:%S')} {hostname} kernel: {msg}",
            hostname=hostname,
            username=user,
            geo_country="United States", geo_city="Internal",
            risk_score=risk,
        ))
    return events


def generate_alerts(events, now):
    """Generate pre-correlated alerts from events."""
    alerts = []

    # Brute force alerts
    for _ in range(random.randint(3, 6)):
        ts = now - timedelta(hours=random.uniform(0, 72))
        src = random.choice(SOURCE_IPS[8:])
        auth_events = [e for e in events if e.event_type == "auth" and e.source_ip == src][:10]

        alerts.append(Alert(
            title=f"Brute Force Login: {src}",
            description=f"Multiple failed login attempts detected from {src}. {len(auth_events)} related events.",
            severity="high",
            status=random.choice(["open", "open", "acknowledged"]),
            risk_score=85.0,
            event_ids=json.dumps([e.id for e in auth_events]) if auth_events else "[]",
            rule_name="Brute Force Login",
            source_ip=src,
            created_at=ts,
        ))

    # Port scan alerts
    for _ in range(random.randint(2, 4)):
        ts = now - timedelta(hours=random.uniform(0, 48))
        src = random.choice(SOURCE_IPS[8:])

        alerts.append(Alert(
            title=f"Port Scan Detection: {src}",
            description=f"Source {src} scanning multiple ports on internal hosts.",
            severity="high",
            status=random.choice(["open", "acknowledged", "resolved"]),
            risk_score=75.0,
            event_ids="[]",
            rule_name="Port Scan Detection",
            source_ip=src,
            created_at=ts,
        ))

    # Critical IDS alerts
    for _ in range(random.randint(2, 5)):
        ts = now - timedelta(hours=random.uniform(0, 96))
        src = random.choice(SOURCE_IPS[8:])
        alert_types = ["Malware Communication", "Command Injection", "Shellcode Detected"]

        alerts.append(Alert(
            title=f"{random.choice(alert_types)}: {src}",
            description=f"Critical IDS alert triggered from {src}.",
            severity="critical",
            status=random.choice(["open", "open", "acknowledged"]),
            risk_score=random.uniform(88, 98),
            event_ids="[]",
            rule_name="IDS Critical Alert",
            source_ip=src,
            created_at=ts,
        ))

    # Privilege escalation
    for _ in range(random.randint(1, 3)):
        ts = now - timedelta(hours=random.uniform(0, 120))
        user = random.choice(["guest", "svc_backup", "svc_monitor"])

        alerts.append(Alert(
            title=f"Privilege Escalation: {user}",
            description=f"User '{user}' executed sudo/admin commands unexpectedly.",
            severity="critical",
            status="open",
            risk_score=95.0,
            event_ids="[]",
            rule_name="Privilege Escalation",
            username=user,
            created_at=ts,
        ))

    # Geographic anomaly
    for _ in range(random.randint(1, 3)):
        ts = now - timedelta(hours=random.uniform(0, 72))
        user = random.choice(USERNAMES[:6])

        alerts.append(Alert(
            title=f"Geographic Anomaly: {user}",
            description=f"User '{user}' logged in from multiple countries within short time.",
            severity="high",
            status=random.choice(["open", "acknowledged"]),
            risk_score=85.0,
            event_ids="[]",
            rule_name="Geographic Anomaly",
            username=user,
            created_at=ts,
        ))

    return alerts


def seed():
    app = create_app()
    with app.app_context():
        # Check if already seeded
        if Event.query.count() > 100:
            print("Database already has data. Skipping seed.")
            return

        print("Seeding database with demo data...")

        # Create default admin user
        if not User.query.filter_by(username="admin").first():
            admin = User(username="admin", role="admin")
            admin.set_password("admin123")
            db.session.add(admin)

        if not User.query.filter_by(username="analyst").first():
            analyst = User(username="analyst", role="analyst")
            analyst.set_password("analyst123")
            db.session.add(analyst)

        db.session.commit()

        now = datetime.now(timezone.utc)

        # Generate events
        all_events = []
        all_events.extend(generate_auth_events(now, 300))
        all_events.extend(generate_firewall_events(now, 400))
        all_events.extend(generate_ids_events(now, 200))
        all_events.extend(generate_web_events(now, 400))
        all_events.extend(generate_system_events(now, 200))

        # Shuffle to mix timestamps
        random.shuffle(all_events)

        db.session.add_all(all_events)
        db.session.commit()

        print(f"Created {len(all_events)} events")

        # Generate alerts
        alerts = generate_alerts(all_events, now)
        db.session.add_all(alerts)
        db.session.commit()

        print(f"Created {len(alerts)} alerts")
        print("Seed complete!")
        print("  Default users: admin/admin123, analyst/analyst123")


if __name__ == "__main__":
    seed()
