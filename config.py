import os
from datetime import timedelta

BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "shieldai-siem-secret-key-change-in-production")
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL", f"sqlite:///{os.path.join(BASE_DIR, 'siem.db')}")
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # JWT
    JWT_SECRET_KEY = os.environ.get("JWT_SECRET_KEY", "shieldai-jwt-secret-change-in-production")
    JWT_ACCESS_TOKEN_EXPIRES = timedelta(hours=24)

    # Syslog
    SYSLOG_UDP_PORT = int(os.environ.get("SYSLOG_UDP_PORT", 5514))
    SYSLOG_TCP_PORT = int(os.environ.get("SYSLOG_TCP_PORT", 5515))
    SYSLOG_ENABLED = os.environ.get("SYSLOG_ENABLED", "false").lower() == "true"

    # Correlation
    CORRELATION_INTERVAL_SECONDS = int(os.environ.get("CORRELATION_INTERVAL", 60))

    # Log ingestion directories
    LOG_WATCH_DIRS = os.environ.get("LOG_WATCH_DIRS", "").split(",") if os.environ.get("LOG_WATCH_DIRS") else []
