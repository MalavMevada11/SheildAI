"""
ShieldAI SIEM Dashboard — Flask Application Factory
"""

import logging
from flask import Flask
from flask_cors import CORS
from flask_jwt_extended import JWTManager
from config import Config
from database import db, init_db

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)

    # Extensions
    CORS(app, resources={r"/api/*": {"origins": "*"}})
    JWTManager(app)

    # Database
    init_db(app)

    # Register blueprints
    from routes.auth import auth_bp
    from routes.events import events_bp
    from routes.alerts import alerts_bp
    from routes.stats import stats_bp
    from routes.correlation import rules_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(events_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(stats_bp)
    app.register_blueprint(rules_bp)

    # Initialize correlation rules
    with app.app_context():
        from correlation.engine import init_default_rules
        init_default_rules()

    # Optional: start syslog receivers
    if app.config.get("SYSLOG_ENABLED"):
        from ingestion.syslog_receiver import SyslogUDPHandler, SyslogTCPHandler
        udp = SyslogUDPHandler(app, port=app.config["SYSLOG_UDP_PORT"])
        tcp = SyslogTCPHandler(app, port=app.config["SYSLOG_TCP_PORT"])
        udp.start()
        tcp.start()

    # Start periodic correlation
    try:
        from apscheduler.schedulers.background import BackgroundScheduler
        scheduler = BackgroundScheduler()

        def correlation_job():
            with app.app_context():
                from correlation.engine import run_correlation
                run_correlation()

        scheduler.add_job(
            correlation_job,
            "interval",
            seconds=app.config.get("CORRELATION_INTERVAL_SECONDS", 60),
        )
        scheduler.start()
    except Exception as e:
        logging.warning(f"APScheduler not started: {e}")

    @app.route("/api/health")
    def health():
        return {"status": "healthy", "service": "ShieldAI SIEM"}

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(debug=True, port=5000)
