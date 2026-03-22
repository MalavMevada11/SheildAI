from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def init_db(app):
    """Initialize database with the Flask app."""
    db.init_app(app)
    with app.app_context():
        from models import User, Event, Alert, CorrelationRule  # noqa: F401
        db.create_all()
