"""Main Flask application entry point for the Digital Forensic Timeline Reconstruction System."""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

from flask import Flask, jsonify, redirect, render_template, request, session as flask_session, url_for
from werkzeug.exceptions import RequestEntityTooLarge

from config import Config
from database.db import SessionLocal, init_db
from routes import (
    anomalies_bp,
    correlations_bp,
    dashboard_bp,
    evidence_bp,
    reports_bp,
    timeline_bp,
)


def _configure_logging(app: Flask) -> None:
    log_path = Config.BASE_DIR / "forensic_app.log"
    handler = RotatingFileHandler(log_path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    handler.setFormatter(formatter)
    handler.setLevel(logging.INFO)
    if not app.logger.handlers:
        app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)


def create_app(test_config: dict | None = None) -> Flask:
    """Application factory initializing configuration, SQLite DB, and Blueprints."""
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).resolve().parent / "templates"),
        static_folder=str(Path(__file__).resolve().parent / "static"),
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    Config.ensure_directories()
    _configure_logging(app)

    db_uri = app.config.get("SQLALCHEMY_DATABASE_URI")
    init_db(db_uri)

    # Register blueprints
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(timeline_bp)
    app.register_blueprint(anomalies_bp)
    app.register_blueprint(correlations_bp)
    app.register_blueprint(reports_bp)

    @app.context_processor
    def inject_globals():
        return {
            "app_name": Config.APP_NAME,
            "app_tagline": Config.APP_TAGLINE,
            "app_version": Config.APP_VERSION,
            "investigator_name": flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME,
            "case_reference": flask_session.get("case_reference") or "CASE-LOCAL-001",
            "pin_enabled": bool(Config.APP_ACCESS_PIN),
        }

    @app.before_request
    def enforce_optional_pin_gate():
        if not Config.APP_ACCESS_PIN:
            return None
        if request.endpoint in ("dashboard.login", "static"):
            return None
        if not flask_session.get("authenticated"):
            if request.path.startswith("/api/"):
                return jsonify({"status": "error", "message": "Investigator authentication required."}), 401
            return redirect(url_for("dashboard.login"))
        return None

    @app.teardown_appcontext
    def remove_db_session(_exc=None):
        SessionLocal.remove()

    @app.errorhandler(RequestEntityTooLarge)
    def handle_file_too_large(_err):
        msg = f"Uploaded payload exceeds the maximum limit of {Config.MAX_UPLOAD_SIZE_MB} MB."
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "message": msg}), 413
        return render_template("error.html", message=msg, code=413), 413

    @app.errorhandler(404)
    def handle_404(_err):
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "message": "Resource not found."}), 404
        return render_template("error.html", message="Requested forensic resource was not found.", code=404), 404

    @app.errorhandler(500)
    def handle_500(err):
        app.logger.exception("Unhandled server error: %s", err)
        if request.path.startswith("/api/"):
            return jsonify({"status": "error", "message": "Internal server error."}), 500
        return render_template("error.html", message="An unexpected server error occurred.", code=500), 500

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
