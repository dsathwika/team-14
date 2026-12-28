"""Dashboard, investigator entry, settings, and audit routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, redirect, render_template, request, session as flask_session, url_for

from config import Config
from database.db import SessionLocal, get_engine
from database.models import AuditLog
from services.event_service import get_dashboard_stats
from services.evidence_service import log_audit

dashboard_bp = Blueprint("dashboard", __name__)


def get_current_actor() -> str:
    return flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME


@dashboard_bp.route("/login", methods=["GET", "POST"])
def login():
    """Local investigator entry / session profile page."""
    error = None
    if request.method == "POST":
        name = (request.form.get("investigator_name") or "").strip() or Config.INVESTIGATOR_NAME
        role = (request.form.get("investigator_role") or "Digital Forensic Investigator").strip()
        case_ref = (request.form.get("case_reference") or "CASE-LOCAL-001").strip()
        pin = (request.form.get("access_pin") or "").strip()

        if Config.APP_ACCESS_PIN and pin != Config.APP_ACCESS_PIN:
            error = "Invalid investigator access PIN."
        else:
            flask_session["authenticated"] = True
            flask_session["investigator_name"] = name
            flask_session["investigator_role"] = role
            flask_session["case_reference"] = case_ref

            db = SessionLocal()
            try:
                log_audit(
                    db,
                    action="INVESTIGATOR_SESSION_STARTED",
                    actor=name,
                    target_type="Session",
                    target_id=case_ref,
                    details=f"Investigator '{name}' ({role}) opened session for {case_ref}.",
                )
                db.commit()
            finally:
                db.close()
            return redirect(url_for("dashboard.index"))

    return render_template(
        "login.html",
        error=error,
        pin_required=bool(Config.APP_ACCESS_PIN),
        current_name=get_current_actor(),
        current_role=flask_session.get("investigator_role", "Digital Forensic Investigator"),
        current_case=flask_session.get("case_reference", "CASE-LOCAL-001"),
    )


@dashboard_bp.route("/logout", methods=["POST"])
def logout():
    """Clear local investigator session."""
    flask_session.clear()
    return redirect(url_for("dashboard.login"))


@dashboard_bp.route("/")
def index():
    """Main forensic investigation dashboard."""
    return render_template("dashboard.html")


@dashboard_bp.route("/settings")
def settings():
    """Application settings, forensic methodology, and audit log view."""
    db = SessionLocal()
    try:
        logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(50).all()
        audit_items = [
            {
                "action": l.action,
                "actor": l.actor,
                "target_type": l.target_type,
                "target_id": l.target_id,
                "details": l.details,
                "status": l.status,
                "created_at": l.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            for l in logs
        ]
    finally:
        db.close()

    return render_template(
        "settings.html",
        config_info={
            "app_name": Config.APP_NAME,
            "version": Config.APP_VERSION,
            "database_path": str(Config.DATABASE_PATH.name),
            "max_upload_mb": Config.MAX_UPLOAD_SIZE_MB,
            "allowed_extensions": sorted(Config.ALLOWED_EXTENSIONS),
            "correlation_window_minutes": Config.DEFAULT_CORRELATION_WINDOW_MINUTES,
            "clock_discrepancy_threshold_seconds": Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS,
            "reference_time_utc": Config.get_investigation_reference_time().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "investigator_name": get_current_actor(),
        },
        audit_logs=audit_items,
    )


@dashboard_bp.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    """Return live database dashboard statistics and chart datasets."""
    demo_mode = request.args.get("demo_mode", "all")
    db = SessionLocal()
    try:
        data = get_dashboard_stats(db, demo_mode=demo_mode)
        return jsonify({"status": "ok", "data": data})
    finally:
        db.close()


@dashboard_bp.route("/api/audit-logs", methods=["GET"])
def api_audit_logs():
    """Return recent application audit logs."""
    db = SessionLocal()
    try:
        logs = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(100).all()
        return jsonify(
            {
                "status": "ok",
                "logs": [
                    {
                        "id": l.id,
                        "action": l.action,
                        "actor": l.actor,
                        "target_type": l.target_type,
                        "target_id": l.target_id,
                        "details": l.details,
                        "status": l.status,
                        "created_at": l.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                    }
                    for l in logs
                ],
            }
        )
    finally:
        db.close()
