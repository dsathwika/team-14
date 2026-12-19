"""Cross-source event correlation routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request, session as flask_session

from config import Config
from core.correlation_engine import run_cross_source_correlation
from database.db import SessionLocal
from database.models import CorrelationGroup
from services.event_service import query_correlations
from services.evidence_service import log_audit

correlations_bp = Blueprint("correlations", __name__)


def _actor() -> str:
    return flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME


@correlations_bp.route("/correlations")
def correlations_page():
    """Cross-source correlation dashboard page."""
    return render_template(
        "correlations.html",
        default_window_minutes=Config.DEFAULT_CORRELATION_WINDOW_MINUTES,
    )


@correlations_bp.route("/api/correlations", methods=["GET"])
def api_list_correlations():
    """Return correlation groups and relationship graph payload."""
    db = SessionLocal()
    try:
        data = query_correlations(
            db,
            rule=request.args.get("rule"),
            identifier=request.args.get("identifier"),
            reliability=request.args.get("reliability"),
            demo_mode=request.args.get("demo_mode", "all"),
        )
        return jsonify({"status": "ok", "data": data})
    finally:
        db.close()


@correlations_bp.route("/api/correlations/run", methods=["POST"])
def api_run_correlations():
    """Execute correlation engine with configurable time window."""
    payload = request.get_json(silent=True) or {}
    try:
        window_minutes = int(payload.get("time_window_minutes") or Config.DEFAULT_CORRELATION_WINDOW_MINUTES)
    except (TypeError, ValueError):
        return jsonify({"status": "error", "message": "time_window_minutes must be an integer."}), 400

    window_minutes = max(1, min(window_minutes, 1440))
    db = SessionLocal()
    try:
        groups = run_cross_source_correlation(db, time_window_minutes=window_minutes)
        log_audit(
            db,
            action="CORRELATION_RUN",
            actor=_actor(),
            target_type="System",
            target_id="CORRELATION_ENGINE",
            details=f"Executed cross-source correlation (window={window_minutes}m); found {len(groups)} group(s).",
        )
        db.commit()
        return jsonify({"status": "ok", "group_count": len(groups), "time_window_minutes": window_minutes})
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to execute correlation engine."}), 500
    finally:
        db.close()


@correlations_bp.route("/api/correlations/<int:group_id>", methods=["PATCH"])
def api_update_correlation(group_id: int):
    """Update investigator review status/notes for a correlation group."""
    payload = request.get_json(silent=True) or {}
    allowed = {"NEEDS_REVIEW", "VERIFIED_RELATED", "COINCIDENTAL", "DISMISSED"}
    new_status = str(payload.get("investigator_status") or "").upper()
    notes = payload.get("investigator_notes")

    db = SessionLocal()
    try:
        grp = db.query(CorrelationGroup).filter(CorrelationGroup.id == group_id).first()
        if not grp:
            return jsonify({"status": "error", "message": "Correlation group not found."}), 404
        if new_status:
            if new_status not in allowed:
                return jsonify({"status": "error", "message": "Invalid status."}), 400
            grp.investigator_status = new_status
        if notes is not None:
            grp.investigator_notes = str(notes).strip()
        log_audit(
            db,
            action="CORRELATION_REVIEWED",
            actor=_actor(),
            target_type="CorrelationGroup",
            target_id=grp.correlation_uid,
            details=f"Updated correlation review status to {grp.investigator_status}.",
        )
        db.commit()
        return jsonify({"status": "ok", "correlation_uid": grp.correlation_uid, "investigator_status": grp.investigator_status})
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to update correlation group."}), 500
    finally:
        db.close()
