"""Timestamp anomaly analysis routes."""

from __future__ import annotations

from datetime import datetime, timezone
from flask import Blueprint, jsonify, render_template, request, session as flask_session

from config import Config
from core.anomaly_detector import run_anomaly_detection
from database.db import SessionLocal
from database.models import Evidence, TimestampAnomaly
from services.event_service import query_anomalies
from services.evidence_service import log_audit

anomalies_bp = Blueprint("anomalies", __name__)


def _actor() -> str:
    return flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME


@anomalies_bp.route("/anomalies")
def anomalies_page():
    """Timestamp anomaly analysis dashboard page."""
    db = SessionLocal()
    try:
        evidences = db.query(Evidence.id, Evidence.evidence_uid, Evidence.original_filename).order_by(Evidence.id.desc()).all()
    finally:
        db.close()
    return render_template(
        "anomalies.html",
        evidences=[{"id": e.id, "uid": e.evidence_uid, "filename": e.original_filename} for e in evidences],
        default_threshold=Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS,
    )


@anomalies_bp.route("/api/anomalies", methods=["GET"])
def api_list_anomalies():
    """Query detected timestamp anomalies."""
    db = SessionLocal()
    try:
        ev_id_raw = request.args.get("evidence_id")
        ev_id = int(ev_id_raw) if ev_id_raw and ev_id_raw.isdigit() else None
        data = query_anomalies(
            db,
            evidence_id=ev_id,
            category=request.args.get("category"),
            severity=request.args.get("severity"),
            verification_status=request.args.get("verification_status"),
            demo_mode=request.args.get("demo_mode", "all"),
        )
        return jsonify({"status": "ok", "data": data})
    finally:
        db.close()


@anomalies_bp.route("/api/anomalies/run", methods=["POST"])
def api_run_anomalies():
    """Re-run rule-based anomaly detection with optional parameters."""
    payload = request.get_json(silent=True) or {}
    threshold = int(payload.get("clock_discrepancy_threshold_seconds") or Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS)
    ref_raw = payload.get("reference_time_utc")
    ref_time = Config.get_investigation_reference_time()
    if ref_raw:
        try:
            parsed = datetime.fromisoformat(str(ref_raw).replace("Z", "+00:00"))
            ref_time = parsed.astimezone(timezone.utc) if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            return jsonify({"status": "error", "message": "Invalid reference_time_utc format. Use ISO 8601."}), 400

    db = SessionLocal()
    try:
        findings = run_anomaly_detection(
            db,
            reference_time_utc=ref_time,
            clock_discrepancy_threshold_seconds=max(10, threshold),
        )
        log_audit(
            db,
            action="ANOMALY_DETECTION_RUN",
            actor=_actor(),
            target_type="System",
            target_id="ANOMALY_ENGINE",
            details=f"Executed anomaly detection (threshold={threshold}s); detected {len(findings)} indicator(s).",
        )
        db.commit()
        return jsonify({"status": "ok", "detected_count": len(findings)})
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to execute anomaly detection."}), 500
    finally:
        db.close()


@anomalies_bp.route("/api/anomalies/<int:anomaly_id>", methods=["PATCH"])
def api_update_anomaly(anomaly_id: int):
    """Allow investigator to record verification status and notes on a finding."""
    payload = request.get_json(silent=True) or {}
    allowed_statuses = {"UNVERIFIED", "CONFIRMED", "EXPLAINED", "FALSE_POSITIVE"}
    new_status = str(payload.get("verification_status") or "").upper()
    notes = payload.get("investigator_notes")

    db = SessionLocal()
    try:
        anm = db.query(TimestampAnomaly).filter(TimestampAnomaly.id == anomaly_id).first()
        if not anm:
            return jsonify({"status": "error", "message": "Anomaly record not found."}), 404
        if new_status:
            if new_status not in allowed_statuses:
                return jsonify({"status": "error", "message": "Invalid verification status."}), 400
            anm.verification_status = new_status
        if notes is not None:
            anm.investigator_notes = str(notes).strip()

        log_audit(
            db,
            action="ANOMALY_REVIEWED",
            actor=_actor(),
            target_type="TimestampAnomaly",
            target_id=anm.anomaly_uid,
            details=f"Updated verification status to {anm.verification_status}.",
        )
        db.commit()
        return jsonify({"status": "ok", "anomaly_uid": anm.anomaly_uid, "verification_status": anm.verification_status})
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to update anomaly review."}), 500
    finally:
        db.close()
