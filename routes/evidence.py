
"""Evidence management, upload, integrity verification, and demo dataset routes."""

from __future__ import annotations

import json
import logging
from pathlib import Path

from flask import Blueprint, jsonify, render_template, request, session as flask_session

from config import Config
from database.db import SessionLocal
from database.models import Event, Evidence, ProcessingLog
from services.evidence_service import (
    clear_demo_dataset,
    cleanup_pending_storage_uploads,
    cleanup_storage_upload_keys,
    confirm_pending_storage_uploads,
    discard_pending_storage_deletes,
    finalize_pending_storage_deletes,
    ingest_evidence_file,
    load_sample_dataset,
    log_audit,
    verify_evidence_hash,
)

logger = logging.getLogger(__name__)

evidence_bp = Blueprint("evidence", __name__)


def _actor() -> str:
    return flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME


def _serialize_evidence(ev: Evidence) -> dict:
    try:
        metadata = json.loads(ev.metadata_json) if ev.metadata_json else {}
    except json.JSONDecodeError:
        metadata = {}

    return {
        "id": ev.id,
        "evidence_uid": ev.evidence_uid,
        "original_filename": ev.original_filename,
        "stored_filename": ev.stored_filename,
        "file_extension": ev.file_extension,
        "source_type": ev.source_type,
        "operating_system": ev.operating_system,
        "file_size": ev.file_size,
        "sha256_hash": ev.sha256_hash,
        "hash_verified_at": (
            ev.hash_verified_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if ev.hash_verified_at else None
        ),
        "integrity_status": ev.integrity_status,
        "upload_date": ev.upload_date.strftime("%Y-%m-%d %H:%M:%S UTC"),
        "processing_status": ev.processing_status,
        "total_records": ev.total_records,
        "processed_records": ev.processed_records,
        "rejected_records": ev.rejected_records,
        "is_demo": ev.is_demo,
        "error_summary": ev.error_summary,
        "metadata": metadata,
    }


@evidence_bp.route("/evidence")
def evidence_list_page():
    """Evidence management list view."""
    return render_template("evidence.html")


@evidence_bp.route("/evidence/upload")
def upload_page():
    """Evidence upload view."""
    return render_template(
        "upload.html",
        allowed_extensions=sorted(Config.ALLOWED_EXTENSIONS),
        max_upload_mb=Config.MAX_UPLOAD_SIZE_MB,
    )


@evidence_bp.route("/evidence/<int:evidence_id>")
def evidence_details_page(evidence_id: int):
    """Detailed view for an individual evidence item."""
    db = SessionLocal()

    try:
        ev = db.query(Evidence).filter(
            Evidence.id == evidence_id
        ).first()

        if not ev:
            return render_template(
                "error.html",
                message=f"Evidence #{evidence_id} not found.",
                code=404,
            ), 404

        ev_data = _serialize_evidence(ev)

        logs = (
            db.query(ProcessingLog)
            .filter(ProcessingLog.evidence_id == ev.id)
            .order_by(ProcessingLog.id.asc())
            .all()
        )

        sample_events = (
            db.query(Event)
            .filter(Event.evidence_id == ev.id)
            .order_by(
                Event.normalized_timestamp.asc().nullslast(),
                Event.id.asc(),
            )
            .limit(25)
            .all()
        )

        return render_template(
            "evidence_details.html",
            evidence=ev_data,
            processing_logs=[
                {
                    "stage": log.stage,
                    "status": log.status,
                    "record_reference": log.record_reference,
                    "message": log.message,
                    "raw_snippet": log.raw_snippet,
                    "created_at": log.created_at.strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    ),
                }
                for log in logs
            ],
            sample_events=[
                {
                    "id": event.id,
                    "event_uid": event.event_uid,
                    "event_type": event.event_type,
                    "original_timestamp": event.original_timestamp,
                    "normalized_timestamp_iso": (
                        event.normalized_timestamp_iso
                    ),
                    "timestamp_status": event.timestamp_status,
                    "severity": event.severity,
                    "event_description": event.event_description,
                }
                for event in sample_events
            ],
        )

    finally:
        db.close()


@evidence_bp.route("/api/evidence", methods=["GET"])
def api_list_evidence():
    """List all evidence records."""
    demo_mode = request.args.get("demo_mode", "all")
    db = SessionLocal()

    try:
        q = db.query(Evidence).order_by(
            Evidence.upload_date.desc()
        )

        if demo_mode == "uploaded":
            q = q.filter(Evidence.is_demo.is_(False))
        elif demo_mode == "demo":
            q = q.filter(Evidence.is_demo.is_(True))

        items = [_serialize_evidence(ev) for ev in q.all()]

        return jsonify({
            "status": "ok",
            "evidence": items,
        })

    finally:
        db.close()


@evidence_bp.route("/api/evidence/upload", methods=["POST"])
def api_upload_evidence():
    """Upload and process one or more evidence files."""

    files = (
        request.files.getlist("files")
        or request.files.getlist("file")
    )

    if not files or all(not f.filename for f in files):
        return jsonify({
            "status": "error",
            "message": "No files selected for upload.",
        }), 400

    include_meta = (
        request.form.get(
            "include_metadata_events", "true"
        ).lower() == "true"
    )

    db = SessionLocal()
    results = []
    errors = []

    try:
        for file_obj in files:

            if not file_obj or not file_obj.filename:
                continue

            pending_before = set(
                db.info.get("pending_storage_uploads", [])
            )

            try:
                logger.info(
                    "Starting evidence ingestion: %s",
                    file_obj.filename,
                )

                # Each file gets an independent database savepoint.
                with db.begin_nested():
                    ev = ingest_evidence_file(
                        db,
                        file_storage=file_obj,
                        actor=_actor(),
                        is_demo=False,
                        include_metadata_events=include_meta,
                        auto_analyze=False,
                    )
                    serialized = _serialize_evidence(ev)

                results.append(serialized)

                logger.info(
                    "Evidence ingestion completed: %s (ID: %s)",
                    ev.original_filename,
                    ev.id,
                )

            except Exception as exc:
                logger.exception(
                    "Evidence ingestion failed for file: %s",
                    file_obj.filename,
                )

                pending_after = db.info.get(
                    "pending_storage_uploads", []
                )
                failed_keys = [
                    key for key in pending_after
                    if key not in pending_before
                ]

                cleanup_errors = cleanup_storage_upload_keys(
                    db,
                    failed_keys,
                )
                if cleanup_errors:
                    logger.error(
                        "Failed-file Storage cleanup errors: %s",
                        cleanup_errors,
                    )

                errors.append({
                    "filename": file_obj.filename,
                    "error": str(exc),
                })

        logger.info("Committing evidence upload transaction.")

        db.commit()
        confirm_pending_storage_uploads(db)

        status_code = (
            201 if results and not errors
            else 207 if results and errors
            else 400
        )

        return (
            jsonify({
                "status": "ok" if results else "error",
                "uploaded": results,
                "errors": errors,
                "message": (
                    f"Processed {len(results)} file(s)"
                    + (
                        f" with {len(errors)} failure(s)."
                        if errors
                        else " successfully."
                    )
                ),
            }),
            status_code,
        )

    except Exception:
        logger.exception(
            "CRITICAL: Unexpected failure in evidence upload API. "
            "Check ingestion, anomaly detection, correlation, "
            "and database commit operations."
        )

        db.rollback()
        cleanup_errors = cleanup_pending_storage_uploads(db)
        discard_pending_storage_deletes(db)
        if cleanup_errors:
            logger.error("Storage rollback cleanup errors: %s", cleanup_errors)

        return jsonify({
            "status": "error",
            "message": (
                "Unexpected error while processing uploaded evidence."
            ),
        }), 500

    finally:
        db.close()


@evidence_bp.route(
    "/api/evidence/<int:evidence_id>",
    methods=["GET"],
)
def api_get_evidence(evidence_id: int):
    """Get detailed evidence metadata and processing logs."""

    db = SessionLocal()

    try:
        ev = db.query(Evidence).filter(
            Evidence.id == evidence_id
        ).first()

        if not ev:
            return jsonify({
                "status": "error",
                "message": "Evidence not found.",
            }), 404

        logs = (
            db.query(ProcessingLog)
            .filter(ProcessingLog.evidence_id == ev.id)
            .order_by(ProcessingLog.id.asc())
            .all()
        )

        return jsonify({
            "status": "ok",
            "evidence": _serialize_evidence(ev),
            "processing_logs": [
                {
                    "stage": log.stage,
                    "status": log.status,
                    "record_reference": log.record_reference,
                    "message": log.message,
                    "raw_snippet": log.raw_snippet,
                    "created_at": log.created_at.strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    ),
                }
                for log in logs
            ],
        })

    finally:
        db.close()


@evidence_bp.route(
    "/api/evidence/<int:evidence_id>/verify",
    methods=["POST"],
)
def api_verify_evidence(evidence_id: int):
    """Recalculate SHA-256 hash and compare against stored digest."""

    db = SessionLocal()

    try:
        ev = db.query(Evidence).filter(
            Evidence.id == evidence_id
        ).first()

        if not ev:
            return jsonify({
                "status": "error",
                "message": "Evidence not found.",
            }), 404

        result = verify_evidence_hash(
            db,
            ev,
            actor=_actor(),
        )

        db.commit()

        return jsonify({
            "status": "ok",
            "verification": {
                "verified": result["verified"],
                "status": result["status"],
                "expected_sha256": result["expected_sha256"],
                "actual_sha256": result["actual_sha256"],
                "checked_at": result["checked_at"].strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
                "message": result["message"],
            },
        })

    except Exception:
        logger.exception(
            "Evidence integrity verification failed. ID: %s",
            evidence_id,
        )

        db.rollback()

        return jsonify({
            "status": "error",
            "message": "Failed to verify evidence integrity.",
        }), 500

    finally:
        db.close()


@evidence_bp.route(
    "/api/evidence/<int:evidence_id>",
    methods=["DELETE"],
)
def api_delete_evidence(evidence_id: int):
    """Delete an evidence record and refresh analysis."""

    db = SessionLocal()

    try:
        ev = db.query(Evidence).filter(
            Evidence.id == evidence_id
        ).first()

        if not ev:
            return jsonify({
                "status": "error",
                "message": "Evidence not found.",
            }), 404

        uid = ev.evidence_uid
        fname = ev.original_filename

        for path_string in (ev.original_path, ev.working_path):
            if path_string:
                from services.evidence_service import queue_storage_delete_after_commit
                queue_storage_delete_after_commit(db, path_string)

        db.delete(ev)
        db.flush()

        from core.anomaly_detector import run_anomaly_detection
        from core.correlation_engine import (
            run_cross_source_correlation,
        )

        run_anomaly_detection(
            db,
            reference_time_utc=(
                Config.get_investigation_reference_time()
            ),
            clock_discrepancy_threshold_seconds=(
                Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS
            ),
        )

        run_cross_source_correlation(
            db,
            time_window_minutes=(
                Config.DEFAULT_CORRELATION_WINDOW_MINUTES
            ),
        )

        log_audit(
            db,
            action="EVIDENCE_DELETED",
            actor=_actor(),
            target_type="Evidence",
            target_id=uid,
            details=(
                f"Deleted evidence '{fname}' ({uid}) "
                "and refreshed timeline analysis."
            ),
        )

        db.commit()
        deletion_errors = finalize_pending_storage_deletes(db)
        if deletion_errors:
            logger.error("Post-commit evidence file cleanup errors: %s", deletion_errors)

        return jsonify({
            "status": "ok",
            "message": f"Deleted evidence {uid}.",
        })

    except Exception:
        logger.exception(
            "Evidence deletion failed. ID: %s",
            evidence_id,
        )

        db.rollback()
        discard_pending_storage_deletes(db)

        return jsonify({
            "status": "error",
            "message": "Failed to delete evidence.",
        }), 500

    finally:
        db.close()


@evidence_bp.route("/api/demo/load", methods=["POST"])
def api_load_demo():
    """Load synthetic demonstration evidence dataset."""

    db = SessionLocal()

    try:
        summary = load_sample_dataset(
            db,
            actor=_actor(),
        )

        db.commit()
        confirm_pending_storage_uploads(db)

        return jsonify({
            "status": "ok",
            "summary": summary,
        })

    except Exception as exc:
        logger.exception("Failed to load demonstration dataset.")

        db.rollback()
        cleanup_errors = cleanup_pending_storage_uploads(db)
        discard_pending_storage_deletes(db)
        if cleanup_errors:
            logger.error("Demo rollback Storage cleanup errors: %s", cleanup_errors)

        return jsonify({
            "status": "error",
            "message": str(exc),
        }), 500

    finally:
        db.close()


@evidence_bp.route("/api/demo/clear", methods=["POST"])
def api_clear_demo():
    """Clear demonstration dataset while preserving user uploads."""

    db = SessionLocal()

    try:
        removed = clear_demo_dataset(
            db,
            actor=_actor(),
        )

        db.commit()
        deletion_errors = finalize_pending_storage_deletes(db)
        if deletion_errors:
            logger.error("Demo cleanup errors: %s", deletion_errors)

        return jsonify({
            "status": "ok",
            "removed_count": removed,
        })

    except Exception:
        logger.exception("Failed to clear demonstration dataset.")

        db.rollback()

        return jsonify({
            "status": "error",
            "message": "Failed to clear demonstration dataset.",
        }), 500

    finally:
        db.close()
