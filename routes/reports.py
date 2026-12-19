"""PDF and CSV forensic investigation report routes."""

from __future__ import annotations

from pathlib import Path
from flask import Blueprint, jsonify, render_template, request, send_file, session as flask_session

from config import Config
from database.db import SessionLocal
from database.models import InvestigationReport
from services.report_service import create_csv_investigation_export, create_pdf_investigation_report

reports_bp = Blueprint("reports", __name__)


def _actor() -> str:
    return flask_session.get("investigator_name") or Config.INVESTIGATOR_NAME


def _serialize_report(r: InvestigationReport) -> dict:
    return {
        "id": r.id,
        "report_uid": r.report_uid,
        "title": r.title,
        "report_format": r.report_format,
        "report_scope": r.report_scope,
        "file_size": r.file_size,
        "sha256_hash": r.sha256_hash,
        "investigator_name": r.investigator_name,
        "investigator_notes": r.investigator_notes,
        "include_demo": r.include_demo,
        "created_at": r.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
    }


@reports_bp.route("/reports")
def reports_page():
    """Investigation reports page."""
    return render_template("reports.html", default_investigator=_actor())


@reports_bp.route("/api/reports", methods=["GET"])
def api_list_reports():
    """List generated PDF and CSV reports."""
    db = SessionLocal()
    try:
        items = db.query(InvestigationReport).order_by(InvestigationReport.created_at.desc()).all()
        return jsonify({"status": "ok", "reports": [_serialize_report(r) for r in items]})
    finally:
        db.close()


@reports_bp.route("/api/reports/pdf", methods=["POST"])
def api_generate_pdf():
    """Generate a PDF forensic investigation report."""
    payload = request.get_json(silent=True) or {}
    title = (payload.get("title") or "Digital Forensic Timeline Investigation Report").strip()
    investigator_name = (payload.get("investigator_name") or _actor()).strip()
    notes = payload.get("investigator_notes")
    include_demo = bool(payload.get("include_demo", True))

    db = SessionLocal()
    try:
        report = create_pdf_investigation_report(
            db,
            title=title,
            investigator_name=investigator_name,
            investigator_notes=notes,
            include_demo=include_demo,
        )
        db.commit()
        return jsonify({"status": "ok", "report": _serialize_report(report)}), 201
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to generate PDF report."}), 500
    finally:
        db.close()


@reports_bp.route("/api/reports/csv", methods=["POST"])
def api_generate_csv():
    """Generate a CSV forensic export."""
    payload = request.get_json(silent=True) or {}
    export_type = (payload.get("export_type") or "all_events").strip()
    investigator_name = (payload.get("investigator_name") or _actor()).strip()
    include_demo = bool(payload.get("include_demo", True))
    filters = payload.get("filters") if isinstance(payload.get("filters"), dict) else {}

    db = SessionLocal()
    try:
        report = create_csv_investigation_export(
            db,
            export_type=export_type,
            investigator_name=investigator_name,
            include_demo=include_demo,
            filters=filters,
        )
        db.commit()
        return jsonify({"status": "ok", "report": _serialize_report(report)}), 201
    except ValueError as exc:
        db.rollback()
        return jsonify({"status": "error", "message": str(exc)}), 400
    except Exception:
        db.rollback()
        return jsonify({"status": "error", "message": "Failed to generate CSV export."}), 500
    finally:
        db.close()


@reports_bp.route("/api/reports/<int:report_id>/download", methods=["GET"])
def api_download_report(report_id: int):
    """Download a generated PDF or CSV report safely."""
    db = SessionLocal()
    try:
        report = db.query(InvestigationReport).filter(InvestigationReport.id == report_id).first()
        if not report:
            return jsonify({"status": "error", "message": "Report not found."}), 404
        path = Path(report.file_path).resolve()
        reports_dir = Config.REPORTS_FOLDER.resolve()
        if not path.is_relative_to(reports_dir) or not path.is_file():
            return jsonify({"status": "error", "message": "Report file is missing on disk."}), 404
        return send_file(path, as_attachment=True, download_name=path.name)
    finally:
        db.close()
