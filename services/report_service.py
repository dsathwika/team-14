
"""Report generation orchestration and Supabase Storage persistence."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from config import Config
from core.evidence_integrity import calculate_sha256
from core.timeline_engine import query_timeline_events
from database.models import Evidence, InvestigationReport
from reports.report_generator import generate_csv_export, generate_pdf_report
from services.event_service import (
    get_dashboard_stats,
    query_anomalies,
    query_correlations,
)
from services.evidence_service import log_audit
from services.storage_service import upload_file, delete_file


def _report_uid() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"RPT-{stamp}-{uuid.uuid4().hex[:6].upper()}"


def _persist_report(
    session: Session,
    *,
    report_uid: str,
    title: str,
    report_format: str,
    report_scope: str,
    local_path: Path,
    investigator_name: str,
    investigator_notes: str | None,
    include_demo: bool,
) -> InvestigationReport:
    """Upload generated report and create its database record."""

    if not local_path.is_file():
        raise FileNotFoundError(f"Generated report missing: {local_path}")

    sha256 = calculate_sha256(local_path)
    file_size = local_path.stat().st_size

    extension = local_path.suffix.lower()
    content_type = (
        mimetypes.guess_type(local_path.name)[0]
        or "application/octet-stream"
    )

    object_key = f"reports/{report_uid}{extension}"

    uploaded = False

    try:
        upload_file(local_path, object_key, content_type)
        uploaded = True

        report = InvestigationReport(
            report_uid=report_uid,
            title=title,
            report_format=report_format,
            report_scope=report_scope,
            file_path=object_key,
            file_size=file_size,
            sha256_hash=sha256,
            investigator_name=investigator_name,
            investigator_notes=investigator_notes,
            include_demo=include_demo,
        )

        session.add(report)
        session.flush()

        return report

    except Exception:
        if uploaded:
            try:
                delete_file(object_key)
            except Exception:
                pass
        raise


def create_pdf_investigation_report(
    session: Session,
    *,
    title: str,
    investigator_name: str,
    investigator_notes: str | None = None,
    include_demo: bool = True,
    reports_folder: Path | None = None,
) -> InvestigationReport:
    """Generate a PDF report and persist it in private Storage."""

    demo_mode = "all" if include_demo else "uploaded"
    stats = get_dashboard_stats(session, demo_mode=demo_mode)

    ev_query = session.query(Evidence).order_by(
        Evidence.upload_date.desc()
    )

    if not include_demo:
        ev_query = ev_query.filter(Evidence.is_demo.is_(False))

    evidences = [
        {
            "evidence_uid": e.evidence_uid,
            "original_filename": e.original_filename,
            "source_type": e.source_type,
            "file_size": e.file_size,
            "sha256_hash": e.sha256_hash,
            "integrity_status": e.integrity_status,
            "processed_records": e.processed_records,
            "rejected_records": e.rejected_records,
            "is_demo": e.is_demo,
        }
        for e in ev_query.all()
    ]

    timeline_data = query_timeline_events(
        session,
        demo_mode=demo_mode,
        sort_order="asc",
        page=1,
        per_page=100,
    )

    anomalies_data = query_anomalies(
        session,
        demo_mode=demo_mode,
    )

    corr_data = query_correlations(
        session,
        demo_mode=demo_mode,
    )

    report_uid = _report_uid()
    out_dir = (reports_folder or Config.REPORTS_FOLDER).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    out_path = out_dir / f"{report_uid}.pdf"

    generate_pdf_report(
        out_path,
        title=title,
        app_name=Config.APP_NAME,
        investigator_name=investigator_name,
        investigator_notes=investigator_notes,
        summary_stats=stats,
        evidences=evidences,
        timeline_events=timeline_data["events"],
        anomalies=anomalies_data["anomalies"],
        correlations=corr_data["groups"],
        include_demo=include_demo,
    )

    report = _persist_report(
        session,
        report_uid=report_uid,
        title=title,
        report_format="PDF",
        report_scope="FULL_INVESTIGATION",
        local_path=out_path,
        investigator_name=investigator_name,
        investigator_notes=investigator_notes,
        include_demo=include_demo,
    )

    log_audit(
        session,
        action="PDF_REPORT_GENERATED",
        actor=investigator_name,
        target_type="InvestigationReport",
        target_id=report_uid,
        details=(
            f"Generated PDF report '{title}' "
            f"({report.file_size} bytes, "
            f"SHA-256: {report.sha256_hash[:16]}...)."
        ),
    )

    session.flush()
    return report


def create_csv_investigation_export(
    session: Session,
    *,
    export_type: str,
    investigator_name: str,
    include_demo: bool = True,
    filters: dict[str, Any] | None = None,
    reports_folder: Path | None = None,
) -> InvestigationReport:
    """Generate a CSV export and persist it in private Storage."""

    demo_mode = "all" if include_demo else "uploaded"
    flt = filters or {}

    rows: list[dict[str, Any]] = []
    cols: list[str] | None = None

    if export_type in ("all_events", "filtered_timeline"):
        tl = query_timeline_events(
            session,
            start_time=flt.get("start_time"),
            end_time=flt.get("end_time"),
            evidence_id=(
                int(flt["evidence_id"])
                if flt.get("evidence_id")
                else None
            ),
            source_type=flt.get("source_type"),
            operating_system=flt.get("operating_system"),
            event_type=flt.get("event_type"),
            severity=flt.get("severity"),
            username=flt.get("username"),
            ip_address=flt.get("ip_address"),
            hostname=flt.get("hostname"),
            timestamp_status=flt.get("timestamp_status"),
            search=flt.get("search"),
            demo_mode=demo_mode,
            sort_order=flt.get("sort_order", "asc"),
            page=1,
            per_page=500,
        )

        rows = tl["events"]

        cols = [
            "event_uid",
            "evidence_id",
            "source_filename",
            "source_type",
            "operating_system",
            "event_type",
            "original_timestamp",
            "normalized_timestamp_iso",
            "original_timezone",
            "timezone_known",
            "timestamp_status",
            "severity",
            "username",
            "ip_address",
            "hostname",
            "process_name",
            "process_id",
            "event_description",
            "is_demo",
        ]

    elif export_type == "anomalies":
        anm = query_anomalies(session, demo_mode=demo_mode)
        rows = anm["anomalies"]

        cols = [
            "anomaly_uid",
            "event_uid",
            "source_filename",
            "anomaly_category",
            "severity",
            "observed_timestamp",
            "comparison_timestamp",
            "time_difference_seconds",
            "detection_rule",
            "verification_status",
            "explanation",
            "recommended_verification",
            "investigator_notes",
        ]

    elif export_type == "correlations":
        cor = query_correlations(session, demo_mode=demo_mode)

        rows = [
            {
                "correlation_uid": g["correlation_uid"],
                "applied_rule": g["applied_rule"],
                "primary_identifier_type": g["primary_identifier_type"],
                "primary_identifier_value": g["primary_identifier_value"],
                "source_filenames": "; ".join(g["source_filenames"]),
                "event_count": g["event_count"],
                "time_window_seconds": g["time_window_seconds"],
                "time_span_seconds": g["time_span_seconds"],
                "timestamp_reliability": g["timestamp_reliability"],
                "explanation": g["explanation"],
                "confidence_note": g["confidence_note"],
                "investigator_status": g["investigator_status"],
            }
            for g in cor["groups"]
        ]

    elif export_type == "evidence_inventory":
        q = session.query(Evidence).order_by(
            Evidence.upload_date.desc()
        )

        if not include_demo:
            q = q.filter(Evidence.is_demo.is_(False))

        rows = [
            {
                "evidence_uid": e.evidence_uid,
                "original_filename": e.original_filename,
                "source_type": e.source_type,
                "operating_system": e.operating_system,
                "file_size": e.file_size,
                "sha256_hash": e.sha256_hash,
                "integrity_status": e.integrity_status,
                "processing_status": e.processing_status,
                "processed_records": e.processed_records,
                "rejected_records": e.rejected_records,
                "upload_date": e.upload_date.strftime(
                    "%Y-%m-%d %H:%M:%S UTC"
                ),
                "is_demo": e.is_demo,
            }
            for e in q.all()
        ]

    else:
        raise ValueError(
            f"Unsupported CSV export type: '{export_type}'."
        )

    report_uid = _report_uid()
    out_dir = (reports_folder or Config.REPORTS_FOLDER).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    out_path = out_dir / f"{report_uid}_{export_type}.csv"

    generate_csv_export(out_path, rows, cols)

    report = _persist_report(
        session,
        report_uid=report_uid,
        title=f"CSV Export - {export_type}",
        report_format="CSV",
        report_scope=export_type.upper(),
        local_path=out_path,
        investigator_name=investigator_name,
        investigator_notes=json.dumps(flt) if flt else None,
        include_demo=include_demo,
    )

    log_audit(
        session,
        action="CSV_EXPORT_GENERATED",
        actor=investigator_name,
        target_type="InvestigationReport",
        target_id=report_uid,
        details=(
            f"Generated CSV export '{export_type}' "
            f"with {len(rows)} row(s)."
        ),
    )

    session.flush()
    return report
