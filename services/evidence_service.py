"""Evidence ingestion, validation, hashing, parsing orchestration, and sample loader."""

from __future__ import annotations

import json
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from config import Config
from core.anomaly_detector import run_anomaly_detection
from core.correlation_engine import run_cross_source_correlation
from core.event_normalizer import build_unified_event
from core.evidence_integrity import calculate_sha256, create_working_copy, verify_file_integrity
from database.models import AuditLog, Event, Evidence, ProcessingLog
from parsers import (
    build_metadata_events,
    extract_file_metadata,
    parse_csv_evidence,
    parse_evtx_evidence,
    parse_linux_log_evidence,
)


def log_audit(
    session: Session,
    *,
    action: str,
    target_type: str,
    target_id: str | None,
    details: str,
    actor: str = "Local Investigator",
    status: str = "SUCCESS",
) -> None:
    """Append an immutable audit log entry."""
    session.add(
        AuditLog(
            action=action,
            actor=actor,
            target_type=target_type,
            target_id=target_id,
            details=details,
            status=status,
        )
    )


def _generate_evidence_uid() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d")
    return f"EVD-{stamp}-{uuid.uuid4().hex[:8].upper()}"


def _infer_source_and_os(ext: str, filename: str) -> tuple[str, str]:
    ext = ext.lower()
    lower_name = filename.lower()
    if ext == "evtx":
        return "windows_evtx", "Windows"
    if ext in ("log", "txt"):
        if "auth" in lower_name or "secure" in lower_name:
            return "linux_auth", "Linux"
        return "linux_syslog", "Linux"
    if ext == "csv":
        return "csv_event_log", "Generic"
    return "file_metadata", "Generic"


def validate_upload_file(file_storage: FileStorage, *, allowed_extensions: set[str], max_bytes: int) -> tuple[str, str, int]:
    """Validate filename, extension, and size before storing."""
    if not file_storage or not file_storage.filename:
        raise ValueError("No file provided.")

    safe_name = secure_filename(Path(file_storage.filename).name)
    if not safe_name or "." not in safe_name:
        raise ValueError(f"Invalid filename '{file_storage.filename}'. Expected a supported file extension.")

    ext = safe_name.rsplit(".", 1)[-1].lower()
    if ext not in allowed_extensions:
        raise ValueError(
            f"Unsupported file extension '.{ext}' for '{safe_name}'. Allowed extensions: {', '.join(sorted(allowed_extensions))}."
        )

    stream = file_storage.stream
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(0)

    if size <= 0:
        raise ValueError(f"Uploaded file '{safe_name}' is empty (0 bytes).")
    if size > max_bytes:
        raise ValueError(
            f"Uploaded file '{safe_name}' ({size} bytes) exceeds maximum limit of {max_bytes // (1024 * 1024)} MB."
        )
    return safe_name, ext, size


def ingest_evidence_file(
    session: Session,
    *,
    source_path: Path | None = None,
    file_storage: FileStorage | None = None,
    original_filename: str | None = None,
    actor: str = "Local Investigator",
    is_demo: bool = False,
    include_metadata_events: bool = True,
    auto_analyze: bool = True,
    upload_folder: Path | None = None,
    processed_folder: Path | None = None,
    allowed_extensions: set[str] | None = None,
    max_bytes: int | None = None,
) -> Evidence:
    """
    Validate, preserve original, hash, copy to working path, parse, normalize,
    and optionally trigger anomaly + correlation engines.
    """
    up_dir = (upload_folder or Config.UPLOAD_FOLDER).resolve()
    proc_dir = (processed_folder or Config.PROCESSED_FOLDER).resolve()
    up_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)

    exts = allowed_extensions or Config.ALLOWED_EXTENSIONS
    max_size = max_bytes or Config.MAX_CONTENT_LENGTH

    if file_storage is not None:
        safe_name, ext, file_size = validate_upload_file(
            file_storage, allowed_extensions=exts, max_bytes=max_size
        )
    elif source_path is not None:
        if not source_path.is_file():
            raise FileNotFoundError(f"Source evidence file not found: {source_path}")
        safe_name = secure_filename(original_filename or source_path.name)
        if not safe_name or "." not in safe_name:
            raise ValueError(f"Invalid filename '{source_path.name}'.")
        ext = safe_name.rsplit(".", 1)[-1].lower()
        if ext not in exts:
            raise ValueError(f"Unsupported file extension '.{ext}'.")
        file_size = source_path.stat().st_size
        if file_size <= 0:
            raise ValueError(f"Evidence file '{safe_name}' is empty.")
        if file_size > max_size:
            raise ValueError(f"Evidence file '{safe_name}' exceeds max upload size.")
    else:
        raise ValueError("Either file_storage or source_path must be provided.")

    evidence_uid = _generate_evidence_uid()
    stored_name = f"{evidence_uid}_{safe_name}"
    original_dest = (up_dir / stored_name).resolve()
    working_dest = (proc_dir / stored_name).resolve()

    # Path traversal defense
    if not original_dest.is_relative_to(up_dir) or not working_dest.is_relative_to(proc_dir):
        raise ValueError("Security violation: resolved path escapes evidence directory.")

    if file_storage is not None:
        file_storage.save(original_dest)
    else:
        shutil.copy2(source_path, original_dest)

    sha256_digest = calculate_sha256(original_dest)
    create_working_copy(original_dest, working_dest)

    source_type, operating_system = _infer_source_and_os(ext, safe_name)

    # Extract filesystem metadata from the original preserved/source file
    file_meta = extract_file_metadata(
        source_path if source_path is not None else original_dest,
        original_filename=safe_name,
        relative_path=f"uploads/{stored_name}",
    )

    evidence = Evidence(
        evidence_uid=evidence_uid,
        original_filename=safe_name,
        stored_filename=stored_name,
        original_path=str(original_dest),
        working_path=str(working_dest),
        file_extension=ext,
        source_type=source_type,
        operating_system=operating_system,
        file_size=file_size,
        sha256_hash=sha256_digest,
        hash_verified_at=datetime.now(timezone.utc).replace(tzinfo=None),
        integrity_status="VERIFIED",
        processing_status="PROCESSING",
        is_demo=is_demo,
        metadata_json=json.dumps(file_meta),
    )
    session.add(evidence)
    session.flush()

    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="HASHING",
            status="SUCCESS",
            message=f"Calculated SHA-256 hash ({sha256_digest}) and created isolated working copy.",
        )
    )

    raw_events: list[dict[str, Any]] = []
    rejected_records: list[dict[str, str]] = []
    parse_error: str | None = None

    try:
        if ext == "evtx":
            parsed, rejected = parse_evtx_evidence(working_dest)
        elif ext in ("log", "txt"):
            parsed, rejected = parse_linux_log_evidence(working_dest)
        elif ext == "csv":
            parsed, rejected = parse_csv_evidence(working_dest)
        else:
            parsed, rejected = [], []

        raw_events.extend(parsed)
        rejected_records.extend(rejected)

        if include_metadata_events:
            meta_events = build_metadata_events(file_meta, operating_system=operating_system)
            raw_events.extend(meta_events)

    except Exception as exc:
        parse_error = str(exc)
        session.add(
            ProcessingLog(
                evidence_id=evidence.id,
                stage="PARSING",
                status="ERROR",
                message=parse_error,
            )
        )

    # Record rejected lines/records explicitly
    for rej in rejected_records:
        session.add(
            ProcessingLog(
                evidence_id=evidence.id,
                stage="PARSING",
                status="REJECTED_RECORD",
                record_reference=rej.get("record_reference"),
                message=rej.get("message", "Rejected invalid record."),
                raw_snippet=rej.get("raw_snippet"),
            )
        )

    # Normalize into unified Event schema
    default_year = datetime.now(timezone.utc).year
    created_events: list[Event] = []
    for raw_ev in raw_events:
        try:
            unified = build_unified_event(
                evidence_id=evidence.id,
                source_filename=safe_name,
                raw_event=raw_ev,
                is_demo=is_demo,
                default_year=default_year,
            )
            created_events.append(unified)
            if unified.timestamp_status == "INVALID":
                session.add(
                    ProcessingLog(
                        evidence_id=evidence.id,
                        stage="NORMALIZATION",
                        status="WARNING",
                        record_reference=f"Record #{unified.record_number}" if unified.record_number else unified.event_uid,
                        message=f"Stored with INVALID timestamp status: {unified.timestamp_error}",
                        raw_snippet=unified.original_timestamp,
                    )
                )
        except Exception as norm_exc:
            rejected_records.append(
                {
                    "record_reference": str(raw_ev.get("record_number", "unknown")),
                    "message": f"Event normalization error: {norm_exc}",
                    "raw_snippet": str(raw_ev)[:250],
                }
            )
            session.add(
                ProcessingLog(
                    evidence_id=evidence.id,
                    stage="NORMALIZATION",
                    status="REJECTED_RECORD",
                    record_reference=str(raw_ev.get("record_number", "unknown")),
                    message=f"Normalization rejected record: {norm_exc}",
                    raw_snippet=str(raw_ev)[:250],
                )
            )

    if created_events:
        session.add_all(created_events)

    evidence.processed_records = len(created_events)
    evidence.rejected_records = len(rejected_records)
    evidence.total_records = len(created_events) + len(rejected_records)

    if parse_error:
        evidence.processing_status = "FAILED" if not created_events else "COMPLETED_WITH_ERRORS"
        evidence.error_summary = parse_error
    elif rejected_records:
        evidence.processing_status = "COMPLETED_WITH_ERRORS"
        evidence.error_summary = f"{len(rejected_records)} record(s) rejected during parsing; see Processing Logs."
    else:
        evidence.processing_status = "COMPLETED"

    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="PARSING",
            status="SUCCESS" if not parse_error else "WARNING",
            message=(
                f"Processed {evidence.processed_records} event(s); rejected {evidence.rejected_records} record(s)."
            ),
        )
    )

    log_audit(
        session,
        action="EVIDENCE_INGESTED",
        actor=actor,
        target_type="Evidence",
        target_id=evidence.evidence_uid,
        details=(
            f"Ingested '{safe_name}' (SHA-256: {sha256_digest[:16]}..., "
            f"processed={evidence.processed_records}, rejected={evidence.rejected_records}, demo={is_demo})."
        ),
        status="SUCCESS" if not parse_error else "WARNING",
    )

    session.flush()

    if auto_analyze and created_events:
        run_anomaly_detection(
            session,
            reference_time_utc=Config.get_investigation_reference_time(),
            clock_discrepancy_threshold_seconds=Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS,
        )
        run_cross_source_correlation(
            session,
            time_window_minutes=Config.DEFAULT_CORRELATION_WINDOW_MINUTES,
        )

    return evidence


def verify_evidence_hash(session: Session, evidence: Evidence, *, actor: str = "Local Investigator") -> dict[str, Any]:
    """Recalculate SHA-256 on preserved file, update Evidence record, and write AuditLog."""
    result = verify_file_integrity(evidence.original_path, evidence.sha256_hash)
    evidence.integrity_status = result["status"]
    evidence.hash_verified_at = result["checked_at"]
    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="HASHING",
            status="SUCCESS" if result["verified"] else "ERROR",
            message=result["message"],
        )
    )
    log_audit(
        session,
        action="INTEGRITY_VERIFIED",
        actor=actor,
        target_type="Evidence",
        target_id=evidence.evidence_uid,
        details=f"Integrity check for '{evidence.original_filename}': {result['status']}.",
        status="SUCCESS" if result["verified"] else "ERROR",
    )
    session.flush()
    return result


def load_sample_dataset(session: Session, *, actor: str = "Local Investigator") -> dict[str, Any]:
    """Load synthetic demonstration files from samples/ without duplicating existing demo files."""
    samples_dir = Config.SAMPLES_FOLDER
    sample_files = sorted(
        [
            p
            for p in samples_dir.rglob("*")
            if p.is_file() and p.suffix.lower().lstrip(".") in Config.ALLOWED_EXTENSIONS
        ]
    )

    if not sample_files:
        raise FileNotFoundError(f"No sample evidence files found under {samples_dir}.")

    existing_demo_names = {
        row[0]
        for row in session.query(Evidence.original_filename).filter(Evidence.is_demo.is_(True)).all()
    }

    loaded: list[Evidence] = []
    skipped: list[str] = []

    for path in sample_files:
        if path.name in existing_demo_names:
            skipped.append(path.name)
            continue
        ev = ingest_evidence_file(
            session,
            source_path=path,
            original_filename=path.name,
            actor=actor,
            is_demo=True,
            include_metadata_events=True,
            auto_analyze=False,
        )
        loaded.append(ev)

    if loaded:
        run_anomaly_detection(
            session,
            reference_time_utc=Config.get_investigation_reference_time(),
            clock_discrepancy_threshold_seconds=Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS,
        )
        run_cross_source_correlation(
            session,
            time_window_minutes=Config.DEFAULT_CORRELATION_WINDOW_MINUTES,
        )
        log_audit(
            session,
            action="DEMO_DATA_LOADED",
            actor=actor,
            target_type="System",
            target_id="DEMO_DATASET",
            details=f"Loaded {len(loaded)} synthetic demonstration evidence file(s).",
        )

    return {
        "loaded_count": len(loaded),
        "skipped_count": len(skipped),
        "loaded_files": [e.original_filename for e in loaded],
        "skipped_files": skipped,
    }


def clear_demo_dataset(session: Session, *, actor: str = "Local Investigator") -> int:
    """Remove demonstration evidence records while keeping real uploaded evidence intact."""
    demo_records = session.query(Evidence).filter(Evidence.is_demo.is_(True)).all()
    count = len(demo_records)
    for ev in demo_records:
        for path_str in (ev.original_path, ev.working_path):
            if path_str:
                p = Path(path_str)
                if p.is_file():
                    p.unlink(missing_ok=True)
        session.delete(ev)

    session.flush()
    run_anomaly_detection(
        session,
        reference_time_utc=Config.get_investigation_reference_time(),
        clock_discrepancy_threshold_seconds=Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS,
    )
    run_cross_source_correlation(
        session,
        time_window_minutes=Config.DEFAULT_CORRELATION_WINDOW_MINUTES,
    )
    log_audit(
        session,
        action="DEMO_DATA_CLEARED",
        actor=actor,
        target_type="System",
        target_id="DEMO_DATASET",
        details=f"Removed {count} demonstration evidence file(s) and refreshed analysis.",
    )
    return count
