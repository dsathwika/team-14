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
from core.evidence_integrity import (
    calculate_sha256,
    create_working_copy,
    verify_file_integrity,
)
from database.models import AuditLog, Event, Evidence, ProcessingLog

from parsers import (
    build_metadata_events,
    extract_file_metadata,
)
from parsers.file_identifier import identify_file
from parsers.parser_registry import get_parser, parse_evidence_file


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


def _infer_source_and_os(
    detected_format: str,
    filename: str,
) -> tuple[str, str]:
    """Infer evidence source using its identified format."""

    lower_name = filename.lower()

    if detected_format == "Windows Event Log":
        return "windows_evtx", "Windows"

    if detected_format == "Log file":
        if "auth" in lower_name or "secure" in lower_name:
            return "linux_auth", "Linux"
        return "linux_syslog", "Linux"

    if detected_format == "CSV file":
        return "csv_event_log", "Generic"

    if detected_format == "Text file":
        return "text_evidence", "Generic"

    return "file_metadata", "Generic"


def validate_upload_file(
    file_storage: FileStorage,
    *,
    allowed_extensions: set[str],
    max_bytes: int,
) -> tuple[str, str, int]:
    """Validate filename and size, with optional extension restrictions."""

    if not file_storage or not file_storage.filename:
        raise ValueError("No file provided.")

    safe_name = secure_filename(Path(file_storage.filename).name)

    if not safe_name:
        raise ValueError("Invalid filename.")

    ext = Path(safe_name).suffix.lower().lstrip(".")

    if allowed_extensions and ext not in allowed_extensions:
        raise ValueError(
            f"File extension '.{ext}' is not allowed. "
            f"Allowed extensions: {', '.join(sorted(allowed_extensions))}."
        )

    stream = file_storage.stream
    stream.seek(0, os.SEEK_END)
    size = stream.tell()
    stream.seek(0)

    if size <= 0:
        raise ValueError(
            f"Uploaded file '{safe_name}' is empty (0 bytes)."
        )

    if size > max_bytes:
        raise ValueError(
            f"Uploaded file '{safe_name}' ({size} bytes) exceeds "
            f"the maximum limit of {max_bytes // (1024 * 1024)} MB."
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
    Validate, preserve, hash, identify, parse, and normalize evidence.

    Original evidence is preserved. Content parsing is performed only
    on the isolated working copy.
    """

    up_dir = (upload_folder or Config.UPLOAD_FOLDER).resolve()
    proc_dir = (processed_folder or Config.PROCESSED_FOLDER).resolve()

    up_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)

    exts = (
        allowed_extensions
        if allowed_extensions is not None
        else Config.ALLOWED_EXTENSIONS
    )

    max_size = (
        max_bytes
        if max_bytes is not None
        else Config.MAX_CONTENT_LENGTH
    )

    # 1. Validate uploaded evidence.

    if file_storage is not None:

        safe_name, ext, file_size = validate_upload_file(
            file_storage,
            allowed_extensions=exts,
            max_bytes=max_size,
        )

    elif source_path is not None:

        if not source_path.is_file():
            raise FileNotFoundError(
                f"Source evidence file not found: {source_path}"
            )

        safe_name = secure_filename(
            Path(original_filename or source_path.name).name
        )

        if not safe_name:
            raise ValueError(
                f"Invalid filename: {source_path.name}"
            )

        ext = Path(safe_name).suffix.lower().lstrip(".")

        if exts and ext not in exts:
            raise ValueError(
                f"File extension '.{ext}' is not allowed."
            )

        file_size = source_path.stat().st_size

        if file_size <= 0:
            raise ValueError(
                f"Evidence file '{safe_name}' is empty."
            )

        if file_size > max_size:
            raise ValueError(
                f"Evidence file '{safe_name}' exceeds maximum upload size."
            )

    else:
        raise ValueError(
            "Either file_storage or source_path must be provided."
        )

    # 2. Create evidence storage paths.

    evidence_uid = _generate_evidence_uid()
    stored_name = f"{evidence_uid}_{safe_name}"

    original_dest = (up_dir / stored_name).resolve()
    working_dest = (proc_dir / stored_name).resolve()

    if (
        not original_dest.is_relative_to(up_dir)
        or not working_dest.is_relative_to(proc_dir)
    ):
        raise ValueError(
            "Security violation: resolved path escapes evidence directory."
        )

    # 3. Preserve original evidence and create a working copy.

    if file_storage is not None:
        file_storage.save(original_dest)
    else:
        shutil.copy2(source_path, original_dest)

    sha256_digest = calculate_sha256(original_dest)

    create_working_copy(original_dest, working_dest)

    # 4. Identify and validate the actual file format.

    identification = identify_file(working_dest)

    detected_format = identification["detected_format"]

    supported_evidence_formats = {
        "Windows Event Log",
        "CSV file",
        "Log file",
        "JSON file",
        "XML file",
        "PDF document",
        "SQLite database",
        "PCAP network capture",
        "PCAPNG network capture",
        "ZIP archive",
        "PNG image",
        "JPEG image",
        "GIF image",
    }

    if (
        not identification["identified"]
        or detected_format not in supported_evidence_formats
    ):
        original_dest.unlink(missing_ok=True)
        working_dest.unlink(missing_ok=True)

        raise ValueError(
            f"Unsupported evidence file: '{safe_name}'. "
            f"Detected format: {detected_format}. "
            "Upload a supported forensic log or file format."
        )

    source_type, operating_system = _infer_source_and_os(
        detected_format,
        safe_name,
    )

    # The registry is the single source of truth for parser availability.
    selected_parser = get_parser(detected_format)
    parser_available = selected_parser is not None

    identification["parser_available"] = parser_available
    identification["is_supported"] = (
        identification["identified"] and parser_available
    )

    if parser_available:
        identification["notes"] = (
            "Format identified; a content parser is available."
        )
    elif identification["identified"]:
        identification["notes"] = (
            "Format identified, but no content parser is available."
        )
    else:
        identification["notes"] = (
            "File format could not be identified."
        )

    # 5. Extract filesystem metadata.

    file_meta = extract_file_metadata(
        source_path if source_path is not None else original_dest,
        original_filename=safe_name,
        relative_path=f"uploads/{stored_name}",
    )

    stored_metadata = {
        **file_meta,
        "file_identification": identification,
    }

    # 6. Create database evidence record.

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
        metadata_json=json.dumps(stored_metadata),
    )

    session.add(evidence)
    session.flush()

    # 7. Record hashing and identification results.

    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="HASHING",
            status="SUCCESS",
            message=(
                f"Calculated SHA-256 hash ({sha256_digest}) "
                "and created isolated working copy."
            ),
        )
    )

    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="IDENTIFICATION",
            status="SUCCESS" if identification["identified"] else "WARNING",
            message=(
                f"Detected format: {detected_format}. "
                f"Identification method: "
                f"{identification['identification_method']}. "
                f"Parser available: {parser_available}."
            ),
        )
    )

    # 8. Extract content records and filesystem metadata events separately.

    content_raw_events: list[dict[str, Any]] = []
    metadata_raw_events: list[dict[str, Any]] = []
    rejected_records: list[dict[str, str]] = []
    parse_error: str | None = None

    if parser_available:
        try:
            parsed, rejected = parse_evidence_file(
                working_dest,
                detected_format,
            )

            content_raw_events.extend(parsed)
            rejected_records.extend(rejected)

        except Exception as exc:
            parse_error = str(exc)

            session.add(
                ProcessingLog(
                    evidence_id=evidence.id,
                    stage="PARSING",
                    status="ERROR",
                    message=f"Content parsing failed: {parse_error}",
                )
            )

    if include_metadata_events:
        try:
            metadata_raw_events = build_metadata_events(
                file_meta,
                operating_system=operating_system,
            )

        except Exception as exc:
            metadata_error = str(exc)

            if parse_error:
                parse_error = (
                    f"{parse_error}; metadata extraction: {metadata_error}"
                )
            else:
                parse_error = metadata_error

            session.add(
                ProcessingLog(
                    evidence_id=evidence.id,
                    stage="METADATA",
                    status="ERROR",
                    message=(
                        "Filesystem metadata event extraction failed: "
                        f"{metadata_error}"
                    ),
                )
            )

    # 9. Record parser-rejected records.

    for rej in rejected_records:

        session.add(
            ProcessingLog(
                evidence_id=evidence.id,
                stage="PARSING",
                status="REJECTED_RECORD",
                record_reference=rej.get("record_reference"),
                message=rej.get(
                    "message",
                    "Rejected invalid record.",
                ),
                raw_snippet=rej.get("raw_snippet"),
            )
        )

    # 10. Normalize content and metadata events separately.

    default_year = datetime.now(timezone.utc).year

    created_events: list[Event] = []

    content_records_extracted = 0
    metadata_events_extracted = 0

    event_groups = (
        ("CONTENT", content_raw_events),
        ("METADATA", metadata_raw_events),
    )

    for event_category, raw_group in event_groups:

        for raw_ev in raw_group:

            try:

                unified = build_unified_event(
                    evidence_id=evidence.id,
                    source_filename=safe_name,
                    raw_event=raw_ev,
                    is_demo=is_demo,
                    default_year=default_year,
                )

                created_events.append(unified)

                if event_category == "CONTENT":
                    content_records_extracted += 1
                else:
                    metadata_events_extracted += 1

                if unified.timestamp_status == "INVALID":

                    session.add(
                        ProcessingLog(
                            evidence_id=evidence.id,
                            stage="NORMALIZATION",
                            status="WARNING",
                            record_reference=(
                                f"Record #{unified.record_number}"
                                if unified.record_number
                                else unified.event_uid
                            ),
                            message=(
                                "Stored with INVALID timestamp status: "
                                f"{unified.timestamp_error}"
                            ),
                            raw_snippet=unified.original_timestamp,
                        )
                    )

            except Exception as norm_exc:

                rejected_records.append(
                    {
                        "record_reference": str(
                            raw_ev.get("record_number", "unknown")
                        ),
                        "message": (
                            f"Event normalization error: {norm_exc}"
                        ),
                        "raw_snippet": str(raw_ev)[:250],
                    }
                )

                session.add(
                    ProcessingLog(
                        evidence_id=evidence.id,
                        stage="NORMALIZATION",
                        status="REJECTED_RECORD",
                        record_reference=str(
                            raw_ev.get("record_number", "unknown")
                        ),
                        message=(
                            f"Normalization rejected record: {norm_exc}"
                        ),
                        raw_snippet=str(raw_ev)[:250],
                    )
                )

    if created_events:
        session.add_all(created_events)

    # 11. Update processing statistics and status.

    total_events_stored = len(created_events)

    evidence.processed_records = total_events_stored
    evidence.rejected_records = len(rejected_records)
    evidence.total_records = (
        total_events_stored + len(rejected_records)
    )

    if parse_error:

        evidence.processing_status = (
            "FAILED"
            if not created_events
            else "COMPLETED_WITH_ERRORS"
        )

        evidence.error_summary = parse_error

    elif not parser_available:

        evidence.processing_status = "UNSUPPORTED"

        evidence.error_summary = (
            f"{detected_format} was identified, but content "
            "extraction is not supported by the available parsers. "
            "Available file metadata was recorded."
        )

    elif rejected_records:

        evidence.processing_status = "COMPLETED_WITH_ERRORS"

        evidence.error_summary = (
            f"{len(rejected_records)} record(s) rejected during "
            "processing; see Processing Logs."
        )

    else:

        evidence.processing_status = "COMPLETED"
        evidence.error_summary = None

    # Store a separate breakdown without changing the database schema.
    processing_counts = {
        "content_records_extracted": content_records_extracted,
        "metadata_events_extracted": metadata_events_extracted,
        "rejected_records": len(rejected_records),
        "total_events_stored": total_events_stored,
        "content_parser_status": (
            "UNSUPPORTED"
            if not parser_available
            else "ERROR"
            if parse_error
            else "COMPLETED"
        ),
    }

    stored_metadata["processing_counts"] = processing_counts
    evidence.metadata_json = json.dumps(stored_metadata)

    # 12. Record final processing result.

    if not parser_available and not parse_error:
        parsing_status = "UNSUPPORTED"
    elif parse_error or rejected_records:
        parsing_status = "WARNING"
    else:
        parsing_status = "SUCCESS"

    session.add(
        ProcessingLog(
            evidence_id=evidence.id,
            stage="PARSING",
            status=parsing_status,
            message=(
                f"Detected format: {detected_format}. "
                f"Content parser: "
                f"{processing_counts['content_parser_status']}. "
                f"Content records extracted: {content_records_extracted}. "
                f"Filesystem metadata events: {metadata_events_extracted}. "
                f"Total events stored: {total_events_stored}. "
                f"Rejected records: {len(rejected_records)}."
            ),
        )
    )

    # 13. Record evidence ingestion in audit log.

    log_audit(
        session,
        action="EVIDENCE_INGESTED",
        actor=actor,
        target_type="Evidence",
        target_id=evidence.evidence_uid,
        details=(
            f"Ingested '{safe_name}' "
            f"(format={detected_format}, "
            f"SHA-256: {sha256_digest[:16]}..., "
            f"content_records={content_records_extracted}, "
            f"metadata_events={metadata_events_extracted}, "
            f"total_events={total_events_stored}, "
            f"rejected={len(rejected_records)}, "
            f"demo={is_demo})."
        ),
        status=(
            "WARNING"
            if parse_error or not parser_available or rejected_records
            else "SUCCESS"
        ),
    )

    session.flush()

    # 14. Run anomaly detection and correlation.

    if auto_analyze and created_events:

        run_anomaly_detection(
            session,
            reference_time_utc=Config.get_investigation_reference_time(),
            clock_discrepancy_threshold_seconds=(
                Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS
            ),
        )

        run_cross_source_correlation(
            session,
            time_window_minutes=(
                Config.DEFAULT_CORRELATION_WINDOW_MINUTES
            ),
        )

    return evidence


def verify_evidence_hash(
    session: Session,
    evidence: Evidence,
    *,
    actor: str = "Local Investigator",
) -> dict[str, Any]:
    """Recalculate SHA-256 on preserved file and write AuditLog."""

    result = verify_file_integrity(
        evidence.original_path,
        evidence.sha256_hash,
    )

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
        details=(
            f"Integrity check for '{evidence.original_filename}': "
            f"{result['status']}."
        ),
        status="SUCCESS" if result["verified"] else "ERROR",
    )

    session.flush()

    return result


def load_sample_dataset(
    session: Session,
    *,
    actor: str = "Local Investigator",
) -> dict[str, Any]:
    """Load demonstration evidence files without duplicating existing ones."""

    samples_dir = Config.SAMPLES_FOLDER

    sample_files = sorted(
        [
            p
            for p in samples_dir.rglob("*")
            if p.is_file()
            and (
                not Config.ALLOWED_EXTENSIONS
                or p.suffix.lower().lstrip(".")
                in Config.ALLOWED_EXTENSIONS
            )
        ]
    )

    if not sample_files:
        raise FileNotFoundError(
            f"No sample evidence files found under {samples_dir}."
        )

    existing_demo_names = {
        row[0]
        for row in session.query(Evidence.original_filename)
        .filter(Evidence.is_demo.is_(True))
        .all()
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
            clock_discrepancy_threshold_seconds=(
                Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS
            ),
        )

        run_cross_source_correlation(
            session,
            time_window_minutes=(
                Config.DEFAULT_CORRELATION_WINDOW_MINUTES
            ),
        )

        log_audit(
            session,
            action="DEMO_DATA_LOADED",
            actor=actor,
            target_type="System",
            target_id="DEMO_DATASET",
            details=(
                f"Loaded {len(loaded)} synthetic demonstration "
                "evidence file(s)."
            ),
        )

    return {
        "loaded_count": len(loaded),
        "skipped_count": len(skipped),
        "loaded_files": [e.original_filename for e in loaded],
        "skipped_files": skipped,
    }


def clear_demo_dataset(
    session: Session,
    *,
    actor: str = "Local Investigator",
) -> int:
    """Remove demonstration records while preserving real evidence."""

    demo_records = (
        session.query(Evidence)
        .filter(Evidence.is_demo.is_(True))
        .all()
    )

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
        clock_discrepancy_threshold_seconds=(
            Config.CLOCK_DISCREPANCY_THRESHOLD_SECONDS
        ),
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
        details=(
            f"Removed {count} demonstration evidence file(s) "
            "and refreshed analysis."
        ),
    )

    return count