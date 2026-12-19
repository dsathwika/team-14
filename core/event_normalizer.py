"""Common Event Data Model normalizer converting parsed dicts into unified Event ORM records."""

from __future__ import annotations

import json
import uuid
from typing import Any

from database.models import Event
from core.timestamp_engine import TimestampResult, normalize_timestamp

SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "CRIT": "CRITICAL",
    "ALERT": "CRITICAL",
    "EMERG": "CRITICAL",
    "EMERGENCY": "CRITICAL",
    "1": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "ERR": "HIGH",
    "2": "HIGH",
    "MEDIUM": "MEDIUM",
    "WARNING": "MEDIUM",
    "WARN": "MEDIUM",
    "3": "MEDIUM",
    "LOW": "LOW",
    "NOTICE": "LOW",
    "INFO": "INFO",
    "INFORMATION": "INFO",
    "INFORMATIONAL": "INFO",
    "4": "INFO",
    "5": "INFO",
    "0": "INFO",
    "VERBOSE": "LOW",
    "DEBUG": "LOW",
}


def normalize_severity(raw_severity: str | int | None) -> str:
    """Normalize diverse log/EVTX severity representations to canonical levels."""
    if raw_severity is None:
        return "INFO"
    key = str(raw_severity).strip().upper()
    return SEVERITY_MAP.get(key, "INFO" if not key else "UNKNOWN")


def generate_event_uid() -> str:
    """Generate a unique event identifier."""
    return f"EVT-{uuid.uuid4().hex[:12].upper()}"


def build_unified_event(
    *,
    evidence_id: int,
    source_filename: str,
    raw_event: dict[str, Any],
    is_demo: bool = False,
    default_year: int | None = None,
) -> Event:
    """
    Convert a parser output dictionary into a unified Event ORM instance.

    Preserves the original timestamp untouched and stores normalized UTC timestamp separately.
    """
    raw_ts = raw_event.get("timestamp")
    inherent_utc = bool(raw_event.get("inherent_utc", False))
    inherent_tz_label = raw_event.get("inherent_tz_label")

    ts_result: TimestampResult = normalize_timestamp(
        raw_ts,
        default_year=default_year,
        inherent_utc=inherent_utc,
        inherent_tz_label=inherent_tz_label,
    )

    additional_meta = raw_event.get("additional_metadata") or {}
    if not isinstance(additional_meta, dict):
        additional_meta = {"raw_extra": str(additional_meta)}

    extraction_status = raw_event.get("extraction_status") or "SUCCESS"
    if ts_result.status == "INVALID":
        extraction_status = "PARTIAL"

    def _clean_opt(val: Any, max_len: int | None = None) -> str | None:
        if val is None:
            return None
        s = str(val).strip()
        if not s or s.lower() in {"nan", "none", "null", "-", "n/a"}:
            return None
        return s[:max_len] if max_len else s

    return Event(
        event_uid=raw_event.get("event_uid") or generate_event_uid(),
        evidence_id=evidence_id,
        source_type=_clean_opt(raw_event.get("source_type"), 64) or "unknown",
        operating_system=_clean_opt(raw_event.get("operating_system"), 64) or "Unknown",
        source_filename=source_filename[:255],
        event_type=_clean_opt(raw_event.get("event_type"), 128) or "GENERAL_EVENT",
        record_number=raw_event.get("record_number"),
        original_timestamp=ts_result.original_timestamp,
        normalized_timestamp=ts_result.normalized_utc,
        normalized_timestamp_iso=ts_result.normalized_iso,
        original_timezone=ts_result.original_timezone,
        timezone_known=ts_result.timezone_known,
        timestamp_status=ts_result.status,
        timestamp_assumption=ts_result.assumption,
        timestamp_error=ts_result.error,
        username=_clean_opt(raw_event.get("username"), 128),
        ip_address=_clean_opt(raw_event.get("ip_address"), 64),
        hostname=_clean_opt(raw_event.get("hostname"), 128),
        process_name=_clean_opt(raw_event.get("process_name"), 255),
        process_id=_clean_opt(raw_event.get("process_id"), 64),
        file_path=_clean_opt(raw_event.get("file_path"), 512),
        event_description=str(raw_event.get("description") or "No description available").strip(),
        severity=normalize_severity(raw_event.get("severity")),
        additional_metadata=json.dumps(additional_meta, default=str),
        raw_record=_clean_opt(raw_event.get("raw_record")),
        extraction_status=extraction_status,
        is_demo=is_demo,
    )
