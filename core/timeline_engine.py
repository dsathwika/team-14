"""Unified chronological forensic timeline query, filtering, and visualization payload engine."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import and_, asc, desc, func, not_, or_
from sqlalchemy.orm import Session

from core.event_normalizer import build_event_presentation
from database.models import Event, Evidence, TimestampAnomaly


def _parse_iso_filter(dt_str: str | None) -> datetime | None:
    if not dt_str:
        return None
    cleaned = dt_str.strip()
    if not cleaned:
        return None
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        if parsed.tzinfo is not None:
            from datetime import timezone

            parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
        return parsed
    except ValueError:
        return None


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _ilike(column, term: str, dialect: str):
    if dialect == "postgresql":
        return column.op("ILIKE")(term)
    return column.ilike(term)


def _event_category_predicate(category: str, dialect: str):
    category = category.upper()
    metadata = Event.additional_metadata
    event_type = Event.event_type

    predicates = {
        "AUTHENTICATION": or_(
            _ilike(event_type, "%AUTH%", dialect),
            _ilike(event_type, "%LOGON%", dialect),
            _ilike(event_type, "%LOGOFF%", dialect),
            _ilike(metadata, "%windows_event_id%4624%", dialect),
            _ilike(metadata, "%windows_event_id%4625%", dialect),
            _ilike(metadata, "%windows_event_id%4634%", dialect),
            _ilike(metadata, "%windows_event_id%4648%", dialect),
        ),
        "PROCESS_ACTIVITY": or_(
            _ilike(event_type, "%PROCESS%", dialect),
            _ilike(metadata, "%windows_event_id%4688%", dialect),
            _ilike(metadata, "%windows_event_id%4689%", dialect),
        ),
        "DEVICE_ACTIVITY": or_(
            _ilike(metadata, "%RtkLogging%", dialect),
            _ilike(metadata, "%DellAudio%", dialect),
            _ilike(event_type, "%DEVICE%", dialect),
            _ilike(event_type, "%AUDIO%", dialect),
        ),
        "SERVICE_ACTIVITY": or_(
            _ilike(event_type, "%SERVICE%", dialect),
            _ilike(metadata, "%windows_event_id%7045%", dialect),
        ),
        "APPLICATION_ACTIVITY": or_(
            _ilike(metadata, "%Oracle%", dialect),
            _ilike(event_type, "%APPLICATION%", dialect),
            _ilike(metadata, "%\"channel\": \"Application\"%", dialect),
            Event.source_type == "csv_event_log",
        ),
        "ORACLE_DATABASE_ACTIVITY": _ilike(metadata, "%Oracle%", dialect),
        "NETWORK_ACTIVITY": or_(
            Event.ip_address.isnot(None),
            _ilike(event_type, "%NETWORK%", dialect),
            _ilike(event_type, "%FIREWALL%", dialect),
        ),
        "FILE_ACTIVITY": or_(
            Event.file_path.isnot(None),
            _ilike(event_type, "%FILE%", dialect),
        ),
        "SYSTEM_CONFIGURATION": or_(
            _ilike(event_type, "%CONFIG%", dialect),
            _ilike(event_type, "%REGISTRY%", dialect),
            _ilike(event_type, "%SERVICE%", dialect),
            _ilike(metadata, "%\"channel\": \"System\"%", dialect),
        ),
        "SYSTEM_ACTIVITY": or_(
            Event.source_type == "linux_syslog",
            _ilike(event_type, "%SYSTEM%", dialect),
        ),
        "SECURITY_ACTIVITY": or_(
            _ilike(event_type, "%SECURITY%", dialect),
            _ilike(event_type, "%AUDIT%", dialect),
            _ilike(event_type, "%CLEARED%", dialect),
            _ilike(metadata, "%Microsoft-Windows-Security-Auditing%", dialect),
            _ilike(metadata, "%windows_event_id%1102%", dialect),
            _ilike(metadata, "%windows_event_id%104%", dialect),
            _ilike(metadata, "%windows_event_id%4672%", dialect),
        ),
        "USER_ACTIVITY": and_(
            Event.username.isnot(None),
            or_(
                _ilike(event_type, "%USER%", dialect),
                _ilike(event_type, "%ACCOUNT%", dialect),
                _ilike(event_type, "%GROUP%", dialect),
                _ilike(metadata, "%windows_event_id%4720%", dialect),
                _ilike(metadata, "%windows_event_id%4726%", dialect),
                _ilike(metadata, "%windows_event_id%4732%", dialect),
            ),
        ),
    }

    if category in predicates:
        return predicates[category]

    known = list(predicates.values())
    return not_(or_(*known))


def _investigation_relevance_predicate(relevance: str, dialect: str):
    relevance = relevance.upper()
    mapping = {
        "AUTHENTICATION": "AUTHENTICATION",
        "EXECUTION": "PROCESS_ACTIVITY",
        "PERSISTENCE": "SERVICE_ACTIVITY",
        "CONFIGURATION": "DEVICE_ACTIVITY",
        "DATABASE_ACTIVITY": "ORACLE_DATABASE_ACTIVITY",
        "NETWORK_ACTIVITY": "NETWORK_ACTIVITY",
        "FILE_ACTIVITY": "FILE_ACTIVITY",
        "APPLICATION_ACTIVITY": "APPLICATION_ACTIVITY",
        "SECURITY_ACTIVITY": "SECURITY_ACTIVITY",
        "USER_ACTIVITY": "USER_ACTIVITY",
        "UNKNOWN": "UNKNOWN",
    }
    category = mapping.get(relevance, "UNKNOWN")
    if relevance == "CONFIGURATION":
        return or_(
            _event_category_predicate("DEVICE_ACTIVITY", dialect),
            _event_category_predicate("SYSTEM_CONFIGURATION", dialect),
        )
    return _event_category_predicate(category, dialect)


def serialize_event(event: Event, anomaly_count: int = 0) -> dict[str, Any]:
    """Serialize an Event ORM record to JSON-safe dictionary."""
    try:
        extra = json.loads(event.additional_metadata) if event.additional_metadata else {}
    except json.JSONDecodeError:
        extra = {"raw": event.additional_metadata}

    presentation = build_event_presentation(
        event_type=event.event_type,
        source_type=event.source_type,
        description=event.event_description,
        additional_metadata=extra,
        raw_record=event.raw_record,
        source_filename=event.source_filename,
        username=event.username,
        ip_address=event.ip_address,
        hostname=event.hostname,
        process_name=event.process_name,
        process_id=event.process_id,
        file_path=event.file_path,
    )

    return {
        "id": event.id,
        "event_uid": event.event_uid,
        "evidence_id": event.evidence_id,
        "source_type": event.source_type,
        "operating_system": event.operating_system,
        "source_filename": event.source_filename,
        "event_type": event.event_type,
        "record_number": event.record_number,
        "original_timestamp": event.original_timestamp,
        "normalized_timestamp": event.normalized_timestamp.strftime("%Y-%m-%d %H:%M:%S")
        if event.normalized_timestamp
        else None,
        "normalized_timestamp_iso": event.normalized_timestamp_iso,
        "original_timezone": event.original_timezone,
        "timezone_known": event.timezone_known,
        "timestamp_status": event.timestamp_status,
        "timestamp_assumption": event.timestamp_assumption,
        "timestamp_error": event.timestamp_error,
        "username": event.username,
        "ip_address": event.ip_address,
        "hostname": event.hostname,
        "process_name": event.process_name,
        "process_id": event.process_id,
        "file_path": event.file_path,
        "event_title": presentation["title"],
        "event_category": presentation["category"],
        "category_label": presentation["category_label"],
        "event_description": presentation["description"],
        "why_it_matters": presentation["why_it_matters"],
        "investigation_relevance": presentation["investigation_relevance"],
        "relevance_label": presentation["relevance_label"],
        "key_details": presentation["key_details"],
        "interpretation_status": presentation["interpretation_status"],
        "provider": presentation["provider"],
        "channel": presentation["channel"],
        "event_id": presentation["event_id"],
        "original_message": presentation["original_message"],
        "severity": event.severity,
        "additional_metadata": extra,
        "raw_record": event.raw_record,
        "extraction_status": event.extraction_status,
        "is_demo": event.is_demo,
        "anomaly_count": anomaly_count,
    }


def query_timeline_events(
    session: Session,
    *,
    start_time: str | None = None,
    end_time: str | None = None,
    evidence_id: int | None = None,
    source_type: str | None = None,
    operating_system: str | None = None,
    event_type: str | None = None,
    severity: str | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    hostname: str | None = None,
    timestamp_status: str | None = None,
    event_category: str | None = None,
    provider: str | None = None,
    event_id: str | None = None,
    investigation_relevance: str | None = None,
    search: str | None = None,
    demo_mode: str = "all",  # all | uploaded | demo
    sort_order: str = "asc",
    page: int = 1,
    per_page: int = 50,
) -> dict[str, Any]:
    """Query unified timeline events with comprehensive filtering, search, and pagination."""
    dialect = session.get_bind().dialect.name
    query = session.query(Event)

    if demo_mode == "uploaded":
        query = query.filter(Event.is_demo.is_(False))
    elif demo_mode == "demo":
        query = query.filter(Event.is_demo.is_(True))

    start_dt = _parse_iso_filter(start_time)
    end_dt = _parse_iso_filter(end_time)
    if start_dt:
        query = query.filter(Event.normalized_timestamp >= start_dt)
    if end_dt:
        query = query.filter(Event.normalized_timestamp <= end_dt)

    if evidence_id:
        query = query.filter(Event.evidence_id == evidence_id)
    if source_type:
        query = query.filter(Event.source_type == source_type)
    if operating_system:
        query = query.filter(Event.operating_system == operating_system)
    if event_type:
        query = query.filter(Event.event_type == event_type)
    if severity:
        query = query.filter(Event.severity == severity.upper())
    if timestamp_status:
        query = query.filter(Event.timestamp_status == timestamp_status)
    if event_category:
        query = query.filter(
            _event_category_predicate(event_category, dialect)
        )
    if provider:
        escaped = _escape_like(provider.strip())
        query = query.filter(
            _ilike(
                Event.additional_metadata,
                f"%{escaped}%",
                dialect,
            )
        )
    if event_id:
        escaped = _escape_like(event_id.strip())
        query = query.filter(
            or_(
                Event.event_type == f"WINDOWS_EVENT_{escaped}",
                _ilike(
                    Event.additional_metadata,
                    f'%\"windows_event_id\": \"{escaped}\"%',
                    dialect,
                ),
            )
        )
    if investigation_relevance:
        query = query.filter(
            _investigation_relevance_predicate(
                investigation_relevance,
                dialect,
            )
        )

    if username:
        query = query.filter(Event.username.ilike(f"%{username.strip()}%"))
    if ip_address:
        query = query.filter(Event.ip_address.ilike(f"%{ip_address.strip()}%"))
    if hostname:
        query = query.filter(Event.hostname.ilike(f"%{hostname.strip()}%"))

    if search:
        term = f"%{search.strip()}%"
        query = query.filter(
            or_(
                _ilike(Event.event_uid, term, dialect),
                _ilike(Event.username, term, dialect),
                _ilike(Event.ip_address, term, dialect),
                _ilike(Event.process_id, term, dialect),
                _ilike(Event.process_name, term, dialect),
                _ilike(Event.hostname, term, dialect),
                _ilike(Event.source_filename, term, dialect),
                _ilike(Event.event_type, term, dialect),
                _ilike(Event.event_description, term, dialect),
                _ilike(Event.additional_metadata, term, dialect),
                _ilike(Event.raw_record, term, dialect),
            )
        )

    total = query.count()

    # Keep null normalized timestamps visible at the end regardless of asc/desc
    null_last_expr = Event.normalized_timestamp.is_(None)
    if sort_order.lower() == "desc":
        ordered = query.order_by(
            asc(null_last_expr),
            desc(Event.normalized_timestamp),
            desc(Event.id),
        )
    else:
        ordered = query.order_by(
            asc(null_last_expr),
            asc(Event.normalized_timestamp),
            asc(Event.id),
        )

    safe_per_page = max(1, min(per_page, 500))
    safe_page = max(1, page)
    offset = (safe_page - 1) * safe_per_page
    events = ordered.offset(offset).limit(safe_per_page).all()

    event_ids = [ev.id for ev in events]
    anomaly_counts: dict[int, int] = {}
    if event_ids:
        rows = (
            session.query(TimestampAnomaly.event_id, func.count(TimestampAnomaly.id))
            .filter(TimestampAnomaly.event_id.in_(event_ids))
            .group_by(TimestampAnomaly.event_id)
            .all()
        )
        anomaly_counts = {ev_id: cnt for ev_id, cnt in rows if ev_id is not None}

    serialized = [serialize_event(ev, anomaly_counts.get(ev.id, 0)) for ev in events]

    # Visual timeline items (for vis-timeline on events that have normalized_timestamp)
    visual_items = []
    for item in serialized:
        if item["normalized_timestamp"]:
            visual_items.append(
                {
                    "id": item["id"],
                    "event_uid": item["event_uid"],
                    "content": f"[{item['event_type']}] {item['event_description'][:70]}",
                    "start": item["normalized_timestamp"].replace(" ", "T") + "Z",
                    "group": item["source_filename"],
                    "severity": item["severity"],
                    "timestamp_status": item["timestamp_status"],
                    "timezone_known": item["timezone_known"],
                    "title": (
                        f"{item['event_uid']} | {item['source_filename']}\n"
                        f"UTC: {item['normalized_timestamp_iso']}\n"
                        f"Original: {item['original_timestamp']}\n"
                        f"User: {item['username'] or '-'} | IP: {item['ip_address'] or '-'}"
                    ),
                }
            )

    total_pages = max(1, (total + safe_per_page - 1) // safe_per_page)
    return {
        "events": serialized,
        "visual_items": visual_items,
        "pagination": {
            "total": total,
            "page": safe_page,
            "per_page": safe_per_page,
            "total_pages": total_pages,
        },
    }


def get_timeline_filter_options(session: Session) -> dict[str, Any]:
    """Return distinct filter dropdown values from current database records."""
    evidences = session.query(Evidence.id, Evidence.evidence_uid, Evidence.original_filename, Evidence.is_demo).order_by(Evidence.id.desc()).all()
    source_types = [r[0] for r in session.query(Event.source_type).distinct().order_by(Event.source_type).all() if r[0]]
    operating_systems = [r[0] for r in session.query(Event.operating_system).distinct().order_by(Event.operating_system).all() if r[0]]
    event_types = [r[0] for r in session.query(Event.event_type).distinct().order_by(Event.event_type).all() if r[0]]
    severities = [r[0] for r in session.query(Event.severity).distinct().order_by(Event.severity).all() if r[0]]
    usernames = [r[0] for r in session.query(Event.username).filter(Event.username.isnot(None)).distinct().order_by(Event.username).limit(100).all()]
    hostnames = [r[0] for r in session.query(Event.hostname).filter(Event.hostname.isnot(None)).distinct().order_by(Event.hostname).limit(100).all()]

    return {
        "evidences": [
            {"id": e.id, "evidence_uid": e.evidence_uid, "filename": e.original_filename, "is_demo": e.is_demo}
            for e in evidences
        ],
        "source_types": source_types,
        "operating_systems": operating_systems,
        "event_types": event_types,
        "severities": severities,
        "usernames": usernames,
        "hostnames": hostnames,
        "event_categories": [
            {"value": "AUTHENTICATION", "label": "Authentication"},
            {"value": "PROCESS_ACTIVITY", "label": "Process activity"},
            {"value": "DEVICE_ACTIVITY", "label": "Device activity"},
            {"value": "SERVICE_ACTIVITY", "label": "Service activity"},
            {"value": "APPLICATION_ACTIVITY", "label": "Application activity"},
            {"value": "ORACLE_DATABASE_ACTIVITY", "label": "Oracle database activity"},
            {"value": "NETWORK_ACTIVITY", "label": "Network activity"},
            {"value": "FILE_ACTIVITY", "label": "File activity"},
            {"value": "SYSTEM_CONFIGURATION", "label": "System configuration"},
            {"value": "SYSTEM_ACTIVITY", "label": "System activity"},
            {"value": "SECURITY_ACTIVITY", "label": "Security activity"},
            {"value": "USER_ACTIVITY", "label": "User activity"},
            {"value": "UNKNOWN", "label": "Unknown / Unclassified"},
        ],
        "investigation_relevance": [
            {"value": "AUTHENTICATION", "label": "Authentication"},
            {"value": "EXECUTION", "label": "Execution"},
            {"value": "PERSISTENCE", "label": "Persistence"},
            {"value": "CONFIGURATION", "label": "Configuration"},
            {"value": "DATABASE_ACTIVITY", "label": "Database activity"},
            {"value": "NETWORK_ACTIVITY", "label": "Network activity"},
            {"value": "FILE_ACTIVITY", "label": "File activity"},
            {"value": "APPLICATION_ACTIVITY", "label": "Application activity"},
            {"value": "SECURITY_ACTIVITY", "label": "Security activity"},
            {"value": "USER_ACTIVITY", "label": "User activity"},
            {"value": "UNKNOWN", "label": "Unclassified"},
        ],
    }
