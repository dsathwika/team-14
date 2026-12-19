"""Unified chronological forensic timeline query, filtering, and visualization payload engine."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import asc, desc, func, or_
from sqlalchemy.orm import Session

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


def serialize_event(event: Event, anomaly_count: int = 0) -> dict[str, Any]:
    """Serialize an Event ORM record to JSON-safe dictionary."""
    try:
        extra = json.loads(event.additional_metadata) if event.additional_metadata else {}
    except json.JSONDecodeError:
        extra = {"raw": event.additional_metadata}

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
        "event_description": event.event_description,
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
    search: str | None = None,
    demo_mode: str = "all",  # all | uploaded | demo
    sort_order: str = "asc",
    page: int = 1,
    per_page: int = 50,
) -> dict[str, Any]:
    """Query unified timeline events with comprehensive filtering, search, and pagination."""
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
                Event.event_uid.ilike(term),
                Event.username.ilike(term),
                Event.ip_address.ilike(term),
                Event.process_id.ilike(term),
                Event.process_name.ilike(term),
                Event.hostname.ilike(term),
                Event.source_filename.ilike(term),
                Event.event_type.ilike(term),
                Event.event_description.ilike(term),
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
    }
