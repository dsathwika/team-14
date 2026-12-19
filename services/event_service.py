"""Dashboard analytics, anomaly management, and correlation query services."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from core.correlation_engine import serialize_correlation_group
from database.models import (
    AuditLog,
    CorrelationGroup,
    Event,
    Evidence,
    InvestigationReport,
    TimestampAnomaly,
)


def get_dashboard_stats(session: Session, *, demo_mode: str = "all") -> dict[str, Any]:
    """Compute live database metrics for the investigation dashboard."""
    ev_q = session.query(Evidence)
    evt_q = session.query(Event)
    anm_q = session.query(TimestampAnomaly)
    cor_q = session.query(CorrelationGroup)

    if demo_mode == "uploaded":
        ev_q = ev_q.filter(Evidence.is_demo.is_(False))
        evt_q = evt_q.filter(Event.is_demo.is_(False))
        anm_q = anm_q.filter(TimestampAnomaly.is_demo.is_(False))
        cor_q = cor_q.filter(CorrelationGroup.is_demo.is_(False))
    elif demo_mode == "demo":
        ev_q = ev_q.filter(Evidence.is_demo.is_(True))
        evt_q = evt_q.filter(Event.is_demo.is_(True))
        anm_q = anm_q.filter(TimestampAnomaly.is_demo.is_(True))
        cor_q = cor_q.filter(CorrelationGroup.is_demo.is_(True))

    total_evidence = ev_q.count()
    total_events = evt_q.count()
    total_anomalies = anm_q.count()
    total_correlations = cor_q.count()

    processed_sum = ev_q.with_entities(func.coalesce(func.sum(Evidence.processed_records), 0)).scalar() or 0
    rejected_sum = ev_q.with_entities(func.coalesce(func.sum(Evidence.rejected_records), 0)).scalar() or 0

    # Distributions
    source_dist_rows = (
        evt_q.with_entities(Event.source_type, func.count(Event.id))
        .group_by(Event.source_type)
        .order_by(func.count(Event.id).desc())
        .all()
    )
    severity_dist_rows = (
        evt_q.with_entities(Event.severity, func.count(Event.id))
        .group_by(Event.severity)
        .all()
    )
    anomaly_cat_rows = (
        anm_q.with_entities(TimestampAnomaly.anomaly_category, func.count(TimestampAnomaly.id))
        .group_by(TimestampAnomaly.anomaly_category)
        .all()
    )
    ts_status_rows = (
        evt_q.with_entities(Event.timestamp_status, func.count(Event.id))
        .group_by(Event.timestamp_status)
        .all()
    )

    # Timeline histogram grouped by hour (or date) for overview chart
    timed_events = (
        evt_q.filter(Event.normalized_timestamp.isnot(None))
        .with_entities(Event.normalized_timestamp)
        .order_by(Event.normalized_timestamp.asc())
        .all()
    )
    timeline_buckets: dict[str, int] = {}
    for (dt,) in timed_events:
        bucket = dt.strftime("%Y-%m-%d %H:00")
        timeline_buckets[bucket] = timeline_buckets.get(bucket, 0) + 1

    evidence_status_rows = (
        ev_q.order_by(Evidence.upload_date.desc())
        .limit(8)
        .all()
    )

    recent_audit = session.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(10).all()

    return {
        "counts": {
            "total_evidence_files": total_evidence,
            "total_extracted_events": total_events,
            "total_processed_records": int(processed_sum),
            "total_rejected_records": int(rejected_sum),
            "total_anomalies": total_anomalies,
            "total_correlation_groups": total_correlations,
            "total_reports": session.query(InvestigationReport).count(),
        },
        "source_distribution": {k: v for k, v in source_dist_rows},
        "severity_distribution": {k: v for k, v in severity_dist_rows},
        "anomaly_categories": {k: v for k, v in anomaly_cat_rows},
        "timestamp_statuses": {k: v for k, v in ts_status_rows},
        "timeline_overview": timeline_buckets,
        "evidence_items": [
            {
                "id": e.id,
                "evidence_uid": e.evidence_uid,
                "filename": e.original_filename,
                "source_type": e.source_type,
                "operating_system": e.operating_system,
                "processing_status": e.processing_status,
                "integrity_status": e.integrity_status,
                "processed_records": e.processed_records,
                "rejected_records": e.rejected_records,
                "is_demo": e.is_demo,
                "upload_date": e.upload_date.strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            for e in evidence_status_rows
        ],
        "recent_activity": [
            {
                "id": a.id,
                "action": a.action,
                "actor": a.actor,
                "target_type": a.target_type,
                "target_id": a.target_id,
                "details": a.details,
                "status": a.status,
                "created_at": a.created_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
            }
            for a in recent_audit
        ],
    }


def query_anomalies(
    session: Session,
    *,
    evidence_id: int | None = None,
    category: str | None = None,
    severity: str | None = None,
    verification_status: str | None = None,
    demo_mode: str = "all",
) -> dict[str, Any]:
    """Query timestamp anomalies with summary statistics."""
    q = session.query(TimestampAnomaly)
    if demo_mode == "uploaded":
        q = q.filter(TimestampAnomaly.is_demo.is_(False))
    elif demo_mode == "demo":
        q = q.filter(TimestampAnomaly.is_demo.is_(True))

    if evidence_id:
        q = q.filter(TimestampAnomaly.evidence_id == evidence_id)
    if category:
        q = q.filter(TimestampAnomaly.anomaly_category == category)
    if severity:
        q = q.filter(TimestampAnomaly.severity == severity.upper())
    if verification_status:
        q = q.filter(TimestampAnomaly.verification_status == verification_status.upper())

    anomalies = q.order_by(TimestampAnomaly.id.desc()).all()

    event_ids = [a.event_id for a in anomalies if a.event_id is not None]
    events_map = {
        e.id: e for e in session.query(Event).filter(Event.id.in_(event_ids)).all()
    } if event_ids else {}
    evid_ids = list({a.evidence_id for a in anomalies})
    evidence_map = {
        ev.id: ev for ev in session.query(Evidence).filter(Evidence.id.in_(evid_ids)).all()
    } if evid_ids else {}

    by_category: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    items = []
    for a in anomalies:
        by_category[a.anomaly_category] = by_category.get(a.anomaly_category, 0) + 1
        by_severity[a.severity] = by_severity.get(a.severity, 0) + 1
        ev = events_map.get(a.event_id)
        evd = evidence_map.get(a.evidence_id)
        items.append(
            {
                "id": a.id,
                "anomaly_uid": a.anomaly_uid,
                "event_id": a.event_id,
                "event_uid": ev.event_uid if ev else None,
                "evidence_id": a.evidence_id,
                "evidence_uid": evd.evidence_uid if evd else None,
                "source_filename": evd.original_filename if evd else None,
                "anomaly_category": a.anomaly_category,
                "observed_timestamp": a.observed_timestamp,
                "comparison_timestamp": a.comparison_timestamp,
                "time_difference_seconds": a.time_difference_seconds,
                "severity": a.severity,
                "explanation": a.explanation,
                "detection_rule": a.detection_rule,
                "recommended_verification": a.recommended_verification,
                "verification_status": a.verification_status,
                "investigator_notes": a.investigator_notes,
                "is_demo": a.is_demo,
                "detected_at": a.detected_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
                "event_description": ev.event_description if ev else None,
            }
        )

    return {
        "total": len(items),
        "by_category": by_category,
        "by_severity": by_severity,
        "anomalies": items,
    }


def query_correlations(
    session: Session,
    *,
    rule: str | None = None,
    identifier: str | None = None,
    reliability: str | None = None,
    demo_mode: str = "all",
) -> dict[str, Any]:
    """Return correlation groups, serialized with supporting events and graph data."""
    q = session.query(CorrelationGroup)
    if demo_mode == "uploaded":
        q = q.filter(CorrelationGroup.is_demo.is_(False))
    elif demo_mode == "demo":
        q = q.filter(CorrelationGroup.is_demo.is_(True))

    if rule:
        q = q.filter(CorrelationGroup.applied_rule == rule)
    if reliability:
        q = q.filter(CorrelationGroup.timestamp_reliability == reliability)
    if identifier:
        q = q.filter(CorrelationGroup.primary_identifier_value.ilike(f"%{identifier.strip()}%"))

    groups = q.order_by(CorrelationGroup.event_count.desc(), CorrelationGroup.id.desc()).all()
    serialized = [serialize_correlation_group(session, g) for g in groups]

    # Build graph nodes & edges (Evidence Sources <-> Correlation Identifiers <-> Events)
    nodes: dict[str, dict[str, Any]] = {}
    edges: list[dict[str, Any]] = []
    edge_keys: set[tuple[str, str, str]] = set()

    for grp in serialized:
        corr_node_id = f"corr_{grp['correlation_uid']}"
        nodes[corr_node_id] = {
            "id": corr_node_id,
            "label": f"{grp['primary_identifier_type']}: {grp['primary_identifier_value']}",
            "group": "identifier",
            "correlation_uid": grp["correlation_uid"],
            "reliability": grp["timestamp_reliability"],
        }
        for ev in grp["supporting_events"]:
            src_node_id = f"src_{ev['evidence_id']}"
            if src_node_id not in nodes:
                nodes[src_node_id] = {
                    "id": src_node_id,
                    "label": ev["source_filename"],
                    "group": "source",
                }
            ek = (src_node_id, corr_node_id, ev["event_uid"])
            if ek not in edge_keys:
                edge_keys.add(ek)
                edges.append(
                    {
                        "from": src_node_id,
                        "to": corr_node_id,
                        "label": ev["event_type"],
                        "event_uid": ev["event_uid"],
                    }
                )

    return {
        "total": len(serialized),
        "groups": serialized,
        "graph": {
            "nodes": list(nodes.values()),
            "edges": edges,
        },
    }
