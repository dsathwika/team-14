"""Unified timeline and event details routes."""

from __future__ import annotations

from flask import Blueprint, jsonify, render_template, request

from core.timeline_engine import get_timeline_filter_options, query_timeline_events, serialize_event
from database.db import SessionLocal
from database.models import CorrelationRelationship, Event, Evidence, TimestampAnomaly

timeline_bp = Blueprint("timeline", __name__)


@timeline_bp.route("/timeline")
def timeline_page():
    """Unified chronological timeline page."""
    db = SessionLocal()
    try:
        options = get_timeline_filter_options(db)
    finally:
        db.close()
    return render_template("timeline.html", filter_options=options)


@timeline_bp.route("/events/<int:event_id>")
def event_details_page(event_id: int):
    """Dedicated event details page showing full provenance, anomalies, and correlations."""
    db = SessionLocal()
    try:
        ev = db.query(Event).filter(Event.id == event_id).first()
        if not ev:
            return render_template("error.html", message=f"Event #{event_id} not found.", code=404), 404
        evidence = db.query(Evidence).filter(Evidence.id == ev.evidence_id).first()
        anomalies = db.query(TimestampAnomaly).filter(TimestampAnomaly.event_id == ev.id).all()
        corr_links = db.query(CorrelationRelationship).filter(CorrelationRelationship.event_id == ev.id).all()
        event_data = serialize_event(ev, len(anomalies))
        return render_template(
            "event_details.html",
            event=event_data,
            evidence={
                "id": evidence.id,
                "evidence_uid": evidence.evidence_uid,
                "original_filename": evidence.original_filename,
                "sha256_hash": evidence.sha256_hash,
                "integrity_status": evidence.integrity_status,
            }
            if evidence
            else None,
            anomalies=[
                {
                    "id": a.id,
                    "anomaly_uid": a.anomaly_uid,
                    "category": a.anomaly_category,
                    "severity": a.severity,
                    "explanation": a.explanation,
                    "detection_rule": a.detection_rule,
                    "verification_status": a.verification_status,
                }
                for a in anomalies
            ],
            correlations=[
                {
                    "group_id": c.correlation_group_id,
                    "correlation_uid": c.group.correlation_uid,
                    "rule": c.group.applied_rule,
                    "identifier": f"{c.matched_identifier_type}={c.matched_identifier_value}",
                }
                for c in corr_links
                if c.group
            ],
        )
    finally:
        db.close()


@timeline_bp.route("/api/timeline", methods=["GET"])
def api_timeline():
    """Query unified chronological timeline events."""
    db = SessionLocal()
    try:
        evidence_id_raw = request.args.get("evidence_id")
        evidence_id = int(evidence_id_raw) if evidence_id_raw and evidence_id_raw.isdigit() else None
        page = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 50))

        data = query_timeline_events(
            db,
            start_time=request.args.get("start_time"),
            end_time=request.args.get("end_time"),
            evidence_id=evidence_id,
            source_type=request.args.get("source_type"),
            operating_system=request.args.get("operating_system"),
            event_type=request.args.get("event_type"),
            severity=request.args.get("severity"),
            username=request.args.get("username"),
            ip_address=request.args.get("ip_address"),
            hostname=request.args.get("hostname"),
            timestamp_status=request.args.get("timestamp_status"),
            event_category=request.args.get("event_category"),
            provider=request.args.get("provider"),
            event_id=request.args.get("event_id"),
            investigation_relevance=request.args.get("investigation_relevance"),
            search=request.args.get("search"),
            demo_mode=request.args.get("demo_mode", "all"),
            sort_order=request.args.get("sort_order", "asc"),
            page=page,
            per_page=per_page,
        )
        return jsonify({"status": "ok", "data": data})
    finally:
        db.close()


@timeline_bp.route("/api/timeline/filters", methods=["GET"])
def api_timeline_filters():
    """Return dynamic dropdown options for timeline filters."""
    db = SessionLocal()
    try:
        return jsonify({"status": "ok", "options": get_timeline_filter_options(db)})
    finally:
        db.close()


@timeline_bp.route("/api/events/<int:event_id>", methods=["GET"])
def api_event_detail(event_id: int):
    """Return complete JSON details for an individual event."""
    db = SessionLocal()
    try:
        ev = db.query(Event).filter(Event.id == event_id).first()
        if not ev:
            return jsonify({"status": "error", "message": "Event not found."}), 404
        anomalies = db.query(TimestampAnomaly).filter(TimestampAnomaly.event_id == ev.id).all()
        return jsonify(
            {
                "status": "ok",
                "event": serialize_event(ev, len(anomalies)),
                "anomalies": [
                    {
                        "anomaly_uid": a.anomaly_uid,
                        "anomaly_category": a.anomaly_category,
                        "severity": a.severity,
                        "explanation": a.explanation,
                    }
                    for a in anomalies
                ],
            }
        )
    finally:
        db.close()
