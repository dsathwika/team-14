"""Normalized SQLAlchemy ORM models for the forensic investigation database."""

from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def utc_now() -> datetime:
    """Return current UTC datetime (naive UTC for consistent SQLite storage)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class Evidence(Base):
    """Represents an uploaded or imported digital evidence file."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    original_path: Mapped[str] = mapped_column(String(512), nullable=False)
    working_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    file_extension: Mapped[str] = mapped_column(String(32), nullable=False)
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operating_system: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    file_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    hash_verified_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    integrity_status: Mapped[str] = mapped_column(String(32), nullable=False, default="VERIFIED")
    upload_date: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    processing_status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING", index=True)
    total_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    processed_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    rejected_records: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    metadata_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    error_summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    events: Mapped[list["Event"]] = relationship(
        "Event",
        back_populates="evidence",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    anomalies: Mapped[list["TimestampAnomaly"]] = relationship(
        "TimestampAnomaly",
        back_populates="evidence",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    processing_logs: Mapped[list["ProcessingLog"]] = relationship(
        "ProcessingLog",
        back_populates="evidence",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )


class Event(Base):
    """Unified common event model normalized across all evidence sources."""

    __tablename__ = "events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    event_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    evidence_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    operating_system: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown", index=True)
    source_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    record_number: Mapped[int | None] = mapped_column(Integer, nullable=True)

    original_timestamp: Mapped[str | None] = mapped_column(String(128), nullable=True)
    normalized_timestamp: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    normalized_timestamp_iso: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    original_timezone: Mapped[str | None] = mapped_column(String(64), nullable=True)
    timezone_known: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timestamp_status: Mapped[str] = mapped_column(String(48), nullable=False, default="MISSING", index=True)
    timestamp_assumption: Mapped[str | None] = mapped_column(String(255), nullable=True)
    timestamp_error: Mapped[str | None] = mapped_column(Text, nullable=True)

    username: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    process_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    process_id: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    file_path: Mapped[str | None] = mapped_column(String(512), nullable=True)
    event_description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="INFO", index=True)
    additional_metadata: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_record: Mapped[str | None] = mapped_column(Text, nullable=True)
    extraction_status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    evidence: Mapped["Evidence"] = relationship("Evidence", back_populates="events")
    anomalies: Mapped[list["TimestampAnomaly"]] = relationship(
        "TimestampAnomaly",
        back_populates="event",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )
    correlation_links: Mapped[list["CorrelationRelationship"]] = relationship(
        "CorrelationRelationship",
        back_populates="event",
        cascade="all, delete-orphan",
        passive_deletes=True,
    )

    __table_args__ = (
        Index("ix_events_norm_ts_source", "normalized_timestamp", "source_type"),
        Index("ix_events_corr_ids", "username", "ip_address", "hostname"),
    )


class TimestampAnomaly(Base):
    """Represents a rule-based timestamp anomaly indicator requiring investigator review."""

    __tablename__ = "timestamp_anomalies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    anomaly_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    event_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("events.id", ondelete="CASCADE"), nullable=True, index=True
    )
    evidence_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )
    anomaly_category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    observed_timestamp: Mapped[str | None] = mapped_column(String(128), nullable=True)
    comparison_timestamp: Mapped[str | None] = mapped_column(String(128), nullable=True)
    time_difference_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, default="MEDIUM", index=True)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    detection_rule: Mapped[str] = mapped_column(String(128), nullable=False)
    recommended_verification: Mapped[str] = mapped_column(Text, nullable=False)
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, default="UNVERIFIED")
    investigator_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    event: Mapped["Event | None"] = relationship("Event", back_populates="anomalies")
    evidence: Mapped["Evidence"] = relationship("Evidence", back_populates="anomalies")


class CorrelationGroup(Base):
    """Represents a group of cross-source events sharing identifiers within a rule window."""

    __tablename__ = "correlation_groups"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    applied_rule: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    matching_identifiers_json: Mapped[str] = mapped_column(Text, nullable=False)
    primary_identifier_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    primary_identifier_value: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source_evidence_ids_json: Mapped[str] = mapped_column(Text, nullable=False)
    source_filenames_json: Mapped[str] = mapped_column(Text, nullable=False)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    time_window_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900)
    time_span_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    timestamp_reliability: Mapped[str] = mapped_column(String(32), nullable=False, default="RELIABLE")
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    confidence_note: Mapped[str] = mapped_column(Text, nullable=False)
    investigator_status: Mapped[str] = mapped_column(String(32), nullable=False, default="NEEDS_REVIEW")
    investigator_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, onupdate=utc_now)

    relationships: Mapped[list["CorrelationRelationship"]] = relationship(
        "CorrelationRelationship", back_populates="group", cascade="all, delete-orphan"
    )


class CorrelationRelationship(Base):
    """Associates individual events with a correlation group."""

    __tablename__ = "correlation_relationships"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    correlation_group_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("correlation_groups.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("events.id", ondelete="CASCADE"), nullable=False, index=True
    )
    evidence_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )
    matched_identifier_type: Mapped[str] = mapped_column(String(64), nullable=False)
    matched_identifier_value: Mapped[str] = mapped_column(String(255), nullable=False)
    role_in_group: Mapped[str] = mapped_column(String(32), nullable=False, default="RELATED")
    time_offset_from_start_seconds: Mapped[float | None] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    group: Mapped["CorrelationGroup"] = relationship("CorrelationGroup", back_populates="relationships")
    event: Mapped["Event"] = relationship("Event", back_populates="correlation_links")


class ProcessingLog(Base):
    """Tracks record-level and stage-level processing results, including rejected records."""

    __tablename__ = "processing_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    evidence_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("evidence.id", ondelete="CASCADE"), nullable=False, index=True
    )
    stage: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    record_reference: Mapped[str | None] = mapped_column(String(128), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now)

    evidence: Mapped["Evidence"] = relationship("Evidence", back_populates="processing_logs")


class AuditLog(Base):
    """Application-level forensic audit log recording investigative and processing actions."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor: Mapped[str] = mapped_column(String(128), nullable=False, default="Local Investigator")
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    details: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="SUCCESS")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, index=True)


class InvestigationReport(Base):
    """Tracks generated PDF and CSV forensic investigation reports."""

    __tablename__ = "investigation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_uid: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    report_scope: Mapped[str] = mapped_column(String(64), nullable=False, default="FULL_INVESTIGATION")
    file_path: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    investigator_name: Mapped[str] = mapped_column(String(128), nullable=False)
    investigator_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    include_demo: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utc_now, index=True)
