from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from core.anomaly_detector import run_anomaly_detection
from database.db import Base
from database.models import Evidence, Event


@pytest.fixture
def session():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    db_session = sessionmaker(bind=engine)()
    yield db_session
    db_session.close()
    engine.dispose()


def _evidence(session, uid: str, filename: str) -> Evidence:
    evidence = Evidence(
        evidence_uid=uid,
        original_filename=filename,
        stored_filename=filename,
        original_path=filename,
        file_extension="log",
        source_type="linux_auth",
        operating_system="Linux",
        file_size=1,
        sha256_hash=uid,
    )
    session.add(evidence)
    session.flush()
    return evidence


def _event(
    session,
    *,
    uid: str,
    evidence: Evidence,
    timestamp: datetime,
) -> Event:
    event = Event(
        event_uid=uid,
        evidence_id=evidence.id,
        source_type="linux_auth",
        operating_system="Linux",
        source_filename=evidence.original_filename,
        event_type="LINUX_AUTH_EVENT",
        record_number=1,
        original_timestamp=timestamp.isoformat(),
        normalized_timestamp=timestamp,
        normalized_timestamp_iso=timestamp.isoformat() + "Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        username="alice",
        ip_address="10.0.0.5",
        hostname="host-a",
        event_description="Authentication event",
        severity="INFO",
    )
    session.add(event)
    session.flush()
    return event


def test_cross_source_clock_discrepancy_rule_still_detects_match(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    start = datetime(2026, 12, 27, 10, 0)
    _event(session, uid="EVT-1", evidence=first, timestamp=start)
    _event(
        session,
        uid="EVT-2",
        evidence=second,
        timestamp=start + timedelta(minutes=5),
    )
    session.commit()

    findings = run_anomaly_detection(
        session,
        reference_time_utc=datetime(2026, 12, 27, 12),
    )

    discrepancy = [
        finding
        for finding in findings
        if finding.anomaly_category == "POTENTIAL_CLOCK_DISCREPANCY"
    ]
    assert len(discrepancy) == 1
    assert discrepancy[0].time_difference_seconds == 300
