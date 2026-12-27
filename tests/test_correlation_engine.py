from datetime import datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from core.correlation_engine import run_cross_source_correlation
from database.db import Base
from database.models import CorrelationRelationship, Evidence, Event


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
    timestamp: datetime | None,
    username: str | None = "alice",
    ip_address: str | None = "10.0.0.5",
    hostname: str | None = "host.example",
) -> Event:
    event = Event(
        event_uid=uid,
        evidence_id=evidence.id,
        source_type="linux_auth",
        operating_system="Linux",
        source_filename=evidence.original_filename,
        event_type="LINUX_AUTH_EVENT",
        original_timestamp=timestamp.isoformat() if timestamp else None,
        normalized_timestamp=timestamp,
        normalized_timestamp_iso=timestamp.isoformat() + "Z" if timestamp else None,
        timezone_known=timestamp is not None,
        timestamp_status="NORMALIZED" if timestamp else "MISSING",
        username=username,
        ip_address=ip_address,
        hostname=hostname,
        event_description="Authentication event",
        severity="INFO",
    )
    session.add(event)
    session.flush()
    return event


def test_normalized_username_ip_creates_one_strong_group(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    timestamp = datetime(2026, 12, 27, 10, 0)
    _event(
        session,
        uid="EVT-1",
        evidence=first,
        timestamp=timestamp,
        username=" Alice ",
        ip_address="2001:0DB8::1",
        hostname="HOST.Example.",
    )
    _event(
        session,
        uid="EVT-2",
        evidence=second,
        timestamp=timestamp,
        username="alice",
        ip_address="2001:db8::1",
        hostname="host.example",
    )
    session.commit()

    groups = run_cross_source_correlation(session, time_window_minutes=15)

    assert len(groups) == 1
    assert groups[0].applied_rule == "CORR_MULTI_ID_USER_AND_IP_SEQUENCE"
    assert session.query(CorrelationRelationship).count() == 2


def test_generic_identifiers_do_not_create_correlations(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    timestamp = datetime(2026, 12, 27, 10, 0)
    _event(
        session,
        uid="EVT-1",
        evidence=first,
        timestamp=timestamp,
        username="root",
        ip_address="127.0.0.1",
        hostname="server",
    )
    _event(
        session,
        uid="EVT-2",
        evidence=second,
        timestamp=timestamp,
        username="root",
        ip_address="127.0.0.1",
        hostname="server",
    )
    session.commit()

    assert run_cross_source_correlation(session) == []


def test_missing_timestamp_does_not_create_correlation(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    _event(session, uid="EVT-1", evidence=first, timestamp=None)
    _event(session, uid="EVT-2", evidence=second, timestamp=None)
    session.commit()

    assert run_cross_source_correlation(session) == []


def test_events_outside_time_window_do_not_correlate(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    start = datetime(2026, 12, 27, 10, 0)
    _event(session, uid="EVT-1", evidence=first, timestamp=start)
    _event(
        session,
        uid="EVT-2",
        evidence=second,
        timestamp=start + timedelta(minutes=20),
    )
    session.commit()

    assert run_cross_source_correlation(session, time_window_minutes=15) == []


def test_same_evidence_does_not_create_cross_source_correlation(session):
    evidence = _evidence(session, "E1", "first.log")
    timestamp = datetime(2026, 12, 27, 10, 0)
    _event(session, uid="EVT-1", evidence=evidence, timestamp=timestamp)
    _event(session, uid="EVT-2", evidence=evidence, timestamp=timestamp)
    session.commit()

    assert run_cross_source_correlation(session) == []


def test_rebuild_removes_old_groups_and_relationship_duplicates(session):
    first = _evidence(session, "E1", "first.log")
    second = _evidence(session, "E2", "second.log")
    timestamp = datetime(2026, 12, 27, 10, 0)
    _event(session, uid="EVT-1", evidence=first, timestamp=timestamp)
    _event(session, uid="EVT-2", evidence=second, timestamp=timestamp)
    session.commit()

    first_run = run_cross_source_correlation(session)
    session.commit()
    session.expunge_all()
    second_run = run_cross_source_correlation(session)
    session.commit()

    assert len(first_run) == len(second_run) == 1
    assert session.query(CorrelationRelationship).count() == 2
