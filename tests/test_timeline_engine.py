from datetime import datetime

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from core.timeline_engine import query_timeline_events, serialize_event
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


def _add_event(session, *, uid: str, timestamp: datetime, original: str) -> Event:
    evidence = session.query(Evidence).first()
    event = Event(
        event_uid=uid,
        evidence_id=evidence.id,
        source_type="linux_auth",
        operating_system="Linux",
        source_filename=evidence.original_filename,
        event_type="LINUX_AUTH_EVENT",
        original_timestamp=original,
        normalized_timestamp=timestamp,
        normalized_timestamp_iso=timestamp.isoformat() + " (assumed UTC)",
        timezone_known=False,
        timestamp_status="ASSUMED_UTC_FROM_NAIVE",
        event_description=f"Event at {original}",
        severity="INFO",
    )
    session.add(event)
    session.flush()
    return event


def test_timeline_sorting_and_date_filtering(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="auth.log",
        stored_filename="auth.log",
        original_path="auth.log",
        file_extension="log",
        source_type="linux_auth",
        operating_system="Linux",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()

    first = _add_event(
        session,
        uid="EVT-1",
        timestamp=datetime(2026, 12, 22, 10, 0),
        original="Dec 22 10:00:00",
    )
    second = _add_event(
        session,
        uid="EVT-2",
        timestamp=datetime(2026, 12, 22, 11, 0),
        original="Dec 22 11:00:00",
    )
    third = _add_event(
        session,
        uid="EVT-3",
        timestamp=datetime(2026, 12, 22, 12, 0),
        original="Dec 22 12:00:00",
    )
    session.commit()

    descending = query_timeline_events(session, sort_order="desc")
    ascending = query_timeline_events(
        session,
        start_time="2026-12-22T10:30:00",
        end_time="2026-12-22T11:30:00",
        sort_order="asc",
    )

    assert [event["event_uid"] for event in descending["events"]] == [
        third.event_uid,
        second.event_uid,
        first.event_uid,
    ]
    assert [event["event_uid"] for event in ascending["events"]] == [
        second.event_uid,
    ]


def test_original_timestamp_is_preserved_during_serialization(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="auth.log",
        stored_filename="auth.log",
        original_path="auth.log",
        file_extension="log",
        source_type="linux_auth",
        operating_system="Linux",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    event = _add_event(
        session,
        uid="EVT-1",
        timestamp=datetime(2026, 12, 22, 10, 0),
        original="Dec 22 10:00:00",
    )
    session.commit()

    serialized = serialize_event(event)

    assert serialized["original_timestamp"] == "Dec 22 10:00:00"
    assert serialized["normalized_timestamp"] == "2026-12-22 10:00:00"
    assert serialized["normalized_timestamp_iso"] == (
        "2026-12-22T10:00:00 (assumed UTC)"
    )


def test_oracle_event_presentation_uses_provider_and_separates_message(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="Application.evtx",
        stored_filename="Application.evtx",
        original_path="Application.evtx",
        file_extension="evtx",
        source_type="windows_evtx",
        operating_system="Windows",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    oracle_message = (
        "LENGTH: '397' ACTION :[31] "
        "'select count(*) from v$instance' DATABASE USER:[1] '/'"
    )
    event = Event(
        event_uid="EVT-ORACLE",
        evidence_id=evidence.id,
        source_type="windows_evtx",
        operating_system="Windows",
        source_filename=evidence.original_filename,
        event_type="WINDOWS_EVENT_34",
        original_timestamp="2026-12-22 10:00:00",
        normalized_timestamp=datetime(2026, 12, 22, 10, 0),
        normalized_timestamp_iso="2026-12-22T10:00:00Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        event_description=(
            "Windows Event ID 34 | Provider=Oracle.xe | Channel=Application "
            f"| Details=[{oracle_message}]"
        ),
        additional_metadata=(
            '{"provider":"Oracle.xe","channel":"Application",'
            '"windows_event_id":"34","unnamed_data":["'
            + oracle_message
            + '"]}'
        ),
        raw_record="<Event>original forensic XML</Event>",
        severity="INFO",
    )
    session.add(event)
    session.commit()

    serialized = serialize_event(event)

    assert serialized["event_title"] == "Oracle database activity"
    assert serialized["event_category"] == "ORACLE_DATABASE_ACTIVITY"
    assert serialized["event_description"] == (
        "Oracle database activity: select count(*) from v$instance"
    )
    assert serialized["provider"] == "Oracle.xe"
    assert serialized["channel"] == "Application"
    assert serialized["event_id"] == "34"
    assert serialized["original_message"] == oracle_message
    assert serialized["raw_record"] == "<Event>original forensic XML</Event>"


def test_dellaudio_event_is_interpreted_by_provider_and_event_data(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="DellAudio.evtx",
        stored_filename="DellAudio.evtx",
        original_path="DellAudio.evtx",
        file_extension="evtx",
        source_type="windows_evtx",
        operating_system="Windows",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    event = Event(
        event_uid="EVT-DELLAUDIO",
        evidence_id=evidence.id,
        source_type="windows_evtx",
        operating_system="Windows",
        source_filename=evidence.original_filename,
        event_type="WINDOWS_EVENT_7",
        original_timestamp="2026-12-22 10:00:00",
        normalized_timestamp=datetime(2026, 12, 22, 10, 0),
        normalized_timestamp_iso="2026-12-22T10:00:00Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        event_description="Windows Event ID 7 | Provider=RtkLogging | Channel=DellAudio",
        additional_metadata=(
            '{"provider":"RtkLogging","channel":"DellAudio",'
            '"windows_event_id":"7","event_data":'
            '{"Dell_Audio_Default_Endpt_Change":'
            '"Default Playback device change (Console)"}}'
        ),
        raw_record="<Event>original DellAudio XML</Event>",
        severity="INFO",
    )
    session.add(event)
    session.commit()

    serialized = serialize_event(event)

    assert serialized["event_title"] == "Default playback device changed"
    assert serialized["event_description"] == (
        "The default audio playback device was changed."
    )
    assert serialized["event_category"] == "DEVICE_ACTIVITY"
    assert serialized["investigation_relevance"] == "CONFIGURATION"
    assert serialized["original_message"] == (
        "Dell_Audio_Default_Endpt_Change: "
        "Default Playback device change (Console)"
    )
    assert serialized["raw_record"] == "<Event>original DellAudio XML</Event>"


def test_known_windows_security_event_is_not_treated_as_generic(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="Security.evtx",
        stored_filename="Security.evtx",
        original_path="Security.evtx",
        file_extension="evtx",
        source_type="windows_evtx",
        operating_system="Windows",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    event = Event(
        event_uid="EVT-4624",
        evidence_id=evidence.id,
        source_type="windows_evtx",
        operating_system="Windows",
        source_filename=evidence.original_filename,
        event_type="WINDOWS_LOGON_SUCCESS",
        original_timestamp="2026-12-22 10:00:00",
        normalized_timestamp=datetime(2026, 12, 22, 10, 0),
        normalized_timestamp_iso="2026-12-22T10:00:00Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        username="alice",
        ip_address="10.0.0.5",
        hostname="host-a",
        event_description="Windows Event ID 4624",
        additional_metadata=(
            '{"provider":"Microsoft-Windows-Security-Auditing",'
            '"channel":"Security","windows_event_id":"4624",'
            '"event_data":{"TargetUserName":"alice","IpAddress":"10.0.0.5"}}'
        ),
        raw_record="<Event>original security XML</Event>",
        severity="INFO",
    )
    session.add(event)
    session.commit()

    serialized = serialize_event(event)

    assert serialized["event_title"] == "Successful Windows sign-in"
    assert serialized["event_category"] == "AUTHENTICATION"
    assert serialized["investigation_relevance"] == "AUTHENTICATION"
    assert "alice" in serialized["event_description"]
    assert "10.0.0.5" in serialized["event_description"]


def test_timeline_intelligence_filters_and_metadata_search(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="DellAudio.evtx",
        stored_filename="DellAudio.evtx",
        original_path="DellAudio.evtx",
        file_extension="evtx",
        source_type="windows_evtx",
        operating_system="Windows",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    event = Event(
        event_uid="EVT-DELLAUDIO",
        evidence_id=evidence.id,
        source_type="windows_evtx",
        operating_system="Windows",
        source_filename=evidence.original_filename,
        event_type="WINDOWS_EVENT_7",
        normalized_timestamp=datetime(2026, 12, 22, 10, 0),
        normalized_timestamp_iso="2026-12-22T10:00:00Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        event_description="Dell Audio endpoint configuration changed",
        additional_metadata=(
            '{"provider":"RtkLogging","channel":"DellAudio",'
            '"windows_event_id":"7","event_data":'
            '{"Dell_Audio_Default_Endpt_Change":'
            '"Default Playback device change"}}'
        ),
        raw_record="<Event>original DellAudio XML</Event>",
        severity="INFO",
    )
    session.add(event)
    session.commit()

    result = query_timeline_events(
        session,
        event_category="DEVICE_ACTIVITY",
        provider="RtkLogging",
        event_id="7",
        investigation_relevance="CONFIGURATION",
        search="Default Playback",
    )

    assert result["pagination"]["total"] == 1
    assert result["events"][0]["event_uid"] == "EVT-DELLAUDIO"


def test_unknown_event_uses_transparent_fallback(session):
    evidence = Evidence(
        evidence_uid="E1",
        original_filename="unknown.bin",
        stored_filename="unknown.bin",
        original_path="unknown.bin",
        file_extension="bin",
        source_type="custom",
        operating_system="Unknown",
        file_size=1,
        sha256_hash="hash",
    )
    session.add(evidence)
    session.flush()
    event = Event(
        event_uid="EVT-UNKNOWN",
        evidence_id=evidence.id,
        source_type="custom",
        operating_system="Unknown",
        source_filename=evidence.original_filename,
        event_type="CUSTOM_EVENT",
        normalized_timestamp=datetime(2026, 12, 22, 10, 0),
        normalized_timestamp_iso="2026-12-22T10:00:00Z",
        timezone_known=True,
        timestamp_status="NORMALIZED",
        event_description="",
        raw_record="",
        severity="INFO",
    )
    session.add(event)
    session.commit()

    serialized = serialize_event(event)

    assert serialized["event_title"] == "Event recorded"
    assert serialized["event_description"] == (
        "Event recorded; interpretation unavailable."
    )
    assert serialized["event_category"] == "UNKNOWN"
    assert serialized["interpretation_status"] == "FALLBACK"
