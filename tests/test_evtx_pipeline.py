from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from database.db import Base
from database.models import Evidence
from parsers.evtx_parser import iter_evtx_evidence, parse_evtx_evidence
from services.evidence_service import (
    DuplicateEvidenceError,
    ingest_evidence_file,
)


EVTX_PATH = Path(__file__).resolve().parents[1] / "test_files" / "DellAudio.evtx"


def test_evtx_parser_extracts_named_event_data_incrementally():
    events = []
    rejected = []

    for event, rejection in iter_evtx_evidence(EVTX_PATH):
        if event is not None:
            events.append(event)
        if rejection is not None:
            rejected.append(rejection)

    assert len(events) == 569
    assert rejected == []
    assert events[0]["additional_metadata"]["event_data"][
        "Dell_Audio_Default_Endpt_Change"
    ] == "Default Recording device change (Console)."
    assert events[0]["additional_metadata"]["raw_record_format"] == (
        "EVTX_BINARY_HEX"
    )
    assert events[0]["raw_record"].startswith("2a2a")


def test_evtx_compatibility_parser_returns_all_records():
    events, rejected = parse_evtx_evidence(EVTX_PATH)

    assert len(events) == 569
    assert rejected == []


def test_evtx_ingestion_batches_and_detects_duplicate():
    engine = create_engine("sqlite:///:memory:", future=True)
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()

    with TemporaryDirectory() as temp_dir:
        temp_path = Path(temp_dir)
        evidence = ingest_evidence_file(
            session,
            source_path=EVTX_PATH,
            include_metadata_events=False,
            auto_analyze=False,
            upload_folder=temp_path / "uploads",
            processed_folder=temp_path / "processed",
        )
        session.commit()

        assert evidence.processing_status == "COMPLETED"
        assert evidence.processed_records == 569
        assert evidence.total_records == 569
        assert session.query(Evidence).count() == 1

        with pytest.raises(DuplicateEvidenceError):
            ingest_evidence_file(
                session,
                source_path=EVTX_PATH,
                include_metadata_events=False,
                auto_analyze=False,
                upload_folder=temp_path / "uploads",
                processed_folder=temp_path / "processed",
            )

    session.close()
    engine.dispose()
