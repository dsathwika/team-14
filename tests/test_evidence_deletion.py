import importlib.util
import sys
import types
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask


@pytest.fixture
def evidence_module(monkeypatch):
    evtx_package = types.ModuleType("Evtx")
    evtx_package.__path__ = []
    evtx_nodes = types.ModuleType("Evtx.Nodes")
    evtx_nodes.ValueNode = object
    evtx_module = types.ModuleType("Evtx.Evtx")
    evtx_module.Evtx = object

    monkeypatch.setitem(sys.modules, "Evtx", evtx_package)
    monkeypatch.setitem(sys.modules, "Evtx.Nodes", evtx_nodes)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", evtx_module)

    module_path = Path(__file__).resolve().parents[1] / "routes" / "evidence.py"
    spec = importlib.util.spec_from_file_location(
        "evidence_deletion_under_test",
        module_path,
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeSession:
    def __init__(self):
        self.commits = 0
        self.rollbacks = 0
        self.info = {}

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1

    def delete(self, _record):
        pass

    def flush(self):
        pass

    def close(self):
        pass


class _FakeQuery:
    def __init__(self, evidence):
        self.evidence = evidence

    def filter(self, *_args):
        return self

    def order_by(self, *_args):
        return self

    def first(self):
        return self.evidence

    def all(self):
        return [self.evidence]


def _configure_route_test(evidence_module, monkeypatch, evidence):
    db = _FakeSession()
    db.query = lambda _model: _FakeQuery(evidence)

    monkeypatch.setattr(evidence_module, "SessionLocal", lambda: db)
    monkeypatch.setattr(evidence_module, "_actor", lambda: "tester")
    monkeypatch.setattr(
        evidence_module,
        "_queue_evidence_file_cleanup",
        lambda _db, _evidence: None,
    )
    monkeypatch.setattr(
        evidence_module,
        "log_audit",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        evidence_module,
        "_refresh_analysis",
        lambda _db: None,
    )
    monkeypatch.setattr(
        evidence_module,
        "finalize_pending_storage_deletes",
        lambda _db: [],
    )

    return db


def test_database_delete_does_not_run_analysis_refresh(
    evidence_module,
    monkeypatch,
):
    db = _FakeSession()
    evidence = SimpleNamespace(
        id=1,
        evidence_uid="EVD-TEST",
        original_filename="test.log",
    )
    refresh_calls = []

    monkeypatch.setattr(evidence_module, "_actor", lambda: "tester")
    monkeypatch.setattr(
        evidence_module,
        "_queue_evidence_file_cleanup",
        lambda _db, _evidence: None,
    )
    monkeypatch.setattr(
        evidence_module,
        "log_audit",
        lambda *_args, **_kwargs: None,
    )
    monkeypatch.setattr(
        evidence_module,
        "_refresh_analysis",
        lambda _db: refresh_calls.append(True),
    )

    deleted = evidence_module._delete_evidence_records(db, [evidence])

    assert deleted == [{
        "id": 1,
        "evidence_uid": "EVD-TEST",
        "filename": "test.log",
    }]
    assert refresh_calls == []


def test_analysis_refresh_failure_does_not_roll_back_evidence_commit(
    evidence_module,
    monkeypatch,
):
    db = _FakeSession()

    def fail_refresh(_db):
        raise RuntimeError("refresh failed")

    monkeypatch.setattr(evidence_module, "_refresh_analysis", fail_refresh)
    monkeypatch.setattr(
        evidence_module,
        "finalize_pending_storage_deletes",
        lambda _db: [],
    )

    payload, status_code = evidence_module._finalize_deletion_response(
        db,
        [{"id": 1, "evidence_uid": "EVD-TEST", "filename": "test.log"}],
    )

    assert db.commits == 1
    assert db.rollbacks == 1
    assert status_code == 207
    assert payload["status"] == "partial"
    assert payload["analysis_refresh_error"] == "RuntimeError: refresh failed"
    assert payload["failed"] == []


def test_single_delete_route_returns_success(evidence_module, monkeypatch):
    evidence = SimpleNamespace(
        id=1,
        evidence_uid="EVD-TEST",
        original_filename="test.log",
    )
    _configure_route_test(evidence_module, monkeypatch, evidence)
    app = Flask(__name__)

    with app.test_request_context():
        response, status_code = evidence_module.api_delete_evidence(1)

    assert status_code == 200
    assert response.get_json()["status"] == "ok"


def test_bulk_delete_route_returns_success(evidence_module, monkeypatch):
    evidence = SimpleNamespace(
        id=1,
        evidence_uid="EVD-TEST",
        original_filename="test.log",
    )
    _configure_route_test(evidence_module, monkeypatch, evidence)
    app = Flask(__name__)

    with app.test_request_context(
        method="DELETE",
        json={"evidence_ids": [1]},
    ):
        response, status_code = evidence_module.api_bulk_delete_evidence()

    assert status_code == 200
    assert response.get_json()["status"] == "ok"
