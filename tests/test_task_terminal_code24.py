"""Terminal-code consistency without a database, service or external calls."""

import asyncio
from contextlib import contextmanager
from copy import deepcopy
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4

import pytest
import sqlalchemy as sa

from datapilot.analysis.journal import QueryJournal
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.recovery.result_code import terminal_code
from datapilot.recovery.store import JobStore, LeaseToken
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope
from datapilot.tasks import service as task_service


@pytest.fixture
def scope():
    return TrustedScope(
        principal_id="terminal-code24",
        label="终态错误码验证",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )


@pytest.mark.parametrize(
    "status,result,previous,expected",
    [
        (
            "failed",
            {"status": "failed", "error": {"code": "model_input_limit"}},
            "ok",
            "model_input_limit",
        ),
        (
            "failed",
            {"status": "failed", "error": {"code": "ok"}},
            "checkpoint_pause",
            "analysis_failed",
        ),
        (
            "failed",
            {"status": "failed", "error": {"code": "private\nmessage"}},
            "ok",
            "analysis_failed",
        ),
        ("failed", {"status": "failed", "error": {"code": ["private"]}}, "ok", "analysis_failed"),
        ("failed", {"status": "failed", "error": "private"}, "ok", "analysis_failed"),
        (
            "failed",
            {"status": "completed", "error": {"code": "wrong_status"}},
            "ok",
            "analysis_failed",
        ),
        ("failed", None, "ok", "analysis_failed"),
        ("completed", {"status": "completed"}, "checkpoint_pause", "ok"),
        ("completed", {"status": "clarification_required"}, "checkpoint_pause", "ok"),
        ("completed", {"status": "unsupported"}, "checkpoint_pause", "ok"),
        ("cancelled", {"status": "cancelled"}, "ok", "task_cancelled"),
        ("blocked", None, "recovery_operation_uncertain", "recovery_operation_uncertain"),
        ("suspended", None, "checkpoint_pause", "checkpoint_pause"),
        ("running", None, "worker_shutdown", "worker_shutdown"),
    ],
)
def test_code_rules_preserve_control_semantics(status, result, previous, expected):
    original = deepcopy(result)
    assert terminal_code(status, result, previous) == expected
    assert result == original


@pytest.mark.parametrize(
    "result_status,error,expected_status,expected_code",
    [
        ("failed", {"code": "model_input_limit"}, "failed", "model_input_limit"),
        ("failed", {"code": "ok"}, "failed", "analysis_failed"),
        ("completed", None, "completed", "ok"),
        ("clarification_required", None, "completed", "ok"),
        ("unsupported", None, "completed", "ok"),
        ("cancelled", {"code": "task_cancelled"}, "cancelled", "task_cancelled"),
    ],
)
def test_finalize_persists_code_with_same_frozen_result(
    scope, monkeypatch, result_status, error, expected_status, expected_code
):
    token = LeaseToken(
        uuid4(), scope.principal_id, scope.org_id, digest(scope), uuid4(), 1, "b" * 64, 0
    )
    result = {"query_id": str(token.query_id), "status": result_status, "error": error}
    original = deepcopy(result)
    writes = []

    class Connection:
        def execute(self, statement):
            if isinstance(statement, sa.sql.Select):
                return SimpleNamespace(
                    mappings=lambda: SimpleNamespace(one=lambda: {"status": "running"})
                )
            writes.append(statement)

    @contextmanager
    def transaction():
        yield Connection()

    store = JobStore(None)
    store._transaction = transaction
    store._job = lambda *_: {"status": "running", "code": "checkpoint_pause"}
    store._checked = Mock()
    store._clock = lambda _: datetime.now(UTC)
    store._finish_attempt = Mock()
    monkeypatch.setattr(QueryJournal, "_append", Mock())
    assert store.finalize(token, scope, result) == original
    update = next(statement for statement in writes if statement.table is analysis_jobs)
    values = update.compile().params
    assert values["status"] == expected_status
    assert values["code"] == expected_code
    assert values["result_sha256"] == digest(original)
    assert result == original
    store._checked.assert_called()


def test_finalize_idempotent_old_terminal_does_not_rewrite_history(scope):
    token = LeaseToken(
        uuid4(), scope.principal_id, scope.org_id, digest(scope), uuid4(), 1, "b" * 64, 0
    )
    result = {
        "query_id": str(token.query_id),
        "status": "failed",
        "error": {"code": "model_input_limit"},
    }
    connection = SimpleNamespace(scalar=Mock(return_value=result), execute=Mock())

    @contextmanager
    def transaction():
        yield connection

    store = JobStore(None)
    store._transaction = transaction
    store._job = lambda *_: {"status": "failed", "code": "ok", "result_sha256": digest(result)}
    assert store.finalize(token, scope, result) == result
    connection.execute.assert_not_called()


def status_fixture(monkeypatch, *, status="failed", code="ok", result=None):
    query_id = uuid4()
    if result is None and status in {"failed", "completed", "cancelled"}:
        result = {
            "query_id": str(query_id),
            "status": status,
            "error": {"code": "model_input_limit", "message": "安全提示"},
        }
    snapshot = {
        "job": {
            "query_id": query_id,
            "status": status,
            "code": code,
            "result_sha256": digest(result) if result is not None else None,
            "fence": 1,
            "attempt_id": None,
            "lease_until": None,
            "deadline": datetime.now(UTC),
            "model_count": 3,
            "tool_count": 4,
            "cost_micro": 8795,
            "reserved_micro": 0,
        },
        "result": result,
        "reference_date": "2026-10-31",
        "created_at": "now",
        "dispatch": {"status": "done"},
        "cancellation": {"state": "none"},
        "parent_query_id": None,
    }
    reader = Mock()
    reader.snapshot.return_value = snapshot
    monkeypatch.setattr(task_service, "TaskReader", Mock(return_value=reader))
    service = object.__new__(task_service.TaskService)
    service.engine = None
    service.store = SimpleNamespace(cancellation=True)
    service.input_body = Mock(return_value=SimpleNamespace(question="模拟经营问题"))
    return service, reader, snapshot


@pytest.mark.parametrize(
    "status,previous,expected",
    [
        ("failed", "ok", "model_input_limit"),
        ("completed", "checkpoint_pause", "ok"),
        ("cancelled", "ok", "task_cancelled"),
        ("blocked", "recovery_data_changed", "recovery_data_changed"),
        ("suspended", "checkpoint_pause", "checkpoint_pause"),
    ],
)
def test_status_derives_verified_code_without_mutating_history(
    monkeypatch, scope, status, previous, expected
):
    service, reader, snapshot = status_fixture(monkeypatch, status=status, code=previous)
    original = deepcopy(snapshot)
    response = asyncio.run(service.status(str(snapshot["job"]["query_id"]), scope))
    assert response["code"] == expected
    assert response["result"] == original["result"]
    assert snapshot == original
    reader.snapshot.assert_called_once_with(str(snapshot["job"]["query_id"]), scope)


def test_corrupted_result_rejected_before_code_or_input_is_exposed(monkeypatch, scope):
    service, _, snapshot = status_fixture(monkeypatch)
    snapshot["result"]["error"] = {"code": "private_material", "message": "private message"}
    with pytest.raises(SemanticError) as failure:
        asyncio.run(service.status(str(snapshot["job"]["query_id"]), scope))
    assert failure.value.code == "task_result_integrity"
    assert "private" not in str(failure.value.public())
    service.input_body.assert_not_called()


def test_unauthorized_status_does_not_interpret_result(monkeypatch, scope):
    service, reader, _ = status_fixture(monkeypatch)
    reader.snapshot.side_effect = SemanticError("queue_task_not_found", "未找到任务", status=404)
    derive = Mock(side_effect=AssertionError("must not inspect result before authorization"))
    monkeypatch.setattr(task_service, "terminal_code", derive)
    with pytest.raises(SemanticError) as failure:
        asyncio.run(service.status(str(uuid4()), scope))
    assert failure.value.status == 404
    derive.assert_not_called()
    service.input_body.assert_not_called()


def test_list_derives_same_verified_terminal_code(monkeypatch, scope):
    service, reader, snapshot = status_fixture(monkeypatch)
    reader.list.return_value = {
        "items": [{"query_id": str(snapshot["job"]["query_id"]), "status": "failed", "code": "ok"}],
        "next_cursor": None,
    }
    original = deepcopy(snapshot)
    page = asyncio.run(service.list(scope))
    assert page["items"][0]["code"] == "model_input_limit"
    assert snapshot == original


def test_list_rejects_corrupted_result_before_deriving_code(monkeypatch, scope):
    service, reader, snapshot = status_fixture(monkeypatch)
    snapshot["job"]["result_sha256"] = "f" * 64
    reader.list.return_value = {
        "items": [{"query_id": str(snapshot["job"]["query_id"]), "status": "failed", "code": "ok"}],
        "next_cursor": None,
    }
    with pytest.raises(SemanticError) as failure:
        asyncio.run(service.list(scope))
    assert failure.value.code == "task_result_integrity"
    service.input_body.assert_not_called()
