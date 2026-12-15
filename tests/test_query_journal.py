"""Query journal contracts plus one reusable, isolated PostgreSQL acceptance helper."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, date, datetime
from threading import Barrier
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from datapilot.analysis.journal import MAX_RESULT_BYTES, QueryJournal
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope


def _scope():
    return TrustedScope(
        principal_id=f"journal-{uuid4().hex[:16]}",
        label="查询追踪集成测试",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )


def _start(journal, scope=None, **changes):
    values = {
        "request_sha256": "a" * 64,
        "mode": "intent",
        "reference_date": date(2026, 10, 23),
    }
    values.update(changes)
    return journal.start(scope or _scope(), **values)


@pytest.mark.parametrize(
    "changes",
    [
        {"request_sha256": None},
        {"request_sha256": "a" * 63},
        {"request_sha256": "A" * 64},
        {"request_sha256": "a" * 64 + "\n"},
        {"mode": "auto"},
        {"mode": None},
        {"reference_date": "2026-10-23"},
        {"reference_date": datetime(2026, 10, 23, tzinfo=UTC)},
    ],
)
def test_start_input_validation_precedes_database(changes):
    with pytest.raises(SemanticError) as error:
        _start(QueryJournal(None), **changes)
    assert error.value.code == "query_journal_invalid_input"


@pytest.mark.parametrize("scope", [None, {}, _scope().model_copy(update={"principal_id": " "})])
def test_journal_requires_trusted_nonblank_scope(scope):
    with pytest.raises(SemanticError) as error:
        QueryJournal(None).start(
            scope, request_sha256="a" * 64, mode="intent", reference_date=date(2026, 10, 23)
        )
    assert error.value.code == "query_journal_invalid_input"


@pytest.mark.parametrize("query_id", [None, False, 1, {}, "", "not-a-uuid"])
def test_query_id_validation_precedes_database(query_id):
    with pytest.raises(SemanticError) as error:
        QueryJournal(None).read(query_id, _scope())
    assert error.value.code == "query_journal_invalid_input"


@pytest.mark.parametrize(
    "stage,code,links",
    [
        ("started", "ok", None),
        ("finished", "ok", None),
        ("anything", "ok", None),
        (None, "ok", None),
        ("answer", "contains secret text", None),
        ("answer", "Uppercase", None),
        ("answer", "a" * 65, None),
        ("answer", "ok\n", None),
        ("answer", "ok", []),
        ("answer", "ok", {"payload": str(uuid4())}),
        ("answer", "ok", {"model_call_id": "not-a-uuid"}),
        ("answer", "ok", {"client_call_id": None}),
        ("answer", "ok", {"server_call_id": 12}),
    ],
)
def test_only_bounded_metadata_can_be_appended(stage, code, links):
    with pytest.raises(SemanticError) as error:
        QueryJournal(None).append(uuid4(), _scope(), stage, code, links)
    assert error.value.code == "query_journal_invalid_input"


@pytest.mark.parametrize(
    "changes",
    [
        {"query_id": str(uuid4())},
        {"query_id": None},
        {"status": "running"},
        {"status": "invented"},
        {"status": []},
        {"error": {"details": {"api_key": "never stored"}}},
        {"answer": {"SQL": "SELECT untrusted"}},
        {"question": "raw question"},
        {"proposal": {}},
        {"answer": {"text": "x" * MAX_RESULT_BYTES}},
        {"answer": float("nan")},
        {"answer": float("inf")},
        {"answer": object()},
        {"answer": {1: "non-string key"}},
        {"answer": "\ud800"},
    ],
)
def test_final_snapshot_is_bounded_json_without_raw_payload_fields(changes):
    query_id = uuid4()
    result = {"query_id": str(query_id), "status": "completed", **changes}
    with pytest.raises(SemanticError) as error:
        QueryJournal(None).finish(query_id, _scope(), result)
    assert error.value.code == "query_journal_invalid_input"


def test_snapshot_cycles_are_rejected_without_recursing_forever():
    query_id = uuid4()
    result = {"query_id": str(query_id), "status": "completed"}
    result["answer"] = result
    with pytest.raises(SemanticError) as error:
        QueryJournal(None).finish(query_id, _scope(), result)
    assert error.value.code == "query_journal_invalid_input"


def test_database_exceptions_are_sanitized():
    class UnavailableEngine:
        def begin(self):
            raise SQLAlchemyError("secret password in driver error")

    for action in (
        lambda: _start(QueryJournal(UnavailableEngine())),
        QueryJournal(UnavailableEngine()).data_batch,
    ):
        with pytest.raises(SemanticError) as error:
            action()
        assert error.value.code == "query_journal_unavailable"
        assert "password" not in str(error.value.public())


@pytest.mark.parametrize("rows", [[], [{}, {}]])
def test_data_batch_requires_one_unambiguous_import(rows):
    class FakeResult:
        def mappings(self):
            return self

        def all(self):
            return rows

    class FakeConnection:
        def execute(self, statement):
            # The production query names only the three column-granted fields.
            assert tuple(column.name for column in statement.selected_columns) == (
                "dataset_id",
                "manifest_sha256",
                "imported_at",
            )
            return FakeResult()

    journal = QueryJournal(None)

    @contextmanager
    def transaction():
        yield FakeConnection()

    journal._transaction = transaction
    with pytest.raises(SemanticError) as error:
        journal.data_batch()
    assert error.value.code == "provenance_unavailable"


def verify_query_journal_integration(postgres):
    """Run once through the existing isolated module fixture; preserve all query history."""
    owner = postgres["engines"]["owner"]
    app = postgres["engines"]["app"]
    reader = postgres["engines"]["reader"]
    with owner.connect() as connection:
        assert connection.scalar(sa.text("SELECT current_database()")) == "datapilot_test"
    journal = QueryJournal(app)
    scope = _scope()
    query_id = _start(journal, scope)
    assert isinstance(UUID(query_id), UUID)
    initial = journal.read(query_id, scope)
    assert initial["status"] == "running" and initial["result"] is None
    assert len(initial["events"]) == 1
    assert initial["events"][0]["stage"] == "started"
    assert initial["events"][0]["sequence"] == 1

    # Identity and exact permission-set hash all participate in ownership.
    for change in (
        {"principal_id": "other-principal"},
        {"org_id": "other-org"},
        {"metric_ids": frozenset({"paid_amount", "net_sales"})},
        {"dimension_ids": frozenset()},
    ):
        other = scope.model_copy(update=change)
        assert journal.read(query_id, other) is None
        with pytest.raises(SemanticError) as error:
            journal.append(query_id, other, "answer", "ok")
        assert error.value.code == "query_not_found"
    assert journal.read(uuid4(), scope) is None

    # Per-run row locking serialises MAX(sequence)+1 across independent sessions.
    barrier = Barrier(6)
    model_id = uuid4()

    def concurrent(index):
        barrier.wait(timeout=10)
        journal.append(
            query_id, scope, "model_intent", f"probe_{index}", {"model_call_id": model_id}
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(concurrent, range(6)))
    progressing = journal.read(query_id, scope)
    assert [event["sequence"] for event in progressing["events"]] == list(range(1, 8))
    assert {event["code"] for event in progressing["events"][1:]} == {
        f"probe_{index}" for index in range(6)
    }
    assert all(
        event["links"]["model_call_id"] == str(model_id) for event in progressing["events"][1:]
    )

    # Read-back is durable through a new journal, and caller mutation cannot change JSONB.
    final = {
        "query_id": query_id,
        "status": "completed",
        "mode": "intent",
        "selection": {"metrics": ["net_sales"]},
        "answer": {"text": "模拟经营数据"},
        "evidence": {"model_calls": [{"model_call_id": str(model_id)}], "tool_calls": []},
    }
    journal.finish(query_id, scope, final)
    final["answer"]["text"] = "mutated afterwards"
    complete = QueryJournal(app).read(query_id, scope)
    assert complete["status"] == "completed"
    assert complete["result"]["answer"]["text"] == "模拟经营数据"
    assert complete["events"][-1]["stage"] == "finished"
    assert complete["events"][-1]["code"] == "completed"
    assert len(complete["events"]) == 8
    for action in (
        lambda: journal.finish(query_id, scope, complete["result"]),
        lambda: journal.append(query_id, scope, "answer", "ok"),
    ):
        with pytest.raises(SemanticError) as error:
            action()
        assert error.value.code == "query_already_finished"

    # All supported terminal outcomes use the same validated completion transaction.
    for status in ("clarification_required", "unsupported", "failed", "cancelled"):
        other_id = _start(journal, scope)
        journal.finish(other_id, scope, {"query_id": other_id, "status": status})
        assert journal.read(other_id, scope)["status"] == status

    # SQL cannot finalize absent/mismatched payloads, nor overwrite a terminal record.
    pending = _start(journal, scope)
    for result in (
        None,
        {},
        {"query_id": pending, "status": "failed"},
        {"query_id": None, "status": "completed"},
    ):
        with pytest.raises(DBAPIError):
            with app.begin() as connection:
                connection.execute(
                    sa.update(query_runs)
                    .where(query_runs.c.query_id == UUID(pending))
                    .values(
                        status="completed", finished_at=sa.func.clock_timestamp(), result=result
                    )
                )
    with pytest.raises(DBAPIError):
        with app.begin() as connection:
            connection.execute(
                sa.update(query_runs)
                .where(query_runs.c.query_id == UUID(query_id))
                .values(result=complete["result"])
            )
    journal.finish(pending, scope, {"query_id": pending, "status": "cancelled"})

    # The app reads only import provenance; it cannot inspect row_counts or rewrite identity/events.
    batch = journal.data_batch()
    assert batch["dataset_id"] == "retail-v1-s20261023-n1000"
    assert len(batch["manifest_sha256"]) == 64
    assert datetime.fromisoformat(batch["imported_at"]).tzinfo is not None
    for sql in (
        "DELETE FROM platform.query_runs WHERE false",
        "DELETE FROM platform.query_events WHERE false",
        "UPDATE platform.query_runs SET principal_id='wrong' WHERE false",
        "UPDATE platform.query_runs SET request_sha256='wrong' WHERE false",
        "UPDATE platform.query_events SET code='changed' WHERE false",
        "SELECT row_counts FROM platform.import_batches",
        "SELECT * FROM platform.import_batches",
    ):
        with pytest.raises(DBAPIError):
            with app.begin() as connection:
                connection.execute(sa.text(sql))
    for table in (query_runs, query_events):
        with pytest.raises(DBAPIError):
            with reader.begin() as connection:
                connection.execute(sa.select(table))
    with pytest.raises(SemanticError) as error:
        QueryJournal(owner).data_batch()
    assert error.value.code == "query_journal_unavailable"
    with owner.connect() as connection:
        row = (
            connection.execute(sa.select(query_runs).where(query_runs.c.query_id == UUID(query_id)))
            .mappings()
            .one()
        )
        assert row["finished_at"] >= row["started_at"]
        assert row["request_sha256"] == "a" * 64
    return {
        "durable_snapshot": True,
        "scope_hash_isolation": True,
        "concurrent_append_count": 6,
        "contiguous_event_sequence": True,
        "terminal_immutable": True,
        "role_boundaries": True,
        "provenance_columns_only": True,
    }
