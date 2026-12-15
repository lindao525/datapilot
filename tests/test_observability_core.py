"""Offline recorder contracts plus non-destructive isolated PostgreSQL acceptance."""

import asyncio
from copy import deepcopy
from datetime import date
from pathlib import Path
from uuid import uuid4

import anyio
import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from datapilot.observability import (
    current_recorder,
    current_span,
    drop_counts,
    get_recorder,
    trace_identifier,
)
from datapilot.observability.models import MAX_SPANS, uuid_value
from datapilot.observability.recorder import NOOP_HANDLE, NOOP_RECORDER, Recorder
from datapilot.observability.store import SpanStore, close_recorders, store_for
from datapilot.persistence.schema_observability import execution_spans


class MemoryStore:
    def __init__(self, *, fail_begin=False, fail_finish=False):
        self.rows = {}
        self.fail_begin, self.fail_finish = fail_begin, fail_finish

    def begin(self, values):
        if self.fail_begin:
            raise RuntimeError("secret sql prompt credential must never be logged")
        self.rows[values["span_id"]] = deepcopy(values)
        return True

    def finish(self, span_id, values):
        if self.fail_finish:
            raise RuntimeError("secret sql prompt credential must never be logged")
        self.rows[span_id].update(values)
        return True


def test_trace_identifier_does_not_imply_old_coverage():
    query = uuid4()
    assert trace_identifier(str(query)) == query.hex


def test_nested_spans_local_monotonic_and_context(gateway_scope):
    ticks = iter([2.0, 3.0, 3.25, 4.0])
    store = MemoryStore()
    recorder = Recorder(uuid4(), gateway_scope, store, clock=lambda: next(ticks))
    assert current_recorder() is NOOP_RECORDER
    with recorder.span("attempt", "analysis_attempt") as parent:
        assert current_span() is parent
        with recorder.span("node", "execute") as child:
            assert current_recorder() is recorder
        assert store.rows[child.span_id]["parent_span_id"] == parent.span_id
        assert store.rows[child.span_id]["duration_ms"] == 250.0
    assert store.rows[parent.span_id]["duration_ms"] == 2000.0
    assert current_span() is NOOP_HANDLE
    assert current_recorder() is NOOP_RECORDER


def test_exception_and_cancellation_propagate(gateway_scope):
    for exception, status in [
        (ValueError("secret"), "failed"),
        (asyncio.CancelledError(), "cancelled"),
    ]:
        store = MemoryStore()
        recorder = Recorder(uuid4(), gateway_scope, store)
        with pytest.raises(type(exception)) as caught:
            with recorder.span("tool", "mcp_call") as span:
                raise exception
        assert caught.value is exception
        assert store.rows[span.span_id]["status"] == status


def test_begin_finish_failure_never_changes_business(gateway_scope, caplog):
    for phase in ("begin", "finish"):
        store = MemoryStore(**{f"fail_{phase}": True})
        recorder = Recorder(uuid4(), gateway_scope, store)
        with recorder.span("model", "model_request"):
            result = "business result"
        assert result == "business result"
        if phase == "finish":
            assert next(iter(store.rows.values()))["status"] == "open"
            assert "ended_at" not in next(iter(store.rows.values()))
    assert "secret" not in caplog.text
    assert drop_counts()["finish_failed"] >= 1


def test_no_payload_fields_and_invalid_refs_are_dropped(gateway_scope):
    store = MemoryStore()
    recorder = Recorder(uuid4(), gateway_scope, store)
    with recorder.span("node", "execute", question="secret") as span:
        assert span is NOOP_HANDLE
    with recorder.span("node", "sql SELECT secret") as span:
        assert span is NOOP_HANDLE
    with recorder.span("tool", "mcp_call") as span:
        span.link(sql="SELECT secret")
        span.link(model_call_id="not UUID")
        span.outcome("failed", code="secret")
    row = store.rows[span.span_id]
    assert row["code"] is None
    assert "sql" not in row and "model_call_id" not in row


def test_reference_link_is_fill_once_and_completion_once(gateway_scope):
    store = MemoryStore()
    recorder = Recorder(uuid4(), gateway_scope, store)
    first, second = uuid4(), uuid4()
    with recorder.span("tool", "mcp_call", client_call_id=first) as span:
        span.link(client_call_id=second)
        span.link(server_call_id=second)
        span.outcome("unknown", code="unknown")
    assert store.rows[span.span_id]["client_call_id"] == first
    assert store.rows[span.span_id]["server_call_id"] == second
    assert store.rows[span.span_id]["status"] == "unknown"
    ended = store.rows[span.span_id]["ended_at"]
    span.close()
    span.link(report_id=uuid4())
    assert store.rows[span.span_id]["ended_at"] == ended


def test_query_context_cannot_become_a_foreign_parent(gateway_scope):
    store = MemoryStore()
    a, b = (Recorder(uuid4(), gateway_scope, store) for _ in range(2))
    with a.span("attempt", "analysis_attempt"):
        with b.span("node", "execute") as child:
            pass
    assert "parent_span_id" not in store.rows[child.span_id]


def test_bound_and_fake_engine_noop(gateway_scope):
    store = MemoryStore()
    recorder = get_recorder(None, uuid4(), gateway_scope, store=store)
    for _ in range(MAX_SPANS + 2):
        with recorder.span("node", "execute"):
            pass
    assert len(store.rows) == MAX_SPANS
    assert get_recorder(object(), uuid4(), gateway_scope) is NOOP_RECORDER
    assert get_recorder(None, "bad", gateway_scope, store=store) is NOOP_RECORDER
    assert store_for(object()) is None
    close_recorders(None)


def test_async_context_and_anyio_thread_propagation(gateway_scope):
    store = MemoryStore()
    recorder = Recorder(uuid4(), gateway_scope, store)

    async def run():
        async with recorder.aspan("attempt", "analysis_attempt") as parent:

            def work():
                assert current_recorder() is recorder
                assert current_span() is parent
                with current_recorder().span("model", "model_request") as child:
                    return child.span_id

            child_id = await anyio.to_thread.run_sync(work)
        return parent.span_id, child_id

    parent_id, child_id = anyio.run(run)
    assert store.rows[child_id]["parent_span_id"] == parent_id
    assert store.rows[parent_id]["status"] == "success"


def test_async_cancel_is_not_shielded(gateway_scope):
    store = MemoryStore()
    recorder = Recorder(uuid4(), gateway_scope, store)

    async def run():
        with anyio.CancelScope() as scope:
            async with recorder.aspan("model", "model_request"):
                scope.cancel()
                await anyio.sleep(0)
        assert scope.cancelled_caught

    anyio.run(run)
    # Interrupted cleanup may retain an open row; it must never fabricate success.
    assert next(iter(store.rows.values()))["status"] in {"open", "cancelled"}


def test_schema_has_only_fixed_columns():
    assert not {"attributes", "question", "sql", "prompt", "error", "headers"} & set(
        execution_spans.c.keys()
    )


def test_server_request_binding_and_safe_fixed_events(gateway_scope, monkeypatch, caplog):
    import sys
    from types import SimpleNamespace

    request_id = str(uuid4())
    monkeypatch.setitem(
        sys.modules,
        "datapilot.observability.request_context",
        SimpleNamespace(current_request_id=lambda: request_id),
    )
    store = MemoryStore()
    recorder = get_recorder(None, uuid4(), gateway_scope, store=store)
    assert recorder.request_id == request_id
    with caplog.at_level("INFO", logger="datapilot.observability"):
        with recorder.span("node", "execute"):
            pass
    assert next(iter(store.rows.values()))["request_id"] == uuid_value(request_id)
    assert [record.event for record in caplog.records] == ["span_started", "span_finished"]
    for record in caplog.records:
        assert record.request_id == request_id
        assert record.span_name == "execute"


@pytest.fixture(scope="module")
def postgres(request):
    from datapilot.config import Settings
    from datapilot.persistence.local import engine_for, local_url
    from datapilot.persistence.migrate import migrate

    settings = Settings(_env_file=Path(__file__).resolve().parents[1] / ".env")
    engines = {
        role: engine_for(local_url(settings, role, "datapilot_test"))
        for role in ("owner", "app", "reader", "ingest")
    }
    try:
        with engines["owner"].connect() as connection:
            assert connection.scalar(sa.text("SELECT current_database()")) == "datapilot_test"
    except Exception:
        for engine in engines.values():
            engine.dispose()
        if request.config.getoption("--require-postgres"):
            pytest.fail("Required isolated PostgreSQL audit target unavailable")
        pytest.skip("Existing isolated PostgreSQL audit target unavailable")
    try:
        migrate(settings, "datapilot_test")
        yield engines
    finally:
        for engine in engines.values():
            close_recorders(engine)
            engine.dispose()


@pytest.mark.postgres
def test_postgres_owner_parent_completion_and_privileges(postgres, gateway_scope):
    from datapilot.analysis.journal import QueryJournal

    engine = postgres["app"]
    query_id = QueryJournal(engine).start(
        gateway_scope, request_sha256="a" * 64, mode="intent", reference_date=date(2026, 1, 1)
    )
    store = SpanStore(engine)
    recorder = Recorder(query_id, gateway_scope, store)
    with recorder.span("attempt", "analysis_attempt") as parent:
        with recorder.span("node", "execute") as child:
            child.link(model_call_id=uuid4())
    with engine.connect() as connection:
        row = (
            connection.execute(
                sa.select(execution_spans).where(execution_spans.c.span_id == child.span_id)
            )
            .mappings()
            .one()
        )
        assert row["parent_span_id"] == parent.span_id
        assert row["duration_ms"] >= 0 and row["status"] == "success"
    for statement in (
        sa.update(execution_spans)
        .where(execution_spans.c.span_id == child.span_id)
        .values(status="failed"),
        sa.delete(execution_spans).where(execution_spans.c.span_id == child.span_id),
        sa.update(execution_spans)
        .where(execution_spans.c.span_id == child.span_id)
        .values(name="review"),
    ):
        with pytest.raises(DBAPIError), engine.begin() as connection:
            connection.execute(statement)
    for role in ("reader", "ingest"):
        with pytest.raises(DBAPIError), postgres[role].connect() as connection:
            connection.execute(sa.select(execution_spans).limit(1))
    bad = dict(row)
    bad.update(
        span_id=uuid4(),
        status="open",
        code=None,
        ended_at=None,
        duration_ms=None,
        principal_id="wrong_owner",
    )
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(sa.insert(execution_spans).values(**bad))
    bad.update(principal_id=gateway_scope.principal_id, parent_span_id=uuid4())
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(sa.insert(execution_spans).values(**bad))
    other_query = QueryJournal(engine).start(
        gateway_scope, request_sha256="b" * 64, mode="intent", reference_date=date(2026, 1, 1)
    )
    bad.update(
        query_id=uuid_value(other_query),
        trace_id=uuid_value(other_query).hex,
        parent_span_id=parent.span_id,
    )
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(sa.insert(execution_spans).values(**bad))


@pytest.mark.postgres
def test_postgres_span_limit_and_unfinished_rows_remain_open(postgres, gateway_scope):
    from datapilot.analysis.journal import QueryJournal

    engine = postgres["app"]
    query = QueryJournal(engine).start(
        gateway_scope, request_sha256="c" * 64, mode="intent", reference_date=date(2026, 1, 1)
    )
    store = SpanStore(engine)
    recorder = Recorder(query, gateway_scope, store)
    # Simulate process death: begin is persisted, no completion is synthesized.
    handle = recorder._begin("node", "execute", {}, None)
    assert handle.span_id is not None
    with engine.connect() as connection:
        values = dict(
            connection.execute(
                sa.select(execution_spans).where(execution_spans.c.span_id == handle.span_id)
            )
            .mappings()
            .one()
        )
    assert values["ended_at"] is None and values["duration_ms"] is None
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(
            sa.update(execution_spans)
            .where(execution_spans.c.span_id == handle.span_id)
            .values(code="unknown")
        )
    with engine.begin() as connection:
        connection.execute(
            sa.insert(execution_spans),
            [{**values, "span_id": uuid4()} for _ in range(MAX_SPANS - 1)],
        )
    assert store.begin({**values, "span_id": uuid4()}) is False
    with pytest.raises(DBAPIError), engine.begin() as connection:
        connection.execute(sa.insert(execution_spans).values(**{**values, "span_id": uuid4()}))
    with engine.connect() as connection:
        assert (
            connection.scalar(
                sa.select(sa.func.count())
                .select_from(execution_spans)
                .where(execution_spans.c.query_id == uuid_value(query))
            )
            == MAX_SPANS
        )
