"""Non-destructive PostgreSQL audit acceptance using isolated synthetic facts.

No provider, MCP network, Redis, retail import/reset, or real billing is involved.
The immutable synthetic rows remain in datapilot_test under per-test UUID scopes.
"""

from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa

from datapilot.analysis.journal import QueryJournal
from datapilot.config import Settings
from datapilot.mcp_client.journal import CallJournal
from datapilot.observability.reader import AuditReader
from datapilot.observability.recorder import Recorder
from datapilot.observability.store import SpanStore
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.migrate import migrate
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_jobs,
    analysis_operations,
)
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

pytestmark = pytest.mark.postgres
ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def audit_postgres(request):
    # Do not inherit the main database URLs from .env. Every URL names the test DB.
    settings = Settings(
        _env_file=None,
        data_dir=ROOT / "data",
        environment="test",
        auth_mode="local_tokens",
        database_enabled=False,
        database_url=None,
        analytics_database_url=None,
        model_enabled=False,
        queue_enabled=False,
    )
    engines = {}
    try:
        for role in ("owner", "app", "reader"):
            engines[role] = engine_for(local_url(settings, role, "datapilot_test"))
        with engines["owner"].connect() as connection:
            assert connection.scalar(sa.text("SELECT current_database()")) == "datapilot_test"
    except Exception:
        for engine in engines.values():
            engine.dispose()
        if request.config.getoption("--require-postgres"):
            pytest.fail("Required isolated PostgreSQL audit target unavailable")
        pytest.skip("Existing isolated PostgreSQL audit target unavailable")
    try:
        # Forward migration only: no DROP, TRUNCATE, database creation or dataset import.
        migrate(settings, "datapilot_test")
        yield engines
    finally:
        for engine in engines.values():
            engine.dispose()


@pytest.fixture
def audit_scope():
    identifier = uuid4().hex
    return TrustedScope(
        principal_id=f"audit-pg-{identifier}",
        org_id=f"audit-org-{identifier}",
        label="第20课隔离合成审计记录",
        metric_ids=frozenset({"net_revenue"}),
        dimension_ids=frozenset({"region"}),
    )


def start(engines, scope):
    return UUID(
        QueryJournal(engines["app"]).start(
            scope,
            request_sha256="a" * 64,
            mode="intent",
            reference_date=date(2026, 1, 1),
        )
    )


def changed(scope, **values):
    return TrustedScope.model_validate({**scope.model_dump(), **values})


def finish(engines, query, scope, *, models=(), tools=(), status="completed"):
    QueryJournal(engines["app"]).finish(
        query,
        scope,
        {
            "query_id": str(query),
            "status": status,
            "evidence": {"model_call_refs": list(map(str, models)), "tool_calls": list(tools)},
        },
    )


def seed_job(engines, query, scope, *, cost=0):
    # Explicit synthetic recovery metadata, never a live encrypted request.
    with engines["owner"].begin() as connection:
        connection.execute(
            sa.insert(analysis_jobs).values(
                query_id=query,
                principal_id=scope.principal_id,
                org_id=scope.org_id,
                idem_sha256=uuid4().hex * 2,
                request_sha256="a" * 64,
                scope_sha256=digest(scope),
                binding_sha256="b" * 64,
                binding={},
                encrypted_body="SYNTHETIC_NOT_DECRYPTED",
                limits={},
                data_version=0,
                status="ready",
                deadline=datetime.now(UTC) + timedelta(hours=1),
                cost_micro=cost,
            )
        )


def seed_model(engines, scope, *, actual=None, estimate=100, created_at=None):
    call = uuid4()
    now = created_at or datetime.now(UTC)
    values = {
        "call_id": call,
        "principal_id": scope.principal_id,
        "org_id": scope.org_id,
        "scope_sha256": digest(scope),
        "request_sha256": "c" * 64,
        "profile_sha256": "d" * 64,
        "estimated_micro": estimate,
        "business_day": now.date(),
        "created_at": now,
        "provider_request_id": "SYNTHETIC_PRIVATE_PROVIDER_ID",
        "state": "uncertain" if actual is None else "settled",
        "code": "provider_timeout" if actual is None else "ok",
    }
    if actual is not None:
        values.update(actual_micro=actual, settled_at=now, settled_day=now.date())
    with engines["owner"].begin() as connection:
        connection.execute(sa.insert(model_calls).values(**values))
    return call


def seed_tool(engines, scope, *, elapsed=None, server=None):
    call, connection_id = uuid4(), uuid4()
    common = {
        "client_call_id": call,
        "connection_id": connection_id,
        "principal_id": scope.principal_id,
        "org_id": scope.org_id,
        "scope_sha256": digest(scope),
        "tool": "query_metrics",
        "input_sha256": "e" * 64,
        "dispatched": True,
    }
    journal = CallJournal(engines["app"])
    journal.append({**common, "phase": "started", "category": "state", "code": "started"})
    if elapsed is not None:
        journal.append(
            {
                **common,
                "phase": "finished",
                "category": "success",
                "code": "ok",
                "server_call_id": server,
                "elapsed_ms": elapsed,
            }
        )
    return call


def test_direct_legacy_query_and_full_owner_gate(audit_postgres, audit_scope):
    query = start(audit_postgres, audit_scope)
    finish(audit_postgres, query, audit_scope)
    reader = AuditReader(audit_postgres["app"])
    result = reader.audit(query, audit_scope)
    assert result["trace_id"] == query.hex
    assert result["coverage"]["kind"] == "legacy_facts_only"
    assert result["spans"] == []
    assert "duration_ms" not in result["summary"]
    assert all("duration_ms" not in event for event in result["events"])
    for other in (
        changed(audit_scope, principal_id="other-principal"),
        changed(audit_scope, org_id="other-org"),
        changed(audit_scope, dimension_ids=frozenset()),
    ):
        with pytest.raises(SemanticError) as failure:
            reader.audit(query, other)
        assert failure.value.status == 404
    # Even a visible query cannot make a contradictory recovery owner visible.
    seed_job(audit_postgres, query, changed(audit_scope, principal_id="mismatched-job-owner"))
    with pytest.raises(SemanticError) as failure:
        reader.audit(query, audit_scope)
    assert failure.value.status == 404


def test_repeated_model_links_count_once_across_all_fact_sources(audit_postgres, audit_scope):
    query = start(audit_postgres, audit_scope)
    call = seed_model(audit_postgres, audit_scope, actual=37)
    seed_job(audit_postgres, query, audit_scope, cost=999999)
    attempt = uuid4()
    with audit_postgres["owner"].begin() as connection:
        connection.execute(
            sa.insert(analysis_operations).values(
                query_id=query,
                op_key="synthetic-model",
                input_sha256="a" * 64,
                kind="model",
                status="succeeded",
                attempt_id=attempt,
                fence=1,
                reservation_micro=100,
                cost_micro=37,
                model_call_id=call,
            )
        )
    journal = QueryJournal(audit_postgres["app"])
    for _ in range(3):
        journal.append(query, audit_scope, "model_intent", "ok", {"model_call_id": call})
    with Recorder(query, audit_scope, SpanStore(audit_postgres["app"])).span(
        "model", "model_request", model_call_id=call
    ):
        pass
    finish(audit_postgres, query, audit_scope, models=[call, call])
    reader = AuditReader(audit_postgres["app"])
    result = reader.audit(query, audit_scope)
    assert [row["call_id"] for row in result["model_calls"]] == [str(call)]
    assert result["summary"]["model_cost"]["known_actual_micro"] == 37
    metrics = reader.metrics(audit_scope)
    assert metrics["model_cost"]["task_linked"]["calls"] == 1
    assert metrics["model_cost"]["task_linked"]["known_actual_micro"] == 37
    assert "SYNTHETIC_PRIVATE_PROVIDER_ID" not in str(result)


def test_conflicting_and_other_owner_call_refs_are_omitted(audit_postgres, audit_scope):
    query, other_query = (start(audit_postgres, audit_scope) for _ in range(2))
    own = seed_model(audit_postgres, audit_scope, actual=51)
    foreign = seed_model(
        audit_postgres, changed(audit_scope, principal_id="other-ledger-owner"), actual=991
    )
    journal = QueryJournal(audit_postgres["app"])
    journal.append(query, audit_scope, "model_intent", "ok", {"model_call_id": own})
    journal.append(query, audit_scope, "model_intent", "ok", {"model_call_id": foreign})
    # A legacy ref on a second query conflicts with the event on the first query.
    finish(audit_postgres, other_query, audit_scope, models=[own])
    result = AuditReader(audit_postgres["app"]).audit(query, audit_scope)
    assert result["model_calls"] == []
    assert {"conflicting_call_reference", "missing_or_inaccessible_call"} <= set(
        result["integrity"]["codes"]
    )
    assert all(row["model_call_id"] is None for row in result["events"])
    assert str(foreign) not in str(result) and str(own) not in str(result)
    assert result["summary"]["model_cost"]["known_actual_micro"] == 0


def test_standalone_ledger_unknowns_and_task_cost_have_distinct_denominators(
    audit_postgres, audit_scope
):
    query = start(audit_postgres, audit_scope)
    linked = seed_model(audit_postgres, audit_scope, actual=0)
    seed_model(audit_postgres, audit_scope, estimate=123)
    seed_job(audit_postgres, query, audit_scope, cost=888888)
    finish(audit_postgres, query, audit_scope, models=[linked])
    reader = AuditReader(audit_postgres["app"])
    result = reader.metrics(audit_scope)
    costs = result["model_cost"]
    assert costs["scope_window"]["calls"] == 2
    assert costs["task_linked"]["calls"] == 1
    assert costs["legacy_unlinked_calls"] == 1
    assert costs["scope_window"]["unknown_actual_calls"] == 1
    assert costs["scope_window"]["unknown_input_token_calls"] == 2
    assert costs["scope_window"]["unknown_output_token_calls"] == 2
    assert costs["scope_window"]["uncertain_reserved_micro"] == 123
    assert costs["scope_window"]["known_actual_micro"] == 0
    assert costs["task_linked"]["unknown_actual_calls"] == 0
    audit = reader.audit(query, audit_scope)
    assert audit["model_calls"][0]["actual_micro"] == 0
    assert audit["model_calls"][0]["input_tokens"] is None


def test_mcp_open_measured_duration_and_exact_server_pairing(audit_postgres, audit_scope):
    query = start(audit_postgres, audit_scope)
    server_a, server_b = uuid4(), uuid4()
    opened = seed_tool(audit_postgres, audit_scope)
    finished = seed_tool(audit_postgres, audit_scope, elapsed="12.500", server=server_a)
    second = seed_tool(audit_postgres, audit_scope, elapsed="7.125", server=server_b)
    foreign = seed_tool(audit_postgres, changed(audit_scope, principal_id="foreign-mcp-owner"))
    journal = QueryJournal(audit_postgres["app"])
    pairs = ((opened, None), (finished, server_a), (second, server_a), (foreign, None))
    for client, server in pairs:
        links = {"client_call_id": client}
        if server:
            links["server_call_id"] = server
        journal.append(query, audit_scope, "query_metrics", "ok", links)
    result = AuditReader(audit_postgres["app"]).audit(query, audit_scope)
    tools = {row["client_call_id"]: row for row in result["tool_calls"]}
    assert tools[str(opened)]["status"] == "open"
    assert tools[str(opened)]["elapsed_ms"] is None
    assert tools[str(finished)]["elapsed_ms"] == 12.5
    assert tools[str(finished)]["duration_basis"] == "mcp_client_including_validation_and_audit"
    assert tools[str(finished)]["server_call_id"] == str(server_a)
    assert tools[str(second)]["server_call_id"] == str(server_b)
    linked = [row for row in result["events"] if row["client_call_id"] == str(second)]
    assert linked[0]["server_call_id"] is None
    assert str(foreign) not in str(result)
    assert "omitted_unverified_reference" in result["integrity"]["codes"]


def test_attempt_spans_keep_monotonic_measurements_and_unobserved_gap(audit_postgres, audit_scope):
    query = start(audit_postgres, audit_scope)
    seed_job(audit_postgres, query, audit_scope)
    base = datetime.now(UTC) - timedelta(minutes=30)
    first, second = uuid4(), uuid4()
    with audit_postgres["owner"].begin() as connection:
        connection.execute(
            sa.insert(analysis_attempts),
            [
                {
                    "attempt_id": first,
                    "query_id": query,
                    "fence": 1,
                    "status": "abandoned",
                    "started_at": base,
                    "finished_at": base + timedelta(seconds=1),
                },
                {
                    "attempt_id": second,
                    "query_id": query,
                    "fence": 2,
                    "status": "running",
                    "started_at": base + timedelta(minutes=20),
                    "finished_at": None,
                },
            ],
        )
    ticks = iter([10.0, 10.025])
    wall = iter([base, base + timedelta(seconds=1)])
    recorder = Recorder(
        query,
        audit_scope,
        SpanStore(audit_postgres["app"]),
        clock=lambda: next(ticks),
        now=lambda: next(wall),
    )
    with recorder.span("attempt", "analysis_attempt", attempt_id=first, fence=1):
        pass
    # Persist begin only, as after a process loss; no end or duration is invented.
    open_recorder = Recorder(
        query,
        audit_scope,
        SpanStore(audit_postgres["app"]),
        now=lambda: base + timedelta(minutes=20),
    )
    handle = open_recorder._begin(
        "attempt", "analysis_attempt", {"attempt_id": second, "fence": 2}, None
    )
    result = AuditReader(audit_postgres["app"]).audit(query, audit_scope)
    assert len(result["attempts"]) == len(result["spans"]) == 2
    spans = {row["attempt_id"]: row for row in result["spans"]}
    assert spans[str(first)]["duration_ms"] == pytest.approx(25.0)
    assert spans[str(second)]["span_id"] == str(handle.span_id)
    assert spans[str(second)]["status"] == "open"
    assert spans[str(second)]["duration_ms"] is None
    assert spans[str(second)]["ended_at"] is None
    assert result["coverage"]["kind"] == "partial"


def test_event_boundary_and_metrics_window_scope_fixed_labels(audit_postgres, audit_scope):
    reader = AuditReader(audit_postgres["app"])
    query = start(audit_postgres, audit_scope)
    other = changed(audit_scope, principal_id="other-metrics-owner")
    other_query = start(audit_postgres, other)
    finish(audit_postgres, other_query, other)
    older = start(audit_postgres, audit_scope)
    with audit_postgres["owner"].begin() as connection:
        connection.execute(
            sa.update(query_runs)
            .where(query_runs.c.query_id == older)
            .values(started_at=datetime.now(UTC) - timedelta(hours=25))
        )
        connection.execute(
            sa.insert(query_events),
            [
                {"query_id": query, "sequence": i, "stage": "answer", "code": "ok"}
                for i in range(2, 202)
            ],
        )
    finish(audit_postgres, older, audit_scope)
    recorder = Recorder(query, audit_scope, SpanStore(audit_postgres["app"]))
    with recorder.span("node", "execute"):
        pass
    with Recorder(other_query, other, SpanStore(audit_postgres["app"])).span("node", "answer"):
        pass
    old_call = seed_model(
        audit_postgres, audit_scope, actual=999, created_at=datetime.now(UTC) - timedelta(hours=25)
    )
    current_call = seed_model(audit_postgres, audit_scope, actual=17)
    foreign_call = seed_model(audit_postgres, other, actual=233)
    tool = seed_tool(audit_postgres, audit_scope, elapsed="8.250", server=uuid4())
    # Legacy refs are not needed: an exact span binding survives event truncation.
    with recorder.span("model", "model_request", model_call_id=current_call):
        pass
    with recorder.span("tool", "mcp_call", client_call_id=tool):
        pass
    audit = reader.audit(query, audit_scope)
    assert len(audit["events"]) == 200
    assert [row["sequence"] for row in audit["events"]] == list(range(1, 201))
    assert audit["coverage"]["truncated"]["events"]
    assert "bounded_projection_truncated" in audit["integrity"]["codes"]
    metrics = reader.metrics(audit_scope, 24)
    assert metrics["tasks"]["total"] == 1
    assert metrics["tasks"]["terminal"] == 0
    assert metrics["tasks"]["success_rate"] is None
    assert metrics["model_cost"]["scope_window"]["known_actual_micro"] == 17
    assert metrics["model_cost"]["scope_window"]["calls"] == 1
    assert metrics["durations"]["spans"]
    for row in metrics["durations"]["spans"]:
        assert set(row) == {"kind", "name", "count", "sum_ms", "max_ms", "bucket_counts"}
        assert row["name"] != "answer"
    for row in metrics["durations"]["mcp"]:
        assert set(row) == {"tool", "count", "sum_ms", "max_ms", "bucket_counts"}
    assert metrics["durations"]["mcp"][0]["tool"] == "query_metrics"
    assert metrics["durations"]["mcp"][0]["sum_ms"] == 8.25
    for identifier in (query, other_query, old_call, current_call, foreign_call, tool):
        assert str(identifier) not in str(metrics)
    assert reader.metrics(other)["model_cost"]["scope_window"]["known_actual_micro"] == 233


def test_reader_function_boundary_readonly_transaction_and_database_error_redaction(
    audit_postgres, audit_scope
):
    with audit_postgres["reader"].connect() as connection:
        for function in (
            "platform.resolve_identity_delegation(text)",
            "platform.reader_scope()",
            "platform.reader_dimension_allowed(jsonb,text,text)",
        ):
            assert connection.scalar(
                sa.text("SELECT has_function_privilege(current_user,:function,'EXECUTE')"),
                {"function": function},
            )
        assert not connection.scalar(
            sa.text("SELECT has_table_privilege(current_user,'platform.execution_spans','SELECT')")
        )
    query = start(audit_postgres, audit_scope)
    for operation in (
        lambda: AuditReader(audit_postgres["reader"]).audit(query, audit_scope),
        lambda: AuditReader(audit_postgres["reader"]).metrics(audit_scope),
    ):
        with pytest.raises(SemanticError) as failure:
            operation()
        assert failure.value.status == 503
    reader = AuditReader(audit_postgres["app"])
    with pytest.raises(SemanticError) as failure, reader._transaction() as connection:
        connection.execute(
            sa.update(query_runs).where(query_runs.c.query_id == query).values(status="running")
        )
    assert failure.value.status == 503

    def cause_database_error(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("SELECT CURRENT_TIMESTAMP"):
            return "SELECT 'SYNTHETIC_PRIVATE_DB_ERROR'::integer", ()
        return statement, parameters

    sa.event.listen(
        audit_postgres["app"], "before_cursor_execute", cause_database_error, retval=True
    )
    try:
        with pytest.raises(SemanticError) as failure:
            reader.metrics(audit_scope)
        assert failure.value.status == 503
        assert failure.value.code == "audit_read_unavailable"
        assert "SYNTHETIC_PRIVATE_DB_ERROR" not in str(failure.value)
        assert failure.value.__cause__ is None
    finally:
        sa.event.remove(audit_postgres["app"], "before_cursor_execute", cause_database_error)
