"""Offline safety/semantics tests; no PostgreSQL, provider, Redis or MCP calls."""

from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from datapilot.observability.audit_models import LIMITS, financial_summary, tool_projection
from datapilot.observability.reader import AuditReader, _query_gate
from datapilot.persistence.schema_queries import query_runs
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

NOW = datetime(2026, 10, 26, tzinfo=UTC)


def scope():
    return TrustedScope(
        principal_id="alice",
        org_id="org-a",
        label="Alice",
        metric_ids=frozenset({"net_revenue"}),
        dimension_ids=frozenset({"region"}),
    )


class Result:
    def __init__(self, rows=(), scalar=None):
        self.rows, self.value = list(rows), scalar

    def mappings(self):
        return self

    def all(self):
        return self.rows

    def one_or_none(self):
        return self.rows[0] if self.rows else None

    def one(self):
        return self.rows[0]

    def scalar_one(self):
        return self.value


class Connection:
    def __init__(self, run=None, tables=None):
        self.run = run
        self.tables = tables or {}
        self.statements, self.commands = [], []
        self.conflicts = set()

    def exec_driver_sql(self, command):
        self.commands.append(command)
        return Result(scalar="datapilot_app")

    def execute(self, statement):
        # Compilation catches accidental SQLAlchemy correlation errors offline.
        compiled = statement.compile(dialect=postgresql.dialect())
        self.statements.append((str(compiled), compiled.params))
        keys = list(statement.selected_columns.keys())
        sql = str(compiled)
        if "model_refs" in keys:
            return Result([self.run] if self.run else [])
        if keys == ["status", "count"] or (keys[0] == "status" and "count" in sql):
            return Result([("completed", 2), ("failed", 1), ("running", 1)])
        if keys[0] == "calls":
            values = financial_summary(self.tables.get("model_calls", []))
            return Result([{key: values[key] for key in keys}])
        if "sum_ms" in keys:
            return Result([])
        table = statement.get_final_froms()[0].name
        rows = self.tables.get(table, [])
        for key, value in compiled.params.items():
            if isinstance(value, list) and key.startswith("call_id_"):
                rows = [row for row in rows if row["call_id"] in value]
            if isinstance(value, list) and key.startswith("client_call_id_"):
                rows = [row for row in rows if row["client_call_id"] in value]
        if statement._limit_clause is not None:
            rows = rows[: statement._limit_clause.value]
        return Result(rows)

    def scalar(self, statement):
        compiled = statement.compile(dialect=postgresql.dialect())
        self.statements.append((str(compiled), compiled.params))
        return (
            NOW
            if "CURRENT_TIMESTAMP" in str(compiled)
            else (1 if "count(" in str(compiled) else None)
        )

    def scalars(self, statement):
        compiled = statement.compile(dialect=postgresql.dialect())
        self.statements.append((str(compiled), compiled.params))
        return Result(self.conflicts)


class Engine:
    def __init__(self, connection):
        self.connection = connection

    @contextmanager
    def begin(self):
        yield self.connection


def model(identifier, *, state="uncertain", actual=None):
    return {
        "call_id": identifier,
        "state": state,
        "code": "provider_timeout",
        "estimated_micro": 100,
        "actual_micro": actual,
        "input_tokens": None,
        "output_tokens": None,
        "overrun": False,
        "created_at": NOW,
        "settled_at": NOW if actual is not None else None,
        "provider_request_id": "SHOULD_NOT_BE_EXPOSED",
        "request_sha256": "secret",
    }


def event(sequence, model_id=None, tool_id=None):
    return {
        "sequence": sequence,
        "stage": "started",
        "code": "ok",
        "created_at": NOW,
        "model_call_id": model_id,
        "client_call_id": tool_id,
        "server_call_id": None,
    }


def tool(identifier, phase="started"):
    return {
        "client_call_id": identifier,
        "phase": phase,
        "server_call_id": None,
        "tool": "query_metrics",
        "category": "state" if phase == "started" else "success",
        "code": "started" if phase == "started" else "ok",
        "dispatched": True,
        "uncertain": False,
        "elapsed_ms": None if phase == "started" else Decimal("12.500"),
        "recorded_at": NOW,
    }


def run(model_refs=(), tool_refs=()):
    return {
        "status": "completed",
        "started_at": NOW,
        "finished_at": NOW,
        "model_refs": list(model_refs),
        "tool_refs": list(tool_refs),
    }


def test_ownership_gate_covers_query_job_and_full_scope_without_admin_override():
    statement = sa.select(query_runs.c.query_id).where(_query_gate(scope()))
    compiled = statement.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert "NOT (EXISTS" in sql
    for table in ("platform.query_runs", "audit_job_gate"):
        for field in ("principal_id", "org_id", "scope_sha256"):
            assert f"{table}.{field}" in sql
    assert digest(scope()) in compiled.params.values()
    assert "admin" not in sql and "task_dispatches" not in sql


def test_non_visible_query_stops_before_related_reads_and_uses_readonly_snapshot():
    connection = Connection()
    with pytest.raises(SemanticError) as failure:
        AuditReader(Engine(connection)).audit(uuid4(), scope())
    assert failure.value.status == 404
    assert len(connection.statements) == 1
    assert connection.commands == [
        "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY",
        "SET LOCAL statement_timeout='5s'",
        "SET LOCAL lock_timeout='1s'",
        "SELECT current_user",
    ]


def test_legacy_exact_refs_deduplicate_and_preserve_unknown_cost_and_open_tool():
    query_id, model_id, tool_id = uuid4(), uuid4(), uuid4()
    connection = Connection(
        run(
            [str(model_id), str(model_id)], [{"client_call_id": str(tool_id), "data": "SENSITIVE"}]
        ),
        {
            "query_events": [event(1, model_id, tool_id), event(2, model_id)],
            "model_calls": [model(model_id)],
            "mcp_call_events": [tool(tool_id)],
        },
    )
    result = AuditReader(Engine(connection)).audit(query_id, scope())
    assert result["trace_id"] == query_id.hex
    assert result["coverage"]["kind"] == "legacy_facts_only"
    assert result["spans"] == []
    assert len(result["model_calls"]) == 1
    assert result["model_calls"][0]["actual_micro"] is None
    assert "duration_ms" not in result["model_calls"][0]
    assert result["summary"]["model_cost"]["unknown_actual_calls"] == 1
    assert result["summary"]["model_cost"]["uncertain_reserved_micro"] == 100
    assert result["tool_calls"][0]["status"] == "open"
    assert result["tool_calls"][0]["elapsed_ms"] is None
    assert result["integrity"]["ok"]
    text = str(result)
    assert "SENSITIVE" not in text and "SHOULD_NOT_BE_EXPOSED" not in text
    for sql, _ in connection.statements:
        assert "encrypted" not in sql and "provider_request_id" not in sql


def test_finished_mcp_uses_measured_client_duration_and_explicit_basis():
    identifier = uuid4()
    result = tool_projection([tool(identifier), tool(identifier, "finished")])[0]
    assert result["status"] == "succeeded"
    assert result["elapsed_ms"] == 12.5
    assert result["duration_basis"] == "mcp_client_including_validation_and_audit"


def test_zero_actual_is_known_but_null_tokens_remain_unknown():
    result = financial_summary([model(uuid4(), state="settled", actual=0)])
    assert result["known_actual_micro"] == 0
    assert result["unknown_actual_calls"] == 0
    assert result["unknown_input_token_calls"] == result["unknown_output_token_calls"] == 1
    assert result["reserved_micro"] == result["uncertain_reserved_micro"] == 0


def test_bounded_events_are_explicitly_truncated_and_never_infer_durations():
    connection = Connection(
        run(), {"query_events": [event(i + 1) for i in range(LIMITS["events"] + 10)]}
    )
    result = AuditReader(Engine(connection)).audit(uuid4(), scope())
    assert len(result["events"]) == LIMITS["events"]
    assert result["coverage"]["truncated"]["events"]
    assert "bounded_projection_truncated" in result["integrity"]["codes"]
    assert all("duration_ms" not in item for item in result["events"])


def test_conflicting_binding_is_omitted_instead_of_guessed():
    identifier = uuid4()
    connection = Connection(
        run([str(identifier)]),
        {"query_events": [event(1, identifier)], "model_calls": [model(identifier)]},
    )
    connection.conflicts = {identifier}
    result = AuditReader(Engine(connection)).audit(uuid4(), scope())
    assert result["model_calls"] == []
    assert result["events"][0]["model_call_id"] is None
    assert "conflicting_call_reference" in result["integrity"]["codes"]


@pytest.mark.parametrize("window", [0, 169, True, "24", 1.5])
def test_metrics_rejects_invalid_window_before_db(window):
    with pytest.raises(SemanticError) as failure:
        AuditReader(None).metrics(scope(), window)
    assert failure.value.status == 422


def test_metrics_compiles_scoped_deduplicated_finances_and_fixed_labels():
    connection = Connection(tables={"model_calls": [model(uuid4())]})
    result = AuditReader(Engine(connection)).metrics(scope(), 24)
    assert result["tasks"]["success_rate"] == 2 / 3
    assert result["tasks"]["terminal"] == 3
    assert result["model_cost"]["scope_window"]["unknown_actual_calls"] == 1
    assert result["durations"]["unit"] == "ms"
    sql = "\n".join(item[0] for item in connection.statements)
    assert "scoped_queries" in sql and "EXISTS" in sql and "JOIN" not in sql
    assert "actual_micro" in sql and "cost_micro" not in sql
    assert "provider_request_id" not in sql and "request_sha256" not in sql
    assert "duration_ms" in sql and "elapsed_ms" in sql
    assert "bucket_100" in sql and "CASE WHEN" in sql
    assert "not_project_global_billing" in result["coverage"]["notes"]
