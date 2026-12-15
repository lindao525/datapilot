"""Lesson 22: event-domain correctness and one deadline across semantic queries."""

import importlib.util
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import DBAPIError
from sqlalchemy.sql import Select

from datapilot.semantic import execute as execution
from datapilot.semantic.catalog import CURRENT_VERSION, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "perf_sql_helpers22", ROOT / "scripts/perf_sql_helpers22.py"
)
HELPERS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(HELPERS)


def context(*metrics, grouped=False, comparison=False):
    catalog = load_catalog()
    scope = TrustedScope(
        principal_id="performance-unit",
        label="模拟性能验证",
        org_id="org_background",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
    )
    values = {
        "catalog_version": CURRENT_VERSION,
        "metrics": metrics,
        "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        "group_by": ["channel"] if grouped else [],
        "filters": [{"dimension": "region", "values": ["east"]}],
    }
    if comparison:
        values["comparison"] = {
            "basis": "previous_period",
            "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
        }
    plan = plan_query(QueryRequest.model_validate(values), scope, catalog)
    return scope, catalog, plan


def compile_pair(*metrics, grouped=False):
    scope, catalog, plan = context(*metrics, grouped=grouped)
    kwargs = {"grouped": grouped, "max_groups": 50}
    optimized, parameters = execution.compile_query(
        plan, scope, catalog, plan.request.period, **kwargs
    )
    baseline, baseline_parameters = HELPERS.compile_baseline_query(
        plan, scope, catalog, plan.request.period, **kwargs
    )
    assert parameters == baseline_parameters
    return optimized, baseline, parameters


@pytest.mark.parametrize(
    "metrics,kind",
    [
        (("refund_amount",), "refund"),
        (("paid_amount",), "payment"),
        (("paid_order_count",), "payment"),
        (("paid_aov",), "payment"),
        (("paid_amount", "paid_order_count"), "payment"),
    ],
)
def test_only_total_prunes_irrelevant_event_kind_and_baseline_preserves_scope(metrics, kind):
    optimized, baseline, parameters = compile_pair(*metrics)
    dialect = postgresql.dialect()
    optimized_where = str(optimized.whereclause.compile(dialect=dialect))
    baseline_where = str(baseline.whereclause.compile(dialect=dialect))
    assert "metric_events.kind =" in optimized_where
    assert "metric_events.kind =" not in baseline_where
    assert any(value == kind for value in optimized.compile(dialect=dialect).params.values())
    for required in ("org_id", "occurred_at >=", "occurred_at <", "region_id IN"):
        assert required in optimized_where and required in baseline_where
    assert parameters["scope_org_id"] == "org_background"
    assert parameters["filter_0"] == ["east"]
    # The baseline retains FILTER kind conditions in the aggregate expression.
    assert "FILTER (WHERE retail.metric_events.kind =" in str(baseline.compile(dialect=dialect))


@pytest.mark.parametrize("metrics", [("net_sales",), ("paid_amount", "refund_amount")])
def test_net_or_mixed_metrics_keep_both_event_branches(metrics):
    optimized, baseline, _ = compile_pair(*metrics)
    assert "metric_events.kind" not in str(optimized.whereclause)
    assert optimized.compare(baseline)


@pytest.fixture
def event_connection():
    # This in-memory relational fixture verifies SQL results; the dedicated
    # PostgreSQL benchmark separately verifies RLS and actual execution plans.
    engine = sa.create_engine("sqlite://")
    with engine.begin() as connection:
        connection.exec_driver_sql("ATTACH DATABASE ':memory:' AS retail")
        metadata = sa.MetaData()
        table = sa.Table(
            "metric_events",
            metadata,
            *(
                sa.Column(name, sa.String)
                for name in ("org_id", "order_id", "channel_id", "region_id", "category", "kind")
            ),
            sa.Column("occurred_at", sa.DateTime(timezone=True)),
            sa.Column("amount_cents", sa.BigInteger),
            schema="retail",
        )
        metadata.create_all(connection)
        rows = []
        for order_id, channel, kind, cents in (
            ("split-order", "payment-only", "payment", 100),
            ("split-order", "payment-only", "payment", 200),
            ("refund-order", "refund-only", "refund", 50),
            ("mixed-order", "mixed", "payment", 100),
            ("mixed-order", "mixed", "refund", 30),
        ):
            rows.append(
                {
                    "org_id": "org_background",
                    "order_id": order_id,
                    "channel_id": channel,
                    "region_id": "east",
                    "category": "数码",
                    "kind": kind,
                    "amount_cents": cents,
                    "occurred_at": datetime(2026, 9, 15, tzinfo=UTC),
                }
            )
        # An unauthorized organization's large amount must never affect totals.
        rows.append(rows[0] | {"org_id": "other", "amount_cents": 999999})
        connection.execute(table.insert(), rows)
        yield connection, table
    engine.dispose()


@pytest.mark.parametrize(
    "metrics,expected",
    [
        (("refund_amount",), {"refund_cents": 80}),
        (("paid_amount",), {"paid_cents": 400}),
        (("paid_order_count",), {"paid_order_count": 2}),
        (("paid_aov",), {"paid_cents": 400, "paid_order_count": 2}),
    ],
)
def test_pruned_totals_match_baseline_with_split_payments_distinct_orders(
    event_connection, metrics, expected
):
    connection, _ = event_connection
    optimized, baseline, parameters = compile_pair(*metrics)
    assert dict(connection.execute(optimized, parameters).mappings().one()) == expected
    assert dict(connection.execute(baseline, parameters).mappings().one()) == expected
    empty_parameters = parameters | {"scope_org_id": "empty-org"}
    assert dict(connection.execute(optimized, empty_parameters).mappings().one()) == {
        key: 0 for key in expected
    }


@pytest.mark.parametrize(
    "metric,zero_group", [("refund_amount", "payment-only"), ("paid_amount", "refund-only")]
)
def test_grouped_zero_metric_groups_are_preserved(event_connection, metric, zero_group):
    connection, _ = event_connection
    optimized, baseline, parameters = compile_pair(metric, grouped=True)
    assert "metric_events.kind" not in str(optimized.whereclause)
    assert optimized.compare(baseline)
    rows = connection.execute(optimized, parameters).mappings().all()
    assert {row["channel"] for row in rows} == {"payment-only", "refund-only", "mixed"}
    zero = next(row for row in rows if row["channel"] == zero_group)
    assert next(value for key, value in zero.items() if key != "channel") == 0


class FakeResult:
    def __init__(self, rows):
        self.rows = rows

    def mappings(self):
        return self

    def all(self):
        return self.rows


class FakeConnection:
    def __init__(self, costs, results, clock, database_error=None):
        self.costs, self.results, self.clock = iter(costs), iter(results), clock
        self.timeouts, self.queries, self.controls = [], [], []
        self.database_error = database_error

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execution_options(self, **options):
        assert options == {"isolation_level": "REPEATABLE READ"}
        return self

    def begin(self):
        return self

    def execute(self, query, parameters=None):
        if isinstance(query, Select):
            self.queries.append((query, parameters))
            self.clock[0] += next(self.costs)
            if self.database_error:
                raise self.database_error
            return FakeResult(next(self.results))
        sql = str(query)
        self.controls.append(sql)
        if sql.startswith("SET LOCAL statement_timeout = ") and "'" not in sql:
            self.timeouts.append(int(sql.rsplit(" ", 1)[1]))
        return FakeResult([])


def fake_engine(
    monkeypatch, costs, results, *, final_check_cost=0, bind_cost=0, database_error=None
):
    clock = [0.0]
    connection = FakeConnection(costs, results, clock, database_error)
    calls = []
    monkeypatch.setattr(execution, "monotonic", lambda: clock[0])
    monkeypatch.setattr(execution, "prepare_reader_delegation", lambda *args: "prepared")

    def bind(conn, scope, *, delegation):
        assert conn is connection and delegation == "prepared"
        calls.append("bound")
        clock[0] += bind_cost

    def verify(conn, scope):
        assert conn is connection
        calls.append("verified")
        clock[0] += final_check_cost

    monkeypatch.setattr(execution, "bind_reader_scope", bind)
    monkeypatch.setattr(execution, "verify_reader_scope", verify)

    class Engine:
        def connect(self):
            return connection

    return Engine(), connection, calls


def test_comparison_and_groups_share_budget_keep_zero_and_previous_only_groups(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True, comparison=True)
    engine, connection, calls = fake_engine(
        monkeypatch,
        [1.6],
        [
            [
                {
                    "__grouping_mask": 1,
                    "channel": None,
                    "current__refund_cents": 0,
                    "previous__refund_cents": 50,
                    "current__presence": 1,
                    "previous__presence": 1,
                },
                {
                    "__grouping_mask": 0,
                    "channel": "zero",
                    "current__refund_cents": 0,
                    "previous__refund_cents": 0,
                    "current__presence": 1,
                    "previous__presence": 0,
                },
                {
                    "__grouping_mask": 0,
                    "channel": "previous-only",
                    "current__refund_cents": 0,
                    "previous__refund_cents": 50,
                    "current__presence": 0,
                    "previous__presence": 1,
                },
            ],
        ],
    )
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert calls == ["bound", "verified"]
    assert len(connection.queries) == 1
    assert connection.timeouts == sorted(connection.timeouts, reverse=True)
    assert connection.timeouts[-1] < 1500
    assert "SET TRANSACTION READ ONLY" in connection.controls
    assert "SET LOCAL lock_timeout = '1s'" in connection.controls
    assert result["row_count"] == 2 and result["truncated"] is False
    assert {row["dimensions"]["channel"] for row in result["rows"]} == {"zero", "previous-only"}
    assert all(row["values"]["refund_amount"]["value"] == 0 for row in result["rows"])


def test_queries_cannot_each_receive_fresh_three_seconds(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True, comparison=True)
    engine, connection, calls = fake_engine(
        monkeypatch,
        [2.7],
        [
            [
                {
                    "__grouping_mask": 1,
                    "channel": None,
                    "current__refund_cents": 0,
                    "previous__refund_cents": 0,
                    "current__presence": 0,
                    "previous__presence": 0,
                }
            ],
        ],
        bind_cost=0.4,
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout"
    assert len(connection.queries) == 1
    assert connection.timeouts[-1] <= 2600
    assert calls == ["bound"]


def test_final_scope_recheck_cannot_publish_after_deadline(monkeypatch):
    scope, catalog, plan = context("refund_amount")
    engine, _, calls = fake_engine(
        monkeypatch, [2.8], [[{"refund_cents": 0}]], final_check_cost=0.3
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout"
    assert calls == ["bound", "verified"]


def test_expired_binding_budget_prevents_first_metric_statement(monkeypatch):
    scope, catalog, plan = context("refund_amount")
    engine, connection, calls = fake_engine(monkeypatch, [], [], bind_cost=3.1)
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout"
    assert connection.queries == [] and calls == ["bound"]


def test_database_statement_timeout_is_a_sanitized_domain_error(monkeypatch):
    class Cancelled(Exception):
        sqlstate = "57014"

    database_error = DBAPIError("private SQL marker", {}, Cancelled("private credential marker"))
    scope, catalog, plan = context("refund_amount")
    engine, _, _ = fake_engine(monkeypatch, [0.1], [], database_error=database_error)
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout"
    assert "private" not in str(caught.value)


def test_group_limit_still_rejects_oversized_results(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True)
    engine, _, _ = fake_engine(
        monkeypatch,
        [0.2],
        [
            [
                {"__grouping_mask": 1, "channel": None, "refund_cents": 0},
                {"__grouping_mask": 0, "channel": "a", "refund_cents": 0},
                {"__grouping_mask": 0, "channel": "b", "refund_cents": 0},
            ],
        ],
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog, max_groups=1)
    assert caught.value.code == "result_limit_exceeded"
