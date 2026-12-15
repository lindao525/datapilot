"""Lesson 24: one PostgreSQL grouping-set query per period, exact global totals.

SQL shape and executor contracts are offline checks. Real PostgreSQL numerical,
RLS and elapsed-time evidence comes from the isolated performance benchmark.
"""

from datetime import UTC, datetime

import pytest
from sqlalchemy.dialects import postgresql
from test_query_performance22 import context, fake_engine
from test_query_performance22 import event_connection as event_connection

from datapilot.semantic import execute as execution
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter, PeriodSpec
from datapilot.semantic.planner import plan_query


def row(mask, channel=None, **values):
    return {execution.GROUPING_MASK: mask, "channel": channel, **values}


def comparison_row(mask, channel=None, *, current_presence=1, previous_presence=1, **values):
    return row(
        mask,
        channel,
        current__presence=current_presence,
        previous__presence=previous_presence,
        **values,
    )


@pytest.mark.parametrize("dimensions", [("channel",), ("channel", "category")])
def test_grouping_sets_have_one_event_source_exact_distinct_and_bounded_total_first(dimensions):
    scope, catalog, original = context("paid_amount", "paid_order_count", "paid_aov")
    scope = scope.model_copy(
        update={"mandatory_filters": (DimensionFilter(dimension="channel", values=("online",)),)}
    )
    request = original.request.model_copy(update={"group_by": dimensions})
    plan = plan_query(request, scope, catalog)
    query, parameters = execution.compile_grouped_totals(
        plan, scope, catalog, plan.request.period, max_groups=7
    )
    compiled = query.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert sql.count("FROM retail.metric_events") == 1
    columns = ["retail.metric_events." + execution.DIMENSIONS[name] for name in dimensions]
    assert "GROUP BY GROUPING SETS((" + ", ".join(columns) + "), ())" in sql
    assert "grouping(" + ", ".join(columns) + ") AS __grouping_mask" in sql
    assert "count(DISTINCT retail.metric_events.order_id) FILTER" in sql
    assert "sum(paid_order_count)" not in sql
    assert "ORDER BY __grouping_mask DESC, " + ", ".join(columns) in sql
    assert compiled.params["param_1"] == 9  # total + 7 allowed groups + overflow witness
    assert "metric_events.kind" not in str(query.whereclause)
    for predicate in (
        "org_id =",
        "occurred_at >=",
        "occurred_at <",
        "channel_id IN",
        "region_id IN",
    ):
        assert predicate in str(query.whereclause)
    assert parameters["scope_org_id"] == scope.org_id
    assert parameters["policy_0"] == ["online"]
    assert parameters["filter_0"] == ["east"]


def test_mask_distinguishes_null_dimension_group_and_independent_global_distinct_count():
    # The same paid order may occur in two groups. The grand total must use its
    # own COUNT(DISTINCT), rather than the sum of these two detail counts.
    rows = [
        row(1, paid_cents=500, paid_order_count=1),
        row(0, None, paid_cents=200, paid_order_count=1),
        row(0, "online", paid_cents=300, paid_order_count=1),
    ]
    total, groups = execution.split_grouped_totals(rows, ("channel",), max_groups=2)
    assert total == {"paid_cents": 500, "paid_order_count": 1}
    assert groups[(None,)]["paid_order_count"] == groups[("online",)]["paid_order_count"] == 1
    assert execution.GROUPING_MASK not in total
    assert all(execution.GROUPING_MASK not in values for values in groups.values())


def test_two_dimension_total_uses_full_mask_and_no_subtotals():
    total, groups = execution.split_grouped_totals(
        [
            row(3, category=None, paid_cents=100),
            row(0, "online", category="数码", paid_cents=100),
        ],
        ("channel", "category"),
        max_groups=1,
    )
    assert total == {"paid_cents": 100}
    assert ("online", "数码") in groups
    with pytest.raises(SemanticError) as caught:
        execution.split_grouped_totals(
            [row(3, paid_cents=100), row(1, category="数码", paid_cents=100)],
            ("channel", "category"),
            max_groups=1,
        )
    assert caught.value.code == "invalid_metric_result"


@pytest.mark.parametrize("rows", [[], [row(1), row(1)], [row(0, "a")], [row(9)]])
def test_missing_duplicate_or_invalid_total_is_refused(rows):
    with pytest.raises(SemanticError) as caught:
        execution.split_grouped_totals(rows, ("channel",), max_groups=2)
    assert caught.value.code == "invalid_metric_result"


def test_group_overflow_is_refused_even_with_valid_total():
    with pytest.raises(SemanticError) as caught:
        execution.split_grouped_totals(
            [row(1), row(0, "a"), row(0, "b")], ("channel",), max_groups=1
        )
    assert caught.value.code == "result_limit_exceeded"


def test_one_query_retains_refund_only_zero_paid_and_ratio_semantics(monkeypatch):
    scope, catalog, plan = context("paid_amount", "paid_aov", grouped=True)
    engine, connection, checks = fake_engine(
        monkeypatch,
        [0.4],
        [
            [
                row(1, paid_cents=300, paid_order_count=1),
                row(0, "paid", paid_cents=300, paid_order_count=1),
                row(0, "refund-only", paid_cents=0, paid_order_count=0),
            ]
        ],
    )
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert len(connection.queries) == 1 and checks == ["bound", "verified"]
    assert result["plan_id"] == plan.plan_id
    assert result["execution_source"] == "postgresql_compiled_semantics"
    assert result["totals"]["paid_aov"] == {
        "value": "3.00",
        "unit": "CNY",
        "unavailable_reason": None,
    }
    zero = next(item for item in result["rows"] if item["dimensions"]["channel"] == "refund-only")
    assert zero["values"]["paid_amount"]["value"] == 0
    assert zero["values"]["paid_aov"] == {
        "value": None,
        "unit": "CNY",
        "unavailable_reason": "no_paid_orders",
    }
    assert result["row_count"] == 2 and result["truncated"] is False


def test_empty_grouped_input_has_zero_total_and_no_phantom_group(monkeypatch):
    scope, catalog, plan = context("paid_aov", grouped=True)
    engine, connection, checks = fake_engine(
        monkeypatch, [0.1], [[row(1, paid_cents=0, paid_order_count=0)]]
    )
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert len(connection.queries) == 1 and checks == ["bound", "verified"]
    assert result["rows"] == [] and result["row_count"] == 0
    assert result["totals"]["paid_aov"]["unavailable_reason"] == "no_paid_orders"


def test_comparison_uses_one_query_and_original_shared_deadline(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True, comparison=True)
    engine, connection, checks = fake_engine(
        monkeypatch,
        [1.6],
        [
            [
                comparison_row(1, current__refund_cents=0, previous__refund_cents=50),
                comparison_row(
                    0,
                    "zero",
                    previous_presence=0,
                    current__refund_cents=0,
                    previous__refund_cents=0,
                ),
                comparison_row(
                    0,
                    "previous-only",
                    current_presence=0,
                    current__refund_cents=0,
                    previous__refund_cents=50,
                ),
            ],
        ],
    )
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert len(connection.queries) == 1 and checks == ["bound", "verified"]
    assert connection.timeouts == sorted(connection.timeouts, reverse=True)
    assert connection.timeouts[-1] <= 1401
    assert {item["dimensions"]["channel"] for item in result["rows"]} == {"zero", "previous-only"}
    assert all(item["values"]["refund_amount"]["value"] == 0 for item in result["rows"])


def test_comparison_query_shares_budget_with_scope_binding(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True, comparison=True)
    engine, connection, checks = fake_engine(
        monkeypatch,
        [2.7],
        [
            [
                comparison_row(
                    1,
                    current_presence=0,
                    previous_presence=0,
                    current__refund_cents=0,
                    previous__refund_cents=0,
                )
            ]
        ],
        bind_cost=0.4,
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout"
    assert len(connection.queries) == 1 and checks == ["bound"]
    assert connection.timeouts[-1] <= 2600


def test_final_fresh_scope_check_still_blocks_publish_after_deadline(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True)
    engine, _, checks = fake_engine(
        monkeypatch, [2.8], [[row(1, refund_cents=0)]], final_check_cost=0.3
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout" and checks == ["bound", "verified"]


def test_comparison_union_cannot_evade_group_limit(monkeypatch):
    scope, catalog, plan = context("refund_amount", grouped=True, comparison=True)
    engine, _, _ = fake_engine(
        monkeypatch,
        [0.2],
        [
            [
                comparison_row(1, current__refund_cents=0, previous__refund_cents=0),
                comparison_row(
                    0, "a", previous_presence=0, current__refund_cents=0, previous__refund_cents=0
                ),
                comparison_row(
                    0, "b", current_presence=0, current__refund_cents=0, previous__refund_cents=0
                ),
            ],
        ],
    )
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog, max_groups=1)
    assert caught.value.code == "result_limit_exceeded"


@pytest.mark.parametrize("dimensions", [(), ("channel",), ("channel", "category")])
def test_comparison_sql_scans_once_with_independent_period_filters_and_exact_distinct(dimensions):
    scope, catalog, original = context("paid_aov", "net_sales_change", comparison=True)
    scope = scope.model_copy(
        update={"mandatory_filters": (DimensionFilter(dimension="channel", values=("online",)),)}
    )
    plan = plan_query(original.request.model_copy(update={"group_by": dimensions}), scope, catalog)
    query, parameters = execution.compile_comparison_totals(plan, scope, catalog, max_groups=7)
    compiled = query.compile(dialect=postgresql.dialect())
    sql = str(compiled)
    assert sql.count("FROM retail.metric_events") == 1
    assert sql.count("count(DISTINCT retail.metric_events.order_id) FILTER") == 2
    assert "CASE" not in sql
    assert " OR " in str(query.whereclause)
    assert "kind" not in str(query.whereclause)
    for prefix in ("current", "previous"):
        assert f"{prefix}__presence" in sql
        assert f"{prefix}__paid_cents" in sql and f"{prefix}__refund_cents" in sql
        assert f"{prefix}_start" in sql and f"{prefix}_end" in sql
    assert parameters["policy_0"] == ["online"] and parameters["filter_0"] == ["east"]
    assert parameters["scope_org_id"] == scope.org_id
    if dimensions:
        assert "GROUPING SETS" in sql and "ORDER BY __grouping_mask DESC" in sql
        assert compiled.params["param_1"] == 9
    else:
        assert "GROUP BY" not in sql and "__grouping_mask" not in sql


def test_comparison_real_filter_sql_counts_overlapping_windows_independently(event_connection):
    connection, table = event_connection
    scope, catalog, original = context("paid_aov", "net_sales_change", comparison=True)
    # This compiler check intentionally bypasses planner comparison alignment to
    # exercise overlapping windows: Sep-15 belongs to both intervals.
    request = original.request.model_copy(
        update={
            "period": PeriodSpec(kind="date_range", start="2026-09-10", end="2026-09-20"),
            "comparison": original.request.comparison.model_copy(
                update={
                    "period": PeriodSpec(kind="date_range", start="2026-09-01", end="2026-09-16")
                }
            ),
        }
    )
    plan = original.model_copy(update={"request": request})
    connection.execute(
        table.insert(),
        [
            {
                "org_id": scope.org_id,
                "order_id": "split-order",
                "channel_id": "different",
                "region_id": "east",
                "category": "数码",
                "kind": "payment",
                "amount_cents": 50,
                "occurred_at": datetime(2026, 9, 5, tzinfo=UTC),
            },
            {
                "org_id": scope.org_id,
                "order_id": "current-order",
                "channel_id": "different",
                "region_id": "east",
                "category": "数码",
                "kind": "payment",
                "amount_cents": 70,
                "occurred_at": datetime(2026, 9, 18, tzinfo=UTC),
            },
        ],
    )
    query, parameters = execution.compile_comparison_totals(plan, scope, catalog, max_groups=50)
    rows = connection.execute(query, parameters).mappings().all()
    totals, groups = execution.split_comparison_totals(rows, (), max_groups=50)
    # Explicit hand-calculated expectations; no production evaluate() as oracle.
    assert totals == [
        {"paid_cents": 470, "refund_cents": 80, "paid_order_count": 3},
        {"paid_cents": 450, "refund_cents": 80, "paid_order_count": 2},
    ]
    assert groups == [{}, {}]
    empty = connection.execute(query, parameters | {"scope_org_id": "empty-org"}).mappings().all()
    assert execution.split_comparison_totals(empty, (), max_groups=50) == (
        [{"paid_cents": 0, "refund_cents": 0, "paid_order_count": 0}] * 2,
        [{}, {}],
    )


def test_comparison_presence_keeps_zero_metric_groups_and_removes_absent_period_groups():
    rows = [
        comparison_row(
            3,
            category=None,
            current__paid_cents=0,
            previous__paid_cents=100,
            current__paid_order_count=0,
            previous__paid_order_count=1,
        ),
        comparison_row(
            0,
            "refund-only",
            category="数码",
            previous_presence=0,
            current__paid_cents=0,
            previous__paid_cents=0,
            current__paid_order_count=0,
            previous__paid_order_count=0,
        ),
        comparison_row(
            0,
            "previous-only",
            category="数码",
            current_presence=0,
            current__paid_cents=0,
            previous__paid_cents=100,
            current__paid_order_count=0,
            previous__paid_order_count=1,
        ),
    ]
    totals, groups = execution.split_comparison_totals(rows, ("channel", "category"), max_groups=2)
    assert totals == [
        {"paid_cents": 0, "paid_order_count": 0},
        {"paid_cents": 100, "paid_order_count": 1},
    ]
    assert set(groups[0]) == {("refund-only", "数码")}
    assert set(groups[1]) == {("previous-only", "数码")}
    assert all(
        "presence" not in key for period in groups for group in period.values() for key in group
    )


def test_comparison_empty_grouped_result_and_final_scope_deadline(monkeypatch):
    scope, catalog, plan = context("paid_aov", grouped=True, comparison=True)
    total = comparison_row(
        1,
        current_presence=0,
        previous_presence=0,
        current__paid_cents=0,
        previous__paid_cents=0,
        current__paid_order_count=0,
        previous__paid_order_count=0,
    )
    engine, connection, checks = fake_engine(monkeypatch, [0.1], [[total]])
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert result["rows"] == [] and result["row_count"] == 0
    assert result["totals"]["paid_aov"]["value"] is None
    assert result["totals"]["paid_aov"]["unavailable_reason"] == "no_paid_orders"
    assert len(connection.queries) == 1 and checks == ["bound", "verified"]
    engine, _, checks = fake_engine(monkeypatch, [2.8], [[total]], final_check_cost=0.3)
    with pytest.raises(SemanticError) as caught:
        execution.execute_plan(engine, plan, scope, catalog)
    assert caught.value.code == "query_timeout" and checks == ["bound", "verified"]


def test_comparison_result_exact_change_growth_and_contribution(monkeypatch):
    scope, catalog, plan = context(
        "net_sales_change",
        "net_sales_growth",
        "net_sales_contribution",
        grouped=True,
        comparison=True,
    )
    engine, _, _ = fake_engine(
        monkeypatch,
        [0.2],
        [
            [
                comparison_row(
                    1,
                    current__paid_cents=500,
                    current__refund_cents=100,
                    previous__paid_cents=300,
                    previous__refund_cents=100,
                ),
                comparison_row(
                    0,
                    "a",
                    current__paid_cents=500,
                    current__refund_cents=100,
                    previous__paid_cents=300,
                    previous__refund_cents=0,
                ),
                comparison_row(
                    0,
                    "refund-only",
                    current_presence=0,
                    current__paid_cents=0,
                    current__refund_cents=0,
                    previous__paid_cents=0,
                    previous__refund_cents=100,
                ),
            ]
        ],
    )
    result = execution.execute_plan(engine, plan, scope, catalog)
    assert result["totals"]["net_sales_change"]["value"] == 200
    assert result["totals"]["net_sales_growth"]["value"] == "1.000000"
    assert result["totals"]["net_sales_contribution"]["value"] is None
    by_channel = {item["dimensions"]["channel"]: item["values"] for item in result["rows"]}
    assert by_channel["a"]["net_sales_change"]["value"] == 100
    assert by_channel["a"]["net_sales_contribution"]["value"] == "0.500000"
    assert by_channel["refund-only"]["net_sales_growth"] == {
        "value": None,
        "unit": "ratio",
        "unavailable_reason": "non_positive_baseline",
    }
