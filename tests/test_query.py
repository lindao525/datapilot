from dataclasses import replace

import pytest

from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.query.execute import inspect_plan
from datapilot.query.policy import QueryLimits, check_query
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter


@pytest.mark.parametrize(
    "sql,code",
    [
        (
            "SELECT count(*) FROM retail.metric_events; DELETE FROM retail.orders",
            "multiple_statements",
        ),
        ("SELECT count(*) FROM retail.metric_events;;", "multiple_statements"),
        ("WITH x AS (DELETE FROM retail.orders RETURNING id) SELECT id FROM x", "sql_not_allowed"),
        ("SELECT order_id INTO tmp FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT order_id FROM retail.metric_events FOR UPDATE", "sql_not_allowed"),
        ("SELECT pg_sleep(10) FROM retail.metric_events", "sql_not_allowed"),
        (
            "SELECT set_config('search_path','public',true) FROM retail.metric_events",
            "sql_not_allowed",
        ),
        ("SELECT public.sum(amount_cents) FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT pg_catalog.sum(amount_cents) FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT count(*) FROM pg_catalog.pg_authid", "source_not_allowed"),
        ("SELECT count(*) FROM information_schema.tables", "source_not_allowed"),
        ("SELECT count(*) FROM retail.orders", "source_not_allowed"),
        ("SELECT count(*) FROM metric_events", "source_not_allowed"),
        ("SELECT count(*) FROM other.retail.metric_events", "sql_not_allowed"),
        ("SELECT count(*) FROM generate_series(1,100000)", "sql_not_allowed"),
        ("SELECT CAST(order_id AS regclass) FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT amount_cents OPERATOR(public.+) 1 FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT * FROM retail.metric_events", "column_not_allowed"),
        ("SELECT e.* FROM retail.metric_events e", "column_not_allowed"),
        ("SELECT org_id FROM retail.metric_events", "column_not_allowed"),
        ("SELECT e.org_id FROM retail.metric_events e", "column_not_allowed"),
        ("SELECT e.ctid FROM retail.metric_events e", "column_not_allowed"),
        ("SELECT e.tableoid FROM retail.metric_events e", "column_not_allowed"),
        ("SELECT nope FROM retail.metric_events", "column_not_allowed"),
        (
            "WITH x AS (SELECT amount_cents FROM retail.metric_events) SELECT org_id FROM x",
            "column_not_allowed",
        ),
        ("SELECT order_id FROM retail.metric_events AS e(x)", "sql_not_allowed"),
        (
            "WITH RECURSIVE x AS (SELECT order_id FROM retail.metric_events) "
            "SELECT order_id FROM x",
            "sql_not_allowed",
        ),
        ("SELECT COUNT(*) OVER () FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT amount_cents % 2 FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT %(dp_org)s FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT order_id FROM retail.metric_events LIMIT 201", "query_too_complex"),
        ("SELECT order_id FROM retail.metric_events OFFSET 1001", "query_too_complex"),
        ("SELECT order_id FROM retail.metric_events LIMIT (SELECT 1)", "sql_not_allowed"),
        (
            "SELECT e.amount_cents, f.amount_cents FROM retail.metric_events e "
            "JOIN retail.metric_events f ON e.order_id=f.order_id",
            "column_not_allowed",
        ),
        ("SELECT order_id FROM retail.metric_events AS _dp_result", "sql_not_allowed"),
        ("SELECT order_id FROM retail.metric_events TABLESAMPLE SYSTEM (10)", "sql_not_allowed"),
        ("COPY retail.orders TO STDOUT", "sql_not_allowed"),
        ("EXPLAIN ANALYZE SELECT count(*) FROM retail.metric_events", "sql_not_allowed"),
        ("SELECT 1", "source_not_allowed"),
        ("SELECT 'unterminated", "invalid_sql"),
        ("", "invalid_sql"),
        ("SELECT '\ud800' FROM retail.metric_events", "invalid_sql"),
    ],
)
def test_candidate_denials(gateway_scope, sql, code):
    with pytest.raises(SemanticError) as error:
        check_query(sql, gateway_scope)
    assert error.value.code == code
    assert sql not in error.value.message or not sql


@pytest.mark.parametrize(
    "sql,source_count",
    [
        (CHANNEL_NET_SQL, 1),
        ("SELECT COUNT(*) AS n FROM retail.metric_events; -- trailing comment", 1),
        ("SELECT order_id FROM (SELECT order_id FROM retail.metric_events) AS s", 1),
        (
            "WITH metric_events AS (SELECT order_id FROM retail.metric_events) "
            "SELECT order_id FROM metric_events",
            1,
        ),
        (
            "SELECT order_id FROM retail.metric_events UNION ALL "
            "SELECT order_id FROM retail.metric_events",
            2,
        ),
        (
            "SELECT COUNT(*) AS n FROM retail.metric_events e WHERE EXISTS "
            "(SELECT 1 FROM retail.metric_events f WHERE f.order_id=e.order_id)",
            2,
        ),
        (
            "SELECT e.order_id FROM retail.metric_events e JOIN retail.metric_events f "
            "ON e.order_id=f.order_id",
            2,
        ),
        (
            "SELECT date_trunc('month', occurred_at AT TIME ZONE 'Asia/Shanghai') AS month, "
            "SUM(amount_cents) AS n FROM retail.metric_events GROUP BY 1",
            1,
        ),
    ],
)
def test_supported_structures_are_scoped(gateway_scope, sql, source_count):
    checked = check_query(sql, gateway_scope)
    assert checked.source_count == source_count
    assert checked.sql.count("org_id = %(dp_org)s") == source_count
    assert checked.parameters["dp_org"] == "org_reference"
    assert checked.sql.endswith("LIMIT 201")
    assert checked.fingerprint == check_query(sql, gateway_scope).fingerprint


def test_region_column_and_partial_metric_permissions(gateway_scope):
    east = gateway_scope.model_copy(
        update={
            "org_id": "org_background",
            "dimension_ids": frozenset({"channel"}),
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    checked = check_query("SELECT count(*) AS n FROM retail.metric_events", east)
    assert "region_id IN (%(dp_filter_0_0)s)" in checked.sql
    assert checked.parameters["dp_filter_0_0"] == "east"
    assert "region_id," not in checked.sql
    with pytest.raises(SemanticError, match="列不存在"):
        check_query("SELECT e.region_id FROM retail.metric_events e", east)
    limited = gateway_scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
    with pytest.raises(SemanticError) as error:
        check_query("SELECT count(*) FROM retail.metric_events", limited)
    assert error.value.code == "sql_access_not_granted"


def test_strings_are_bound_and_fingerprints_bind_context(gateway_scope):
    sql = "SELECT '100% ; -- %(dp_org)s' AS note FROM retail.metric_events LIMIT 1"
    checked = check_query(sql, gateway_scope)
    assert "100%" not in checked.sql
    assert "100% ; -- %(dp_org)s" in checked.parameters.values()
    changed = gateway_scope.model_copy(update={"org_id": "different"})
    assert checked.fingerprint != check_query(sql, changed).fingerprint
    assert (
        checked.fingerprint != check_query(sql.replace("100%", "200%"), gateway_scope).fingerprint
    )
    assert (
        checked.fingerprint
        != check_query(sql, gateway_scope, limits=QueryLimits(max_rows=1)).fingerprint
    )


def test_parser_resource_bounds_before_database(gateway_scope):
    for sql, limits in [
        ("SELECT " + "(" * 41 + "1" + ")" * 41, QueryLimits()),
        ("SELECT " + " " * 8192, QueryLimits()),
        ("SELECT count(*) FROM retail.metric_events", QueryLimits(max_tokens=2)),
        ("SELECT count(*) FROM retail.metric_events", QueryLimits(max_nodes=2)),
        ("SELECT '" + "x" * 1025 + "' FROM retail.metric_events", QueryLimits()),
    ]:
        with pytest.raises(SemanticError):
            check_query(sql, gateway_scope, limits=limits)
    with pytest.raises(ValueError):
        QueryLimits(statement_timeout_ms=3001)
    with pytest.raises(ValueError):
        QueryLimits(max_rows=True)


def test_cost_check_walks_children_of_outer_limit():
    plan = {"Total Cost": 1, "Plan Rows": 1, "Plans": [{"Total Cost": 200000, "Plan Rows": 1}]}
    with pytest.raises(SemanticError) as error:
        inspect_plan(plan, QueryLimits())
    assert error.value.code == "query_cost_exceeded"
    with pytest.raises(SemanticError):
        inspect_plan({"Total Cost": float("nan"), "Plan Rows": 1}, QueryLimits())
    assert (
        inspect_plan(plan, replace(QueryLimits(), max_plan_cost=300000))["maximum_total_cost"]
        == 200000
    )
