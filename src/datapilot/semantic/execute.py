"""Only compile reviewed expressions over the fixed event view; no raw SQL input."""

from decimal import ROUND_HALF_UP, Decimal
from time import monotonic

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from datapilot.identity.database import (
    bind_reader_scope,
    prepare_reader_delegation,
    verify_reader_scope,
)
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.planner import plan_query, utc_bounds

EVENTS = sa.table(
    "metric_events",
    *(
        sa.column(name)
        for name in (
            "org_id",
            "order_id",
            "channel_id",
            "region_id",
            "category",
            "occurred_at",
            "kind",
            "amount_cents",
        )
    ),
    schema="retail",
)
DIMENSIONS = {"channel": "channel_id", "region": "region_id", "category": "category"}
NEEDED = {
    "paid": {"paid_cents"},
    "refund": {"refund_cents"},
    "net": {"paid_cents", "refund_cents"},
    "orders": {"paid_order_count"},
    "aov": {"paid_cents", "paid_order_count"},
    "change": {"paid_cents", "refund_cents"},
    "growth": {"paid_cents", "refund_cents"},
    "contribution": {"paid_cents", "refund_cents"},
}


def compile_query(plan, scope, catalog, period, *, grouped, max_groups):
    metrics = {metric.id: metric for metric in catalog.metrics}
    needed = set().union(*(NEEDED[metrics[name].formula_id] for name in plan.request.metrics))
    expressions = {
        "paid_cents": sa.cast(
            sa.func.coalesce(
                sa.func.sum(EVENTS.c.amount_cents).filter(EVENTS.c.kind == "payment"), 0
            ),
            sa.BigInteger,
        ),
        "refund_cents": sa.cast(
            sa.func.coalesce(
                sa.func.sum(EVENTS.c.amount_cents).filter(EVENTS.c.kind == "refund"), 0
            ),
            sa.BigInteger,
        ),
        "paid_order_count": sa.func.count(sa.distinct(EVENTS.c.order_id)).filter(
            EVENTS.c.kind == "payment"
        ),
    }
    dimensions = (
        [EVENTS.c[DIMENSIONS[name]].label(name) for name in plan.request.group_by]
        if grouped
        else []
    )
    query = sa.select(*dimensions, *(expressions[name].label(name) for name in sorted(needed)))
    start, end = utc_bounds(period, catalog)
    query = query.where(
        EVENTS.c.org_id == sa.bindparam("scope_org_id"),
        EVENTS.c.occurred_at >= sa.bindparam("period_start", type_=sa.DateTime(timezone=True)),
        EVENTS.c.occurred_at < sa.bindparam("period_end", type_=sa.DateTime(timezone=True)),
    )
    parameters = {"scope_org_id": scope.org_id, "period_start": start, "period_end": end}
    # A total has one aggregate row even when its input is empty. Removing an
    # unused event branch is therefore safe here. Grouped results must retain
    # groups whose selected metric is zero (for example payment-only channels
    # in a refund report), so their input domain must remain unchanged.
    if not grouped:
        if needed <= {"paid_cents", "paid_order_count"}:
            query = query.where(EVENTS.c.kind == "payment")
        elif needed == {"refund_cents"}:
            query = query.where(EVENTS.c.kind == "refund")
    for prefix, filters in (("policy", scope.mandatory_filters), ("filter", plan.request.filters)):
        for index, item in enumerate(filters):
            key = f"{prefix}_{index}"
            query = query.where(
                EVENTS.c[DIMENSIONS[item.dimension]].in_(sa.bindparam(key, expanding=True))
            )
            parameters[key] = list(item.values)
    if grouped:
        query = query.group_by(*dimensions).order_by(*dimensions).limit(max_groups + 1)
    return query, parameters


GROUPING_MASK = "__grouping_mask"


def compile_grouped_totals(plan, scope, catalog, period, *, max_groups):
    """Compute exact totals and detail groups from one event-domain scan.

    The empty grouping set independently aggregates the whole input, including
    nonadditive COUNT(DISTINCT order_id). GROUPING distinguishes this total from
    a real group containing NULL dimension values. Keep both event kinds so a
    refund-only group remains visible in a paid-amount report.
    """
    if not plan.request.group_by:
        raise ValueError("grouped totals require dimensions")
    query, parameters = compile_query(
        plan, scope, catalog, period, grouped=True, max_groups=max_groups
    )
    dimensions = [EVENTS.c[DIMENSIONS[name]] for name in plan.request.group_by]
    mask = sa.func.grouping(*dimensions).label(GROUPING_MASK)
    query = (
        query.add_columns(mask)
        .group_by(None)
        .group_by(sa.func.grouping_sets(sa.tuple_(*dimensions), sa.tuple_()))
        .order_by(None)
        # Total first, then at most max_groups + 1 detail rows for overflow detection.
        .order_by(mask.desc(), *dimensions)
        .limit(max_groups + 2)
    )
    return query, parameters


def split_grouped_totals(rows, group_by, *, max_groups):
    """Validate the private grouping marker and remove it from semantic results."""
    total_mask = (1 << len(group_by)) - 1
    totals, groups = [], {}
    for row in rows:
        mask = row.get(GROUPING_MASK)
        values = {key: value for key, value in row.items() if key != GROUPING_MASK}
        if mask == total_mask:
            totals.append({key: value for key, value in values.items() if key not in group_by})
        elif mask == 0:
            key = tuple(values[name] for name in group_by)
            if key in groups:
                raise SemanticError("invalid_metric_result", "指标分组返回了重复行")
            groups[key] = values
        else:
            raise SemanticError("invalid_metric_result", "指标分组返回了异常标记")
    if len(totals) != 1:
        raise SemanticError("invalid_metric_result", "指标总计返回了异常行数")
    if len(groups) > max_groups:
        raise SemanticError("result_limit_exceeded", "分组数量超过限制，请缩小分析范围")
    return totals[0], groups


def compile_comparison_totals(plan, scope, catalog, *, max_groups):
    """Aggregate both periods independently over one shared event-domain scan.

    FILTER applies each window separately, so an event in overlapping windows
    contributes to both. Presence counts retain zero-metric groups while keeping
    previous-only groups absent from the current period (and conversely).
    """
    if not plan.request.comparison:
        raise ValueError("comparison totals require a comparison period")
    metrics = {metric.id: metric for metric in catalog.metrics}
    needed = set().union(*(NEEDED[metrics[name].formula_id] for name in plan.request.metrics))
    dimensions = [EVENTS.c[DIMENSIONS[name]].label(name) for name in plan.request.group_by]
    columns, windows = [], []
    parameters = {"scope_org_id": scope.org_id}
    for prefix, period in (
        ("current", plan.request.period),
        ("previous", plan.request.comparison.period),
    ):
        start, end = utc_bounds(period, catalog)
        parameters.update({f"{prefix}_start": start, f"{prefix}_end": end})
        window = sa.and_(
            EVENTS.c.occurred_at
            >= sa.bindparam(f"{prefix}_start", type_=sa.DateTime(timezone=True)),
            EVENTS.c.occurred_at < sa.bindparam(f"{prefix}_end", type_=sa.DateTime(timezone=True)),
        )
        windows.append(window)
        expressions = {
            name: sa.cast(
                sa.func.coalesce(
                    sa.func.sum(EVENTS.c.amount_cents).filter(window, EVENTS.c.kind == kind),
                    0,
                ),
                sa.BigInteger,
            )
            for name, kind in (("paid_cents", "payment"), ("refund_cents", "refund"))
        }
        expressions["paid_order_count"] = sa.func.count(sa.distinct(EVENTS.c.order_id)).filter(
            window, EVENTS.c.kind == "payment"
        )
        columns.extend(expressions[name].label(f"{prefix}__{name}") for name in sorted(needed))
        columns.append(sa.func.count().filter(window).label(f"{prefix}__presence"))
    query = sa.select(*dimensions, *columns).where(
        EVENTS.c.org_id == sa.bindparam("scope_org_id"), sa.or_(*windows)
    )
    for prefix, filters in (("policy", scope.mandatory_filters), ("filter", plan.request.filters)):
        for index, item in enumerate(filters):
            key = f"{prefix}_{index}"
            query = query.where(
                EVENTS.c[DIMENSIONS[item.dimension]].in_(sa.bindparam(key, expanding=True))
            )
            parameters[key] = list(item.values)
    if dimensions:
        mask = sa.func.grouping(*dimensions).label(GROUPING_MASK)
        query = (
            query.add_columns(mask)
            .group_by(sa.func.grouping_sets(sa.tuple_(*dimensions), sa.tuple_()))
            .order_by(mask.desc(), *dimensions)
            .limit(max_groups + 2)
        )
    return query, parameters


def split_comparison_totals(rows, group_by, *, max_groups):
    """Return [current, previous] totals and groups, without private SQL fields."""
    if group_by:
        total, combined_groups = split_grouped_totals(rows, group_by, max_groups=max_groups)
    else:
        if len(rows) != 1:
            raise SemanticError("invalid_metric_result", "指标总计返回了异常行数")
        total, combined_groups = rows[0], {}

    def values(source, prefix):
        presence = source.get(f"{prefix}__presence")
        if type(presence) is not int or presence < 0:
            raise SemanticError("invalid_metric_result", "指标分期返回了异常存在性计数")
        marker = f"{prefix}__"
        return presence, {
            name[len(marker) :]: value
            for name, value in source.items()
            if name.startswith(marker) and name != f"{prefix}__presence"
        }

    totals, groups = [], []
    for prefix in ("current", "previous"):
        totals.append(values(total, prefix)[1])
        data = {}
        for key, source in combined_groups.items():
            presence, aggregates = values(source, prefix)
            if presence:
                data[key] = {name: source[name] for name in group_by} | aggregates
        groups.append(data)
    return totals, groups


def fraction(numerator, denominator):
    return str(
        (Decimal(numerator) / denominator).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    )


def evaluate(metric, current, previous, total_delta, *, is_total):
    paid = current.get("paid_cents", 0)
    refunded = current.get("refund_cents", 0)
    orders = current.get("paid_order_count", 0)
    net = paid - refunded
    base = previous.get("paid_cents", 0) - previous.get("refund_cents", 0)
    formula = metric.formula_id
    reason = None
    if formula == "paid":
        value = paid
    elif formula == "refund":
        value = refunded
    elif formula == "net":
        value = net
    elif formula == "orders":
        value = orders
    elif formula == "aov":
        value = (
            str((Decimal(paid) / 100 / orders).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP))
            if orders
            else None
        )
        if value is None:
            reason = "no_paid_orders"
    elif formula == "change":
        value = net - base
    elif formula == "growth":
        value = fraction(net - base, base) if base > 0 else None
        if value is None:
            reason = "non_positive_baseline"
    else:
        value = fraction(net - base, total_delta) if total_delta and not is_total else None
        if value is None:
            reason = "defined_for_groups_only" if is_total else "zero_total_change"
    return {"value": value, "unit": metric.unit, "unavailable_reason": reason}


def execute_plan(engine, plan, scope, catalog, *, max_groups=50):
    # A changed policy, mutated plan, or catalog requires a fresh plan, before any SQL runs.
    published = load_catalog(catalog.version)
    if catalog != published or plan != plan_query(plan.request, scope, published):
        raise SemanticError(
            "stale_or_tampered_plan", "目录、范围或计划已变化，请重新规划", status=409
        )
    if type(max_groups) is not int or not 1 <= max_groups <= 500:
        raise ValueError("invalid internal group limit")
    metrics = {metric.id: metric for metric in catalog.metrics}
    periods = [plan.request.period]
    totals = []
    groups = []
    delegation = prepare_reader_delegation(engine, scope)
    started = monotonic()

    def remaining_budget():
        remaining = 3000 - int((monotonic() - started) * 1000)
        if remaining < 1:
            raise SemanticError("query_timeout", "指标查询超过应用执行时限")
        return remaining

    def refresh_timeout(connection):
        # All periods, totals, groups and scope rechecks share one deadline.
        database_call(
            connection.execute, sa.text(f"SET LOCAL statement_timeout = {remaining_budget()}")
        )

    def database_call(operation, *args, **kwargs):
        try:
            return operation(*args, **kwargs)
        except DBAPIError as error:
            if getattr(error.orig, "sqlstate", None) == "57014":
                raise SemanticError("query_timeout", "数据库已终止超时指标查询") from None
            raise

    def run(connection, query, parameters):
        refresh_timeout(connection)
        rows = database_call(lambda: connection.execute(query, parameters).mappings().all())
        remaining_budget()
        return rows

    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        with connection.begin():
            connection.execute(sa.text("SET TRANSACTION READ ONLY"))
            connection.execute(sa.text("SET LOCAL statement_timeout = '3s'"))
            connection.execute(sa.text("SET LOCAL lock_timeout = '1s'"))
            refresh_timeout(connection)
            database_call(bind_reader_scope, connection, scope, delegation=delegation)
            if plan.request.comparison:
                query, parameters = compile_comparison_totals(
                    plan, scope, catalog, max_groups=max_groups
                )
                rows = run(connection, query, parameters)
                totals, groups = split_comparison_totals(
                    rows, plan.request.group_by, max_groups=max_groups
                )
            for period in () if plan.request.comparison else periods:
                if plan.request.group_by:
                    query, parameters = compile_grouped_totals(
                        plan, scope, catalog, period, max_groups=max_groups
                    )
                    rows = run(connection, query, parameters)
                    total, data = split_grouped_totals(
                        rows, plan.request.group_by, max_groups=max_groups
                    )
                else:
                    query, parameters = compile_query(
                        plan, scope, catalog, period, grouped=False, max_groups=max_groups
                    )
                    total_rows = run(connection, query, parameters)
                    if len(total_rows) != 1:
                        raise SemanticError("invalid_metric_result", "指标总计返回了异常行数")
                    total, data = dict(total_rows[0]), {}
                totals.append(total)
                groups.append(data)
            refresh_timeout(connection)
            database_call(verify_reader_scope, connection, scope)
            remaining_budget()
    previous_total = totals[1] if len(totals) > 1 else {}
    total_delta = (
        totals[0].get("paid_cents", 0)
        - totals[0].get("refund_cents", 0)
        - previous_total.get("paid_cents", 0)
        + previous_total.get("refund_cents", 0)
    )
    previous_groups = groups[1] if len(groups) > 1 else {}
    keys = sorted(set(groups[0]) | set(previous_groups))
    if len(keys) > max_groups:
        raise SemanticError("result_limit_exceeded", "两期合并后的分组数量超过限制")

    def values(current, previous, is_total):
        return {
            name: evaluate(metrics[name], current, previous, total_delta, is_total=is_total)
            for name in plan.request.metrics
        }

    response = {
        "plan_id": plan.plan_id,
        "catalog_version": catalog.version,
        "catalog_sha256": plan.catalog_sha256,
        "scope": {"principal_id": scope.principal_id, "org_id": scope.org_id, "label": scope.label},
        "selection": plan.request.model_dump(mode="json"),
        "totals": values(totals[0], previous_total, True),
        "rows": [
            {
                "dimensions": dict(zip(plan.request.group_by, key, strict=True)),
                "values": values(groups[0].get(key, {}), previous_groups.get(key, {}), False),
            }
            for key in keys
        ],
        "row_count": len(keys),
        "truncated": False,
        "warnings": list(plan.warnings),
        "execution_source": "postgresql_compiled_semantics",
    }
    remaining_budget()
    return response
