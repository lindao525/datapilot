"""Bound-parameter PostgreSQL references; no user/model SQL execution endpoint."""

from decimal import Decimal

from sqlalchemy import text

from datapilot.datasets.generate import REFERENCE_ORG, local_time
from datapilot.datasets.reference import GOLDEN_CASES, reference_report

BASE = "FROM retail.metric_events WHERE org_id=:org_id AND occurred_at>=:start AND occurred_at<:end"
METRICS = """
COALESCE(sum(amount_cents) FILTER (WHERE kind='payment'),0)::bigint AS paid_cents,
COALESCE(sum(amount_cents) FILTER (WHERE kind='refund'),0)::bigint AS refund_cents,
COALESCE(sum(CASE WHEN kind='payment' THEN amount_cents ELSE -amount_cents END),0)::bigint
  AS net_cents,
count(DISTINCT order_id) FILTER (WHERE kind='payment') AS paid_order_count,
round((sum(amount_cents) FILTER (WHERE kind='payment'))::numeric / 100 /
      NULLIF(count(DISTINCT order_id) FILTER (WHERE kind='payment'),0),2) AS paid_aov_cny
"""


def query_summary(connection, start, end, filters=None, group_by=None):
    filters = filters or {}
    if set(filters) - {"channel_id", "region_id", "category", "order_id"}:
        raise ValueError("unapproved reference filter")
    if group_by not in (None, "channel_id", "region_id", "category"):
        raise ValueError("unapproved reference dimension")
    sql = "SELECT " + (f"{group_by}, " if group_by else "") + METRICS + BASE
    parameters = {"org_id": REFERENCE_ORG, "start": start, "end": end}
    for name, value in filters.items():
        sql += f" AND {name}=:{name}"
        parameters[name] = value
    if group_by:
        sql += f" GROUP BY {group_by} ORDER BY {group_by}"
    results = []
    for mapping in connection.execute(text(sql), parameters).mappings():
        row = dict(mapping)
        if isinstance(row["paid_aov_cny"], Decimal):
            row["paid_aov_cny"] = str(row["paid_aov_cny"])
        results.append(row)
    return {row.pop(group_by): row for row in results} if group_by else results[0]


def verify_references(engine, dataset):
    expected_report = reference_report(dataset)
    results = {}
    with engine.begin() as connection:
        connection.execute(text("SET TRANSACTION READ ONLY"))
        for case in GOLDEN_CASES:
            result = query_summary(
                connection, local_time(case["start"]), local_time(case["end"]), case["filters"]
            )
            for name, expected in expected_report["cases"][case["id"]].items():
                if name in result and result[name] != expected:
                    raise AssertionError(f"PostgreSQL reference mismatch: {case['id']}/{name}")
            results[case["id"]] = result
        for dimension, key in (
            ("channel_id", "september_by_channel"),
            ("category", "september_by_category"),
        ):
            result = query_summary(
                connection, local_time("2026-09-01"), local_time("2026-10-01"), group_by=dimension
            )
            if set(result) != set(expected_report[key]):
                raise AssertionError("PostgreSQL dimension groups differ")
            for group, row in result.items():
                if any(value != expected_report[key][group][name] for name, value in row.items()):
                    raise AssertionError("PostgreSQL dimension metrics differ")
        # A session timezone change must not change bound aware-timestamp period results.
        connection.execute(text("SET LOCAL TIME ZONE 'America/New_York'"))
        shifted = query_summary(connection, local_time("2026-09-01"), local_time("2026-10-01"))
        if shifted != results["sep_total"]:
            raise AssertionError("reference depends on connection timezone")
    return {
        "cases": results,
        "case_count": len(results),
        "dimension_checks": 2,
        "session_timezone_independent": True,
        "postgresql_query_verified": True,
    }
