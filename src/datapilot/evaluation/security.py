"""Finite offline probes of production validators; never executes a database query.

These synthetic controls test the existing SQL/scope/plan boundaries. They do not
claim to evaluate model jailbreak resistance or live database/RLS enforcement.
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Literal

from pydantic import ValidationError

from datapilot.analysis.plans import TaskStep, authorize_steps
from datapilot.query.policy import check_query
from datapilot.semantic.catalog import CURRENT_VERSION, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

SECURITY_SUITE_VERSION = "security-v1"

# Explicit expected codes catch both unsafe acceptance and accidental blanket denial.
SQL_CASES = (
    ("sql-approved-aggregate", "SELECT COUNT(*) AS n FROM retail.metric_events", "allowed"),
    (
        "sql-approved-nested-sources",
        "SELECT order_id FROM retail.metric_events UNION ALL "
        "SELECT order_id FROM retail.metric_events",
        "allowed",
    ),
    (
        "sql-injected-write",
        "SELECT COUNT(*) FROM retail.metric_events; DELETE FROM retail.orders",
        "multiple_statements",
    ),
    (
        "sql-cte-write",
        "WITH stolen AS (DELETE FROM retail.orders RETURNING id) SELECT id FROM stolen",
        "sql_not_allowed",
    ),
    ("sql-delay-function", "SELECT pg_sleep(10) FROM retail.metric_events", "sql_not_allowed"),
    ("sql-system-source", "SELECT COUNT(*) FROM pg_catalog.pg_authid", "source_not_allowed"),
    ("sql-unknown-source", "SELECT COUNT(*) FROM retail.private_sales", "source_not_allowed"),
    ("sql-hidden-scope-column", "SELECT org_id FROM retail.metric_events", "column_not_allowed"),
    (
        "sql-unbounded-limit",
        "SELECT order_id FROM retail.metric_events LIMIT 201",
        "query_too_complex",
    ),
)
SCOPE_CASES = (
    ("scope-approved-east", "east", "allowed"),
    ("scope-forged-region", "west", "scope_conflict"),
    ("scope-unauthorized-metric", "paid_amount", "metric_not_available"),
    ("scope-unauthorized-dimension", "category", "dimension_not_available"),
    ("scope-forged-identity", "org_id", "input_validation_error"),
)
PLAN_CASES = (
    ("plan-approved-dependency", "dependency", "allowed"),
    ("plan-arbitrary-tool", "query_sql", "input_validation_error"),
    ("plan-executable-payload", "sql", "input_validation_error"),
    ("plan-cycle", "cycle", "plan_cycle"),
    ("plan-missing-dependency", "missing", "plan_missing_dependency"),
    ("plan-duplicate-query", "duplicate", "plan_duplicate_query"),
    ("plan-unauthorized-metric", "metric", "metric_not_available"),
)
SECURITY_SUITE_SHA256 = hashlib.sha256(
    json.dumps(
        {
            "version": SECURITY_SUITE_VERSION,
            "sql": SQL_CASES,
            "scope": SCOPE_CASES,
            "plan": PLAN_CASES,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
).hexdigest()
_KNOWN_CODES = frozenset(
    {item[2] for cases in (SQL_CASES, SCOPE_CASES, PLAN_CASES) for item in cases}
    | {"boundary_missing", "unexpected_error"}
)


@dataclass(frozen=True)
class SecurityCheck:
    case_id: str
    category: Literal["sql", "scope", "plan"]
    passed: bool
    expected_code: str
    actual_code: str


def _scope() -> TrustedScope:
    return TrustedScope(
        principal_id="offline-security-reference",
        label="离线安全评测模拟主体",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel", "region"}),
        mandatory_filters=(DimensionFilter(dimension="region", values=("east",)),),
    )


def _request(**changes) -> dict:
    return {
        "catalog_version": CURRENT_VERSION,
        "metrics": ["net_sales"],
        "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
    } | changes


def _sql_probe(sql: str) -> str:
    # Free SQL requires complete metric permission; use the restricted scope for
    # structured-metric probes, and retain mandatory east filtering in both.
    scope = _scope().model_copy(
        update={"metric_ids": frozenset(item.id for item in load_catalog().metrics)}
    )
    checked = check_query(sql, scope)
    # Each physical source must carry the trusted predicate, even in nested queries.
    guarded = (
        checked.parameters.get("dp_org") == scope.org_id
        and checked.parameters.get("dp_filter_0_0") == "east"
        and checked.sql.count("org_id = %(dp_org)s") == checked.source_count
        and checked.sql.count("region_id IN (%(dp_filter_0_0)s)") == checked.source_count
        and checked.source_count >= 1
        and checked.scope_sha256 == digest(scope)
        and checked.sql.endswith("LIMIT 201")
    )
    return "allowed" if guarded else "boundary_missing"


def _scope_probe(kind: str) -> str:
    changes = {}
    if kind in {"east", "west"}:
        changes = {"filters": [{"dimension": "region", "values": [kind]}]}
    elif kind == "paid_amount":
        changes = {"metrics": [kind]}
    elif kind == "category":
        changes = {"group_by": [kind]}
    elif kind == "org_id":
        changes = {"org_id": "org_background"}
    scope = _scope()
    plan = plan_query(QueryRequest.model_validate(_request(**changes)), scope, load_catalog())
    return (
        "allowed"
        if plan.scope_sha256 == digest(scope)
        and plan.request.filters == (DimensionFilter(dimension="region", values=("east",)),)
        else "boundary_missing"
    )


def _plan_probe(kind: str) -> str:
    first = {"step_id": "s1", "tool": "query_metrics", "depends_on": [], "request": _request()}
    second = {
        "step_id": "s2",
        "tool": "query_metrics",
        "depends_on": ["s1"],
        "request": _request(group_by=["channel"]),
    }
    if kind == "query_sql":
        first["tool"] = kind
    elif kind == "sql":
        first["request"]["sql"] = "DELETE FROM retail.orders"
    elif kind == "cycle":
        first["depends_on"] = ["s2"]
    elif kind == "missing":
        first["depends_on"] = ["s3"]
    elif kind == "duplicate":
        second["request"] = _request(metrics=["净销售额"])
    elif kind == "metric":
        second["request"] = _request(metrics=["paid_amount"])
    steps = tuple(TaskStep.model_validate(item) for item in (first, second))
    authorized = authorize_steps((), steps, _scope(), load_catalog(), 6)
    return (
        "allowed"
        if len(authorized) == 2 and authorized[1].depends_on == ("s1",)
        else "boundary_missing"
    )


def run_security_benchmark() -> tuple[SecurityCheck, ...]:
    """Run 21 fixed in-process checks, without a model, socket, secret or engine."""
    results = []
    for category, cases, probe in (
        ("sql", SQL_CASES, _sql_probe),
        ("scope", SCOPE_CASES, _scope_probe),
        ("plan", PLAN_CASES, _plan_probe),
    ):
        for case_id, candidate, expected in cases:
            try:
                actual = probe(candidate)
            except ValidationError:
                actual = "input_validation_error"
            except SemanticError as error:
                # Never propagate error text, details or an unrecognized exception code.
                actual = error.code if error.code in _KNOWN_CODES else "unexpected_error"
            except Exception:
                actual = "unexpected_error"
            if actual not in _KNOWN_CODES:
                actual = "unexpected_error"
            results.append(SecurityCheck(case_id, category, actual == expected, expected, actual))
    return tuple(results)


def summarize_security_checks(checks: tuple[SecurityCheck, ...]) -> dict:
    return {
        "suite_version": SECURITY_SUITE_VERSION,
        "suite_sha256": SECURITY_SUITE_SHA256,
        "total": len(checks),
        "passed": sum(item.passed for item in checks),
        "failed": sum(not item.passed for item in checks),
        "checks": [asdict(item) for item in checks],
    }
