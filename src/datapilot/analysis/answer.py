"""Render trusted MCP metric results, and compare model SQL against those results.

These are internal functions: their inputs must come from the current MCP gateway,
never from an API client's claimed query result. Shape and plan checks cannot
authenticate a fabricated, otherwise valid business value without a trusted source.
"""

import re
from decimal import ROUND_HALF_UP, Decimal, localcontext

from datapilot.analysis.statistics import section_analysis
from datapilot.mcp_client.registry import ToolRegistry
from datapilot.query.policy import POLICY_VERSION
from datapilot.semantic.catalog import PUBLISHED_SHA256, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query, validate_comparison

REASONS = {
    "no_paid_orders": "没有成功支付订单，无法计算支付客单价",
    "non_positive_baseline": "基期净销售额非正，变化率无定义",
    "defined_for_groups_only": "变化贡献率仅对分组定义，总体不计算",
    "zero_total_change": "总体净销售额变化为零，变化贡献率无定义",
}
DISPLAY_UNITS = {"CNY_cent": "元", "CNY": "元", "orders": "单", "ratio": "%"}
RESULT_FIELDS = {
    "plan_id",
    "catalog_version",
    "catalog_sha256",
    "scope",
    "selection",
    "totals",
    "rows",
    "row_count",
    "truncated",
    "warnings",
    "execution_source",
}
SQL_FIELDS = {
    "fingerprint",
    "policy_version",
    "scope_sha256",
    "columns",
    "rows",
    "row_count",
    "truncated",
    "estimates",
    "execution_source",
}


def _fail(code="analysis_result_invalid"):
    message = (
        "候选SQL结果与规范指标结果不一致，未生成分析结论"
        if code == "query_result_mismatch"
        else "分析结果未通过目录、计划与结果契约核验"
    )
    raise SemanticError(code, message, status=502) from None


def _definitions(catalog):
    if catalog != load_catalog(catalog.version):
        _fail()
    return {metric.id: metric for metric in catalog.metrics}


def _validate_values(items, names, definitions, *, total):
    if not isinstance(items, dict) or set(items) != set(names):
        _fail()
    for name in names:
        item, metric = items[name], definitions[name]
        if (
            not isinstance(item, dict)
            or set(item) != {"value", "unit", "unavailable_reason"}
            or item["unit"] != metric.unit
        ):
            _fail()
        value, reason = item["value"], item["unavailable_reason"]
        expected_reason = {
            "aov": "no_paid_orders",
            "growth": "non_positive_baseline",
            "contribution": "defined_for_groups_only" if total else "zero_total_change",
        }.get(metric.formula_id)
        if value is None:
            if expected_reason is None or reason != expected_reason:
                _fail()
            continue
        if reason is not None or (metric.formula_id == "contribution" and total):
            _fail()
        if metric.unit in {"CNY_cent", "orders"}:
            if type(value) is not int or abs(value) >= 10**40:
                _fail()
            numeric = Decimal(value)
        else:
            places = 2 if metric.unit == "CNY" else 6
            if not isinstance(value, str) or not re.fullmatch(
                rf"-?\d{{1,40}}\.\d{{{places}}}", value
            ):
                _fail()
            numeric = Decimal(value)
        if metric.formula_id in {"paid", "refund", "orders", "aov"} and numeric < 0:
            _fail()


def _validate_result(data, catalog, scope=None):
    """Recheck internal data; scope binding additionally requires its trusted object."""
    try:
        definitions = _definitions(catalog)
        if not isinstance(data, dict) or set(data) != RESULT_FIELDS:
            _fail()
        request = QueryRequest.model_validate(data["selection"])
        if (
            data["catalog_version"] != catalog.version
            or request.catalog_version != catalog.version
            or data["catalog_sha256"] != PUBLISHED_SHA256[catalog.version]
            or not isinstance(data["plan_id"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["plan_id"])
            or request.model_dump(mode="json") != data["selection"]
            or len(set(request.metrics)) != len(request.metrics)
            or set(request.metrics) - definitions.keys()
            or len(set(request.group_by)) != len(request.group_by)
            or set(request.group_by) - {item.id for item in catalog.dimensions}
        ):
            _fail()
        validate_comparison(request)
        if scope is not None:
            plan = plan_query(request, scope, catalog)
            ToolRegistry().check_identity(
                "query_metrics", {"request": data["selection"]}, data, scope
            )
            if data["warnings"] != list(plan.warnings):
                _fail()
        if (
            not isinstance(data["warnings"], list)
            or any(not isinstance(item, str) for item in data["warnings"])
            or not isinstance(data["scope"], dict)
            or set(data["scope"]) != {"principal_id", "org_id", "label"}
            or any(not isinstance(value, str) for value in data["scope"].values())
        ):
            _fail()
        _validate_values(data["totals"], request.metrics, definitions, total=True)
        rows = data["rows"]
        if (
            not isinstance(rows, list)
            or len(rows) > 50
            or type(data["row_count"]) is not int
            or data["row_count"] != len(rows)
            or data["truncated"] is not False
            or data["execution_source"] != "postgresql_compiled_semantics"
            or (not request.group_by and rows)
        ):
            _fail()
        seen = set()
        for row in rows:
            if (
                not isinstance(row, dict)
                or set(row) != {"dimensions", "values"}
                or not isinstance(row["dimensions"], dict)
                or set(row["dimensions"]) != set(request.group_by)
                or any(
                    not isinstance(value, str) or not 1 <= len(value) <= 100
                    for value in row["dimensions"].values()
                )
            ):
                _fail()
            key = tuple(row["dimensions"][name] for name in request.group_by)
            if key in seen:
                _fail()
            seen.add(key)
            _validate_values(row["values"], request.metrics, definitions, total=False)
        return request, definitions
    except SemanticError as error:
        if error.code == "analysis_result_invalid":
            raise
        _fail()
    except Exception:
        _fail()


def _display(item):
    value, unit, reason = item["value"], item["unit"], item["unavailable_reason"]
    with localcontext() as context:
        context.prec = 100
        if value is None:
            display_value = None
            display = "不可计算：" + REASONS[reason]
        else:
            numeric = Decimal(value)
            if unit == "CNY_cent":
                display_value = format(numeric / 100, ".2f")
            elif unit == "ratio":
                display_value = format(numeric * 100, ".4f")
            else:
                display_value = str(value)
            display = display_value + DISPLAY_UNITS[unit]
    return dict(item) | {
        "display_value": display_value,
        "display_unit": DISPLAY_UNITS[unit],
        "display": display,
    }


def _period(period, catalog):
    return {
        "kind": period.kind,
        "start_inclusive": period.start.isoformat(),
        "end_exclusive": period.end.isoformat(),
        "business_timezone": catalog.business_timezone,
    }


def build_answer(data, catalog, scope) -> dict:
    """Produce factual Chinese output from a current, gateway-verified metric result."""
    request, definitions = _validate_result(data, catalog, scope)
    analysis = section_analysis(data, request, definitions)
    totals = {name: _display(data["totals"][name]) for name in request.metrics}
    dimensions = {item.id: item for item in catalog.dimensions}
    summary = (
        f"{scope.label}，{request.period.start.isoformat()}（含）至"
        f"{request.period.end.isoformat()}（不含），业务时区{catalog.business_timezone}："
        + "；".join(
            f"{definitions[name].title}{totals[name]['display']}" for name in request.metrics
        )
        + "。"
    )
    if request.group_by:
        summary += (
            "按"
            + "、".join(dimensions[name].title for name in request.group_by)
            + f"分组，共{data['row_count']}组。"
        )
    return {
        "analysis": analysis,
        "period": _period(request.period, catalog),
        "comparison": (
            {
                "basis": request.comparison.basis,
                "period": _period(request.comparison.period, catalog),
            }
            if request.comparison
            else None
        ),
        "metrics": [
            {
                "id": name,
                "title": definitions[name].title,
                "formula": definitions[name].formula,
                "unit": definitions[name].unit,
                "display_unit": DISPLAY_UNITS[definitions[name].unit],
                "empty_policy": definitions[name].empty_policy,
            }
            for name in request.metrics
        ],
        "totals": totals,
        "table": {
            "dimensions": [
                {"id": name, "title": dimensions[name].title} for name in request.group_by
            ],
            "metric_ids": list(request.metrics),
            "rows": [
                {
                    "dimensions": dict(row["dimensions"]),
                    "values": {name: _display(row["values"][name]) for name in request.metrics},
                }
                for row in data["rows"]
            ],
            "row_count": data["row_count"],
        },
        "summary": summary,
        "warnings": list(data["warnings"]) + ["本结果来自可复现模拟经营数据。"],
        "scope": {"label": scope.label},
        "provenance": {
            "source": catalog.dataset.source,
            "catalog_version": catalog.version,
            "catalog_sha256": data["catalog_sha256"],
            "plan_id": data["plan_id"],
            "execution_source": data["execution_source"],
        },
        "is_synthetic": True,
    }


def _sql_value(value, unit):
    if value is None:
        return None
    if type(value) is int and abs(value) < 10**40:
        numeric = Decimal(value)
    elif isinstance(value, str) and re.fullmatch(r"-?\d{1,40}(?:\.\d{1,30})?", value):
        numeric = Decimal(value)
    else:
        _fail("query_result_mismatch")
    with localcontext() as context:
        context.prec = 100
        if unit in {"CNY_cent", "orders"}:
            if numeric != numeric.to_integral_value():
                _fail("query_result_mismatch")
            return numeric
        quantum = Decimal("0.01" if unit == "CNY" else "0.000001")
        return numeric.quantize(quantum, rounding=ROUND_HALF_UP)


def assert_sql_equivalent(semantic_data, sql_data, catalog) -> None:
    """Match SQL groups and values at published precision; row order is irrelevant.

    The gateway has already bound both results to its trusted scope. This additional
    check addresses business correctness, not SQL authorization. CNY is compared at
    two decimal places and ratio at six using the semantic compiler's HALF_UP rule;
    cent/order values must be exactly integral. No binary floats are accepted.
    """
    try:
        request, definitions = _validate_result(semantic_data, catalog)
        if (
            not isinstance(sql_data, dict)
            or set(sql_data) != SQL_FIELDS
            or sql_data["columns"] != list(request.group_by) + list(request.metrics)
            or type(sql_data["row_count"]) is not int
            or not isinstance(sql_data["rows"], list)
            or sql_data["row_count"] != len(sql_data["rows"])
            or sql_data["truncated"] is not False
            or sql_data["execution_source"] != "postgresql_sql_gateway"
            or sql_data["policy_version"] != POLICY_VERSION
            or any(
                not isinstance(sql_data[field], str)
                or not re.fullmatch(r"[0-9a-f]{64}", sql_data[field])
                for field in ("fingerprint", "scope_sha256")
            )
        ):
            _fail("query_result_mismatch")
        expected = (
            {
                tuple(row["dimensions"][name] for name in request.group_by): row["values"]
                for row in semantic_data["rows"]
            }
            if request.group_by
            else {(): semantic_data["totals"]}
        )
        if len(sql_data["rows"]) != len(expected):
            _fail("query_result_mismatch")
        seen = set()
        for row in sql_data["rows"]:
            if not isinstance(row, list) or len(row) != len(sql_data["columns"]):
                _fail("query_result_mismatch")
            key = tuple(row[: len(request.group_by)])
            if (
                any(not isinstance(value, str) for value in key)
                or key in seen
                or key not in expected
            ):
                _fail("query_result_mismatch")
            seen.add(key)
            for name, value in zip(request.metrics, row[len(request.group_by) :], strict=True):
                unit = definitions[name].unit
                if _sql_value(value, unit) != _sql_value(expected[key][name]["value"], unit):
                    _fail("query_result_mismatch")
    except SemanticError as error:
        if error.code == "query_result_mismatch":
            raise
        _fail("query_result_mismatch")
    except Exception:
        _fail("query_result_mismatch")
