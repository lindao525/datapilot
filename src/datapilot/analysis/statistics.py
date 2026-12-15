"""Deterministic analytical checks over trusted aggregates, never model arithmetic."""

from collections import defaultdict
from decimal import ROUND_HALF_UP, Decimal, localcontext
from itertools import pairwise

from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import ComparisonSpec, QueryRequest
from datapilot.semantic.planner import plan_query, validate_comparison

VERSION = "datapilot-statistics-1.0.0"
RATIO_QUANTUM = Decimal("0.000001")
BASIC_METRICS = frozenset(
    {"paid_amount", "refund_amount", "net_sales", "paid_order_count", "paid_aov"}
)
ANCHORS = ("net_sales", "net_sales_change")


def fail(code="analysis_arithmetic_mismatch"):
    raise SemanticError(code, "分析结果未通过数值或可比口径核验，未交付结论", status=502)


def ratio(numerator, denominator):
    with localcontext() as context:
        context.prec = 100
        return format(
            (Decimal(numerator) / Decimal(denominator)).quantize(
                RATIO_QUANTUM,
                rounding=ROUND_HALF_UP,
            ),
            ".6f",
        )


def prepare_request(request, scope, catalog):
    """Authorize extra sufficient statistics explicitly, before deduplication/MCP."""
    request = plan_query(request, scope, catalog).request
    derived = {"net_sales_change", "net_sales_growth", "net_sales_contribution"}
    if request.comparison and (derived & set(request.metrics) or "net_sales" in request.metrics):
        if not set(ANCHORS) <= scope.metric_ids:
            fail("analysis_anchor_not_available")
        request = QueryRequest(
            **(
                request.model_dump()
                | {
                    "metrics": tuple(dict.fromkeys((*request.metrics, *ANCHORS))),
                }
            )
        )
    return plan_query(request, scope, catalog).request


def section_analysis(data, request, definitions):
    """Inputs already passed answer._validate_result; independently check identities."""
    selected = set(request.metrics)
    checks = []
    cells = [("total", data["totals"]), *[("group", row["values"]) for row in data["rows"]]]
    for _, values in cells:
        if {"paid_amount", "refund_amount", "net_sales"} <= selected:
            if (
                values["paid_amount"]["value"] - values["refund_amount"]["value"]
                != values["net_sales"]["value"]
            ):
                fail()
        if {"paid_amount", "paid_order_count", "paid_aov"} <= selected:
            paid, count = values["paid_amount"]["value"], values["paid_order_count"]["value"]
            if count == 0 and paid != 0:
                fail()
            with localcontext() as context:
                context.prec = 100
                expected = (
                    format(
                        (Decimal(paid) / 100 / count).quantize(
                            Decimal("0.01"),
                            rounding=ROUND_HALF_UP,
                        ),
                        ".2f",
                    )
                    if count
                    else None
                )
            if values["paid_aov"]["value"] != expected:
                fail()
    if {"paid_amount", "refund_amount", "net_sales"} <= selected:
        checks.append("paid_minus_refund_equals_net")
    if {"paid_amount", "paid_order_count", "paid_aov"} <= selected:
        checks.append("aov_uses_independent_distinct_order_total")
    if request.group_by:
        for metric in request.metrics:
            if definitions[metric].additive:
                if (
                    sum(row["values"][metric]["value"] for row in data["rows"])
                    != data["totals"][metric]["value"]
                ):
                    fail("analysis_group_reconciliation")
                checks.append("group_sum_matches_total:" + metric)
    comparison = {
        "available": False,
        "reason": "no_comparison" if not request.comparison else "missing_net_components",
    }
    contribution = {
        "available": False,
        "reason": "no_comparison"
        if not request.comparison
        else "no_grouping"
        if not request.group_by
        else "missing_net_components",
    }
    if request.comparison and set(ANCHORS) <= selected:
        current = data["totals"]["net_sales"]["value"]
        change = data["totals"]["net_sales_change"]["value"]
        baseline = current - change
        comparison = {
            "available": True,
            "basis": request.comparison.basis,
            "unit": "CNY_cent",
            "current": current,
            "baseline": baseline,
            "change": change,
            "growth": ratio(change, baseline) if baseline > 0 else None,
            "growth_unavailable_reason": None if baseline > 0 else "non_positive_baseline",
            "direction": "increase" if change > 0 else "decrease" if change < 0 else "unchanged",
            "baseline_method": "current_minus_change_from_one_canonical_query",
        }
        for _, values in cells:
            c, d = values["net_sales"]["value"], values["net_sales_change"]["value"]
            base = c - d
            if "net_sales_growth" in selected:
                expected = ratio(d, base) if base > 0 else None
                if values["net_sales_growth"]["value"] != expected:
                    fail()
        if "net_sales_growth" in selected:
            checks.append("growth_recomputed_with_positive_baseline")
        if request.group_by:
            rows = []
            for row in data["rows"]:
                values = row["values"]
                c, d = values["net_sales"]["value"], values["net_sales_change"]["value"]
                share = ratio(d, change) if change else None
                if (
                    "net_sales_contribution" in selected
                    and values["net_sales_contribution"]["value"] != share
                ):
                    fail()
                rows.append(
                    {
                        "dimensions": dict(row["dimensions"]),
                        "current": c,
                        "baseline": c - d,
                        "change": d,
                        "contribution": share,
                        "relation": "no_change"
                        if d == 0
                        else "balanced_change"
                        if change == 0
                        else "same_direction"
                        if d * change > 0
                        else "offset",
                    }
                )
            if sum(row["baseline"] for row in rows) != baseline:
                fail("analysis_group_reconciliation")
            with localcontext() as context:
                context.prec = 100
                rounded_sum = (
                    sum((Decimal(row["contribution"]) for row in rows), Decimal(0))
                    if change
                    else None
                )
                residual = Decimal(1) - rounded_sum if rounded_sum is not None else None
                tolerance = len(rows) * Decimal("0.0000005")
                if residual is not None and abs(residual) > tolerance:
                    fail()
                contribution = {
                    "available": True,
                    "unit": "CNY_cent",
                    "denominator_change": change,
                    "ratio_unavailable_reason": None if change else "zero_total_change",
                    "groups": sorted(
                        rows,
                        key=lambda row: (
                            -abs(row["change"]),
                            tuple(sorted(row["dimensions"].items())),
                        ),
                    ),
                    "group_count": len(rows),
                    "all_groups_reconciled": True,
                    "rounded_ratio_sum": format(rounded_sum, ".6f")
                    if rounded_sum is not None
                    else None,
                    "rounding_residual": format(residual, ".6f") if residual is not None else None,
                    "rounding_tolerance": str(tolerance),
                    "formula": "group_change / independent_total_change",
                }
            checks.append("group_baselines_and_changes_reconciled")
    return {
        "version": VERSION,
        "checks": checks,
        "comparison": comparison,
        "contribution": contribution,
        "causal_claims_supported": False,
        "hypotheses": [],
        "limitations": ["数值勾稽不证明数据源无误，也不证明经营因果。"],
    }


def review_summary(answer):
    analysis = answer.get("analysis")
    if analysis is None:
        return {}
    contribution = analysis["contribution"]
    return {
        "statistics_version": VERSION,
        "comparison": analysis["comparison"],
        "checked_identities": list(analysis["checks"]),
        "contribution": {key: value for key, value in contribution.items() if key != "groups"}
        | (
            {
                "groups_sample": contribution["groups"][:3],
                "groups_omitted": max(0, contribution["group_count"] - 3),
            }
            if contribution["available"]
            else {}
        ),
        "causal_claims_supported": False,
    }


def _number(value, unit):
    if value is None:
        return None
    if unit in {"CNY_cent", "orders"}:
        if type(value) is not int or abs(value) >= 10**40:
            fail()
        return value
    if not isinstance(value, str):
        fail()
    result = Decimal(value)
    if not result.is_finite():
        fail()
    return result


def _period_key(period):
    return (period.start, period.end)


def analyze_steps(steps, results, scope, catalog):
    """Group comparable point observations; never join different filter scopes."""
    if {step.step_id for step in steps} != set(results):
        fail("analysis_incomplete_evidence")
    definitions = {metric.id: metric for metric in catalog.metrics}
    series = defaultdict(dict)
    facts = []
    for step in steps:
        plan = plan_query(step.request, scope, catalog)
        answer = results[step.step_id]
        if (
            answer["provenance"]["plan_id"] != plan.plan_id
            or answer["provenance"]["catalog_sha256"] != plan.catalog_sha256
            or answer["provenance"]["execution_source"] != "postgresql_compiled_semantics"
            or answer["period"]["start_inclusive"] != step.request.period.start.isoformat()
            or answer["period"]["end_exclusive"] != step.request.period.end.isoformat()
            or set(answer["totals"]) != set(step.request.metrics)
        ):
            fail("analysis_evidence_mismatch")
        selection = step.request
        section = answer["analysis"]
        if section["comparison"]["available"]:
            facts.append(
                {
                    "kind": "net_comparison",
                    "step_id": step.step_id,
                    "plan_id": plan.plan_id,
                    **section["comparison"],
                }
            )
        if section["contribution"]["available"]:
            facts.append(
                {
                    "kind": "dimension_change_decomposition",
                    "step_id": step.step_id,
                    "plan_id": plan.plan_id,
                    "group_count": section["contribution"]["group_count"],
                    "all_groups_reconciled": True,
                }
            )
        for metric in BASIC_METRICS & set(selection.metrics):
            unit = definitions[metric].unit
            if answer["totals"][metric]["unit"] != unit:
                fail()
            key = (
                metric,
                selection.period.kind,
                digest([item.model_dump(mode="json") for item in selection.filters]),
            )
            candidates = [(selection.period, answer["totals"][metric]["value"], "current")]
            if metric == "net_sales" and section["comparison"]["available"]:
                candidates.append(
                    (
                        selection.comparison.period,
                        section["comparison"]["baseline"],
                        "baseline_inferred",
                    )
                )
            for period, value, component in candidates:
                number = _number(value, unit)
                point_key = _period_key(period)
                reference = {
                    "step_id": step.step_id,
                    "plan_id": plan.plan_id,
                    "component": component,
                }
                points = series[key]
                if point_key in points:
                    if _number(points[point_key]["value"], unit) != number:
                        fail("analysis_cross_step_conflict")
                    points[point_key]["evidence"].append(reference)
                else:
                    points[point_key] = {
                        "period": period,
                        "value": value,
                        "evidence": [reference],
                        "filters": [f.model_dump(mode="json") for f in selection.filters],
                    }
    output = []
    for (metric, kind, _), points in sorted(series.items()):
        ordered = [points[key] for key in sorted(points)]
        if len(ordered) < 2:
            continue
        unit = definitions[metric].unit
        transitions = []
        for previous, current in pairwise(ordered):
            try:
                validate_comparison(
                    QueryRequest(
                        catalog_version=catalog.version,
                        metrics=(metric,),
                        period=current["period"],
                        comparison=ComparisonSpec(
                            basis="previous_period", period=previous["period"]
                        ),
                    )
                )
            except SemanticError as exc:
                transitions.append(
                    {
                        "comparable": False,
                        "reason": exc.code,
                        "change": None,
                        "growth": None,
                        "direction": "not_comparable",
                    }
                )
                continue
            base, value = _number(previous["value"], unit), _number(current["value"], unit)
            if base is None or value is None:
                transitions.append(
                    {
                        "comparable": True,
                        "reason": "missing_value",
                        "change": None,
                        "growth": None,
                        "direction": "unknown",
                    }
                )
                continue
            with localcontext() as context:
                context.prec = 100
                change = value - base
            transitions.append(
                {
                    "comparable": True,
                    "basis": "previous_period",
                    "reason": None,
                    "change": format(change, ".2f") if unit == "CNY" else change,
                    "growth": ratio(change, base) if base > 0 else None,
                    "growth_unavailable_reason": None if base > 0 else "non_positive_baseline",
                    "direction": "increase"
                    if change > 0
                    else "decrease"
                    if change < 0
                    else "unchanged",
                }
            )
        output.append(
            {
                "metric": metric,
                "unit": unit,
                "period_kind": kind,
                "filters": ordered[0]["filters"],
                "points": [
                    {
                        "period": point["period"].model_dump(mode="json"),
                        "value": point["value"],
                        "evidence": point["evidence"],
                    }
                    for point in ordered
                ],
                "transitions": transitions,
                "has_incomparable_gaps": any(not t["comparable"] for t in transitions),
            }
        )
    return {
        "version": VERSION,
        "series": output,
        "facts": facts,
        "causal_claims_supported": False,
        "hypotheses": [],
        "shared_database_snapshot": False,
        "limitations": [
            "未观测期间不补零；不可比相邻观测不计算变化率。",
            "维度拆分是数值恒等式，不是因果归因。",
        ],
    }


def review_steps_summary(report):
    """Bound model observations, preserving explicit omissions and noncausal status."""
    return {
        "version": VERSION,
        "causal_claims_supported": False,
        "series_sample": [
            {
                "metric": series["metric"],
                "unit": series["unit"],
                "filters": series["filters"],
                "points": [
                    {"period": p["period"], "value": p["value"]} for p in series["points"][-3:]
                ],
                "transitions": series["transitions"][-2:],
                "points_omitted": max(0, len(series["points"]) - 3),
                "has_incomparable_gaps": series["has_incomparable_gaps"],
            }
            for series in report["series"][:3]
        ],
        "series_omitted": max(0, len(report["series"]) - 3),
    }
