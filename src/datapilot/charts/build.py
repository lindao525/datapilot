"""Rebuild canonical semantics before producing finite, inert chart instructions.

No SQL, model call, database connection, files, or mutable state live in this module.
The caller must authenticate the task owner and supply the stored result digest.
"""

import json
import re
from copy import deepcopy
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, localcontext
from uuid import UUID

from datapilot.analysis.answer import DISPLAY_UNITS, _display, build_answer
from datapilot.analysis.plans import TaskStep, authorize_steps
from datapilot.analysis.statistics import analyze_steps
from datapilot.charts.models import MAX_BYTES, VERSION, ChartBundle, Source
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Catalog
from datapilot.semantic.planner import plan_query

CELL_FIELDS = ("value", "unit", "unavailable_reason")
MAX_CHARTS = 64


@dataclass(frozen=True)
class VerifiedSource:
    """Reconstructed canonical values; callers must still authenticate stored origin."""

    steps: tuple[TaskStep, ...]
    answers: dict[str, dict]
    statistics: dict
    catalog: Catalog
    source: Source


def verify_completed_source(result, scope, result_sha256) -> VerifiedSource:
    """Shared report/chart gate, with sanitized failures and independent precision."""
    try:
        with localcontext() as context:
            context.prec = 100
            steps, answers, statistics, catalog, source = _verified(result, scope, result_sha256)
            return VerifiedSource(
                steps, answers, statistics, catalog, Source.model_validate(source)
            )
    except SemanticError as error:
        if error.code.startswith("charts_"):
            raise
        _fail()
    except Exception:
        _fail()


def _fail(code="charts_result_invalid"):
    raise SemanticError(code, "图表来源未通过完整性、指标口径或数值核验", status=409) from None


def _uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        _fail()
    return value


def _verified(result, scope, result_sha256):
    """Persisted answers have display fields: reconstruct the raw contract explicitly."""
    if len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")) > MAX_BYTES:
        _fail("charts_source_byte_limit")
    if not isinstance(result, dict) or digest(result) != result_sha256:
        _fail("charts_result_digest_mismatch")
    if result.get("status") != "completed" or result.get("kind") != "multi_step_analysis":
        _fail("charts_result_unavailable")
    _uuid(result["query_id"])
    catalog = load_catalog()
    plan_input = result["plan"]
    if not isinstance(plan_input, list) or not 1 <= len(plan_input) <= 6:
        _fail()
    steps = tuple(TaskStep.model_validate(item) for item in plan_input)
    canonical = authorize_steps((), steps, scope, catalog, 6)
    if [s.model_dump(mode="json") for s in canonical] != plan_input:
        _fail()
    evidence = result["evidence"]
    sections = result["answer"]["sections"]
    if not isinstance(sections, list) or len(sections) != len(steps):
        _fail()
    identifiers = [s.step_id for s in steps]
    section_ids = [section["step_id"] for section in sections]
    if (
        len(set(section_ids)) != len(section_ids)
        or set(section_ids) != set(identifiers)
        or evidence["completed_steps"] != section_ids
        or set(evidence["result_digests"]) != set(identifiers)
    ):
        _fail()
    answers = {}
    for section in sections:
        if set(section) != {"step_id", "answer"}:
            _fail()
        identifier, answer = section["step_id"], section["answer"]
        if digest(answer) != evidence["result_digests"][identifier]:
            _fail("charts_evidence_digest_mismatch")
        step = next(s for s in steps if s.step_id == identifier)
        plan = plan_query(step.request, scope, catalog)
        table = answer["table"]

        # build_answer checks exact types/units, group completeness, independent
        # order/AOV totals, arithmetic identities, and recomputes ratios.
        def cells(values):
            return {name: {key: item[key] for key in CELL_FIELDS} for name, item in values.items()}

        raw = {
            "plan_id": plan.plan_id,
            "catalog_version": catalog.version,
            "catalog_sha256": PUBLISHED_SHA256[catalog.version],
            "scope": {
                "principal_id": scope.principal_id,
                "org_id": scope.org_id,
                "label": scope.label,
            },
            "selection": step.request.model_dump(mode="json"),
            "totals": cells(answer["totals"]),
            "rows": [
                {"dimensions": deepcopy(row["dimensions"]), "values": cells(row["values"])}
                for row in table["rows"]
            ],
            "row_count": table["row_count"],
            "truncated": False,
            "warnings": list(plan.warnings),
            "execution_source": "postgresql_compiled_semantics",
        }
        rebuilt = build_answer(raw, catalog, scope)
        if digest(answer) != digest(rebuilt):
            _fail()
        answers[identifier] = rebuilt
    report = analyze_steps(steps, answers, scope, catalog)
    if (
        digest(report) != digest(result["answer"]["analysis"])
        or result["answer"].get("is_synthetic") is not True
    ):
        _fail()
    batch = evidence.get("data_batch")
    if batch is not None:
        if set(batch) != {"dataset_id", "manifest_sha256", "imported_at"}:
            _fail()
        batch = deepcopy(batch)
    refs = evidence.get("model_call_refs", [])
    if not isinstance(refs, list) or len(refs) > 8:
        _fail()
    refs = [_uuid(value) for value in refs]
    source = {
        "catalog_version": catalog.version,
        "catalog_sha256": PUBLISHED_SHA256[catalog.version],
        "step_ids": identifiers,
        "plan_ids": [plan_query(s.request, scope, catalog).plan_id for s in steps],
        "data_batch": batch,
        "model_call_refs": refs,
    }
    return steps, answers, report, catalog, source


def _exact(value):
    if value is None:
        return None
    number = Decimal(value)
    if not number.is_finite() or abs(number) >= 10**40:
        _fail("charts_numeric_limit")
    return str(value)


def _cell(value, unit, reason=None):
    return {"value": value, "unit": unit, "unavailable_reason": reason}


def _label(label, warnings):
    # Normalize control characters so a business label cannot impersonate UI lines.
    clean = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", label).split()) or "（空白标签）"
    if clean != label or len(clean) > 160:
        if "label_truncated" not in warnings:
            warnings.append("label_truncated")
    return clean if len(clean) <= 160 else clean[:159] + "…"


def _point(
    chart_id,
    identity,
    label,
    cell,
    reference,
    *,
    series="value",
    period=None,
    ratio=None,
    dimensions=None,
    contribution_reason=None,
):
    return {
        "key": digest([chart_id, identity, series]),
        "label": label,
        "dimensions": deepcopy(dimensions or {}),
        "series": series,
        "exact": _exact(cell["value"]),
        "display": _display(cell)["display"],
        "unavailable_reason": cell["unavailable_reason"],
        "position": None,
        "x": None,
        "period": period,
        "evidence": deepcopy(reference),
        "contribution_ratio": _exact(ratio),
        "contribution_unavailable_reason": contribution_reason,
    }


def _decimal_text(number):
    text = format(number, "f")
    return text.rstrip("0").rstrip(".") if "." in text else text


def _axis(points, unit):
    numbers = [Decimal(p["exact"]) for p in points if p["exact"] is not None]
    minimum, maximum = min([Decimal(0), *numbers]), max([Decimal(0), *numbers])
    if minimum == maximum:
        minimum, maximum = Decimal(-1), Decimal(1)
    width = maximum - minimum

    def position(number):
        return float((number - minimum) / width)

    for point in points:
        if point["exact"] is not None:
            point["position"] = position(Decimal(point["exact"]))
    tick_values = sorted({minimum, Decimal(0), maximum})
    ticks = []
    for value in tick_values:
        # Axis endpoints are source values; the all-zero fallback uses ±1 source unit.
        exact = _decimal_text(value)
        ticks.append(
            {
                "position": position(value),
                "exact": exact,
                "label": _display(_cell(exact, unit))["display"],
            }
        )
    return {
        "min_exact": _decimal_text(minimum),
        "max_exact": _decimal_text(maximum),
        "zero": position(Decimal(0)),
        "ticks": ticks,
    }


def _chart(kind, identity, title, metric, request, points_factory, *, extra_warnings=()):
    identifier = digest([VERSION, kind, identity, metric.id])
    warnings = ["synthetic_data", *extra_warnings]
    if not metric.additive:
        warnings.append("non_additive_metric")
    points, links = points_factory(identifier, warnings)
    if len(points) > 100:
        _fail("charts_point_limit")
    status = (
        "empty"
        if not points
        else "unavailable"
        if all(p["exact"] is None for p in points)
        else "available"
    )
    return {
        "id": identifier,
        "type": kind,
        "title": _label(title, warnings),
        "metric": {
            "id": metric.id,
            "title": metric.title,
            "unit": metric.unit,
            "display_unit": DISPLAY_UNITS[metric.unit],
        },
        "status": status,
        "reason": "no_group_rows"
        if status == "empty"
        else "all_values_unavailable"
        if status == "unavailable"
        else None,
        "period": request.period.model_dump(mode="json"),
        "baseline_period": request.comparison.period.model_dump(mode="json")
        if request.comparison
        else None,
        "filters": [f.model_dump(mode="json") for f in request.filters],
        "points": points,
        "axis": _axis(points, metric.unit),
        "point_count": len(points),
        "omitted_count": 0,
        "warnings": list(dict.fromkeys(warnings)),
        "links": links,
    }


def _build(result, scope, result_sha256):
    steps, answers, report, catalog, source = _verified(result, scope, result_sha256)
    definitions = {metric.id: metric for metric in catalog.metrics}
    dimension_titles = {dimension.id: dimension.title for dimension in catalog.dimensions}
    charts = []
    for step in steps:
        answer, request = answers[step.step_id], step.request
        plan_id = answer["provenance"]["plan_id"]

        def reference(component, step=step, plan_id=plan_id):
            return [{"step_id": step.step_id, "plan_id": plan_id, "component": component}]

        def group_label(dimensions, warnings, request=request):
            return _label(
                " / ".join(
                    dimension_titles[name] + json.dumps(dimensions[name], ensure_ascii=False)
                    for name in request.group_by
                ),
                warnings,
            )

        def grouped_points(identifier, warnings, *, name, answer=answer, request=request):
            points = []
            for row in answer["table"]["rows"]:
                cell = {k: row["values"][name][k] for k in CELL_FIELDS}
                points.append(
                    _point(
                        identifier,
                        row["dimensions"],
                        group_label(row["dimensions"], warnings),
                        cell,
                        reference("group"),
                        dimensions=row["dimensions"],
                    )
                )
            return points, []

        if request.group_by:
            for name in request.metrics:
                charts.append(
                    _chart(
                        "grouped_bar",
                        step.step_id,
                        definitions[name].title + "分组",
                        definitions[name],
                        request,
                        lambda i, w, name=name: grouped_points(i, w, name=name),
                    )
                )
        comparison = answer["analysis"]["comparison"]
        if comparison["available"]:

            def comparison_points(identifier, warnings, answer=answer, request=request):
                rows = (
                    answer["table"]["rows"]
                    if request.group_by
                    else [{"dimensions": {}, "values": answer["totals"]}]
                )
                points = []
                for row in rows:
                    current = row["values"]["net_sales"]["value"]
                    change = row["values"]["net_sales_change"]["value"]
                    label = group_label(row["dimensions"], warnings) if request.group_by else "总体"
                    for series, value, component, period in (
                        (
                            "baseline",
                            current - change,
                            "baseline_inferred",
                            request.comparison.period,
                        ),
                        ("current", current, "current", request.period),
                    ):
                        points.append(
                            _point(
                                identifier,
                                row["dimensions"],
                                label,
                                _cell(value, "CNY_cent"),
                                reference(component),
                                series=series,
                                period=period.model_dump(mode="json"),
                                dimensions=row["dimensions"],
                            )
                        )
                return points, []

            charts.append(
                _chart(
                    "period_comparison",
                    step.step_id,
                    "净销售额本期与基期",
                    definitions["net_sales"],
                    request,
                    comparison_points,
                )
            )
        contribution = answer["analysis"]["contribution"]
        if contribution["available"]:

            def contribution_points(
                identifier, warnings, contribution=contribution, request=request
            ):
                points = []
                for row in contribution["groups"]:
                    label = group_label(row["dimensions"], warnings)
                    points.append(
                        _point(
                            identifier,
                            row["dimensions"],
                            label,
                            _cell(row["change"], "CNY_cent"),
                            reference("change"),
                            ratio=row["contribution"],
                            dimensions=row["dimensions"],
                            contribution_reason=contribution["ratio_unavailable_reason"],
                        )
                    )
                return points, []

            charts.append(
                _chart(
                    "contribution_bar",
                    step.step_id,
                    "净销售额变化贡献（变化额）",
                    definitions["net_sales_change"],
                    request,
                    contribution_points,
                )
            )
    for series in report["series"]:
        request = next(
            step.request
            for step in steps
            if step.step_id == series["points"][-1]["evidence"][0]["step_id"]
        )

        # Each series has its own validated filter+period-kind identity.
        def series_points(identifier, warnings, series=series):
            points = []
            ordinals = [
                date.fromisoformat(p["period"]["start"]).toordinal() for p in series["points"]
            ]
            distance = ordinals[-1] - ordinals[0]
            for ordinal, item in zip(ordinals, series["points"], strict=True):
                period = item["period"]
                point = _point(
                    identifier,
                    period,
                    period["start"] + " 至 " + period["end"],
                    _cell(
                        item["value"],
                        series["unit"],
                        "no_paid_orders" if item["value"] is None else None,
                    ),
                    item["evidence"],
                    period=period,
                )
                point["x"] = float(Decimal(ordinal - ordinals[0]) / distance) if distance else 0.5
                points.append(point)
            links = []
            for index, transition in enumerate(series["transitions"]):
                left, right = points[index : index + 2]
                if (
                    transition["comparable"]
                    and transition["reason"] is None
                    and left["exact"] is not None
                    and right["exact"] is not None
                    and left["period"]["end"] == right["period"]["start"]
                ):
                    links.append({"from_key": left["key"], "to_key": right["key"]})
                elif "incomparable_gaps" not in warnings:
                    warnings.append("incomparable_gaps")
            return points, links

        trend = _chart(
            "time_series",
            {k: series[k] for k in ("metric", "period_kind", "filters")},
            definitions[series["metric"]].title + "期间趋势",
            definitions[series["metric"]],
            request,
            series_points,
            extra_warnings=("independent_transactions",),
        )
        trend["period"] = {
            "kind": "date_range",
            "start": min(point["period"]["start"] for point in series["points"]),
            "end": max(point["period"]["end"] for point in series["points"]),
        }
        trend["baseline_period"] = None
        charts.append(trend)
    omitted = max(0, len(charts) - MAX_CHARTS)
    charts = charts[:MAX_CHARTS]
    warnings = ["synthetic_data", "independent_transactions"]
    if omitted:
        warnings.append("chart_limit_reached")
    status = (
        "available"
        if any(c["status"] == "available" for c in charts)
        else "unavailable"
        if any(c["status"] == "unavailable" for c in charts)
        else "empty"
    )
    bundle = {
        "version": VERSION,
        "query_id": result["query_id"],
        "result_sha256": result_sha256,
        "status": status,
        "reason": None
        if status == "available"
        else "all_values_unavailable"
        if status == "unavailable"
        else "no_chartable_observations",
        "charts": charts,
        "warnings": warnings,
        "omitted_count": omitted,
        "source": source,
    }
    # Oversize projections have an explicit status, never an unannounced partial plot.
    if len(json.dumps(bundle, ensure_ascii=False, allow_nan=False).encode("utf-8")) > MAX_BYTES:
        bundle |= {
            "charts": [],
            "status": "unavailable",
            "reason": "bundle_byte_limit",
            "omitted_count": len(charts) + omitted,
            "warnings": [*warnings, "bundle_byte_limit"],
        }
    return ChartBundle.model_validate(bundle).model_dump(mode="json")


def build_charts(result, scope, result_sha256) -> dict:
    """Return a JSON-compatible ChartBundle, or a safe semantic validation error."""
    try:
        # Decimal division/multiplication must not inherit a caller's small context.
        with localcontext() as context:
            context.prec = 100
            return _build(result, scope, result_sha256)
    except SemanticError as error:
        if error.code.startswith("charts_"):
            raise
        _fail()
    except Exception:
        _fail()
