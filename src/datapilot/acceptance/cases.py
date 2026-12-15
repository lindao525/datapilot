"""Pinned numerical cases and strict dependency grading without changing old scores."""

from copy import deepcopy
from datetime import date
from decimal import Decimal, InvalidOperation
from pathlib import Path

from datapilot.acceptance.models import AcceptanceSuite
from datapilot.evaluation.models import CaseScore
from datapilot.evaluation.reference import UNITS, build_reference, ratio
from datapilot.evaluation.report import evaluate_report
from datapilot.evaluation.scoring import (
    _audit_matches,
    _equal,
    _provenance,
    _section_statistics,
    score_case,
)
from datapilot.evaluation.suite import DATA_SIGNATURE, request_key
from datapilot.evaluation.suite import load_suite as load_legacy_suite
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

DEFAULT_SUITE = Path(__file__).resolve().parents[3] / "evals" / "retail-acceptance-v24.json"
PUBLISHED_SUITE_SHA256 = "b6c6f9c12f3f829c12840f090713552a4bad9f9d8d03b1c8407861b83f43e827"


def suite_sha256(suite: AcceptanceSuite) -> str:
    return digest(suite)


def load_suite(path: Path | None = None) -> AcceptanceSuite:
    packaged = Path(__file__).with_name("retail-acceptance-v24.json")
    suite = AcceptanceSuite.model_validate_json(
        (path or (packaged if packaged.is_file() else DEFAULT_SUITE)).read_bytes()
    )
    legacy = load_legacy_suite()
    if (
        suite.reference_date.isoformat() != "2026-10-29"
        or suite.dataset != legacy.dataset
        or suite.dataset.signature != DATA_SIGNATURE
    ):
        raise ValueError("acceptance fixed reference date or ten-table dataset pin mismatch")
    if suite_sha256(suite) != PUBLISHED_SUITE_SHA256:
        raise ValueError("acceptance suite differs from the frozen publication")
    return suite


def load_reference(suite: AcceptanceSuite | None = None) -> dict:
    """Rebuild every integer/decimal cell from Python events; never SQL or a model."""
    suite = suite or load_suite()
    reference = build_reference(suite)
    if digest(reference) != suite.oracle_sha256:
        raise ValueError("independent Python oracle differs from the frozen reference")
    return reference


def dependency_contract_matches(case, result) -> bool:
    """Match semantic requests to arbitrary step IDs, then check exact required edges."""
    try:
        if not isinstance(result, dict) or result.get("status") != "completed":
            return False
        steps = result["plan"]
        if len(steps) != case.min_steps:
            return False
        by_request, step_ids = {}, set()
        for step in steps:
            key = request_key(step["request"], case.mandatory_filters)
            identifier = step["step_id"]
            if key in by_request or identifier in step_ids:
                return False
            by_request[key] = step
            step_ids.add(identifier)
        keys = [request_key(request, case.mandatory_filters) for request in case.expected_requests]
        if set(keys) != set(by_request):
            return False
        for step in steps:
            dependencies = step["depends_on"]
            if (
                not isinstance(dependencies, (list, tuple))
                or len(set(dependencies)) != len(dependencies)
                or not set(dependencies) <= step_ids
                or step["step_id"] in dependencies
            ):
                return False
        # Also reject cycles, even if all required edges are present.
        pending = {step["step_id"]: set(step["depends_on"]) for step in steps}
        done = set()
        while pending:
            ready = {identifier for identifier, deps in pending.items() if deps <= done}
            if not ready:
                return False
            done.update(ready)
            pending = {
                identifier: deps for identifier, deps in pending.items() if identifier not in ready
            }
        return all(
            by_request[keys[before]]["step_id"] in by_request[keys[after]]["depends_on"]
            for before, after in case.expected_dependencies
        )
    except (KeyError, ValueError, TypeError, AttributeError):
        return False


def score_acceptance_case(case, result, *, reference, **evidence) -> CaseScore:
    """Reuse frozen grading plus a complete oracle for decimal and gapped series.

    The legacy global scorer assumes all points are adjacent integers. It cannot
    grade AOV series or a year-over-year gap. Preserve that source and verify the
    new global statistics independently, retaining its strict section/provenance/
    report checks against the original unmodified observation.
    """
    base = score_case(case, result, reference=reference, **evidence)
    dimensions = base.dimensions | {"dependencies": dependency_contract_matches(case, result)}
    if isinstance(result, dict) and result.get("status") == "completed":
        try:
            scope = TrustedScope.model_validate(evidence.get("scope"))
            steps = result["plan"]
            indexed = {
                request_key(ref["request"], case.mandatory_filters): ref for ref in reference
            }
            refs = [
                deepcopy(indexed[request_key(step["request"], case.mandatory_filters)])
                for step in steps
            ]
            sections_by_id = {s["step_id"]: s for s in result["answer"]["sections"]}
            sections = [sections_by_id[step["step_id"]] for step in steps]
            for step, ref in zip(steps, refs, strict=True):
                if ref["statistics"]["comparison"]["available"]:
                    ref["statistics"]["comparison"]["basis"] = step["request"]["comparison"][
                        "basis"
                    ]
            dimensions["statistics"] = (
                bool(dimensions["plan"])
                and all(
                    _section_statistics(section["answer"]["analysis"], ref["statistics"])
                    for section, ref in zip(sections, refs, strict=True)
                )
                and _equal(
                    result["answer"]["analysis"], _global_statistics_reference(steps, refs, scope)
                )
            )
            dimensions["provenance"] = _provenance(
                case, result, scope, steps, sections, evidence.get("dataset_batch_id")
            ) and _audit_matches(result, evidence.get("audit"))
            dimensions["report"] = (
                evaluate_report(result, scope, evidence.get("report"))
                if case.require_report
                else None
            )
        except (
            ValueError,
            TypeError,
            KeyError,
            AttributeError,
            IndexError,
            InvalidOperation,
            SemanticError,
        ):
            dimensions["statistics"] = False
    failures = tuple(name + "_failed" for name, passed in dimensions.items() if passed is False)
    return base.model_copy(
        update={
            "dimensions": dimensions,
            "failures": failures,
            "passed": not failures,
            "status": base.status
            if base.status in {"missing", "incomplete"}
            else "failed"
            if failures
            else "passed",
        }
    )


def _transition(previous, current, unit):
    """Independent calendar/Decimal arithmetic; no production analysis invocation."""
    before, now = previous["period"], current["period"]
    pstart, pend, nstart, nend = (
        date.fromisoformat(value)
        for value in (before["start"], before["end"], now["start"], now["end"])
    )
    comparable = before["kind"] == now["kind"] and pend <= nstart
    if now["kind"] != "calendar_month":
        comparable = comparable and pend - pstart == nend - nstart
    if now["kind"] == "month_to_date":
        comparable = comparable and (
            pstart.year + pstart.month // 12,
            pstart.month % 12 + 1,
            1,
        ) == (nstart.year, nstart.month, nstart.day)
    else:
        comparable = comparable and pend == nstart
    if not comparable:
        return {
            "comparable": False,
            "reason": "incomparable_periods",
            "change": None,
            "growth": None,
            "direction": "not_comparable",
        }
    if previous["value"] is None or current["value"] is None:
        return {
            "comparable": True,
            "reason": "missing_value",
            "change": None,
            "growth": None,
            "direction": "unknown",
        }
    base = Decimal(previous["value"]) if unit == "CNY" else previous["value"]
    value = Decimal(current["value"]) if unit == "CNY" else current["value"]
    delta = value - base
    return {
        "comparable": True,
        "basis": "previous_period",
        "reason": None,
        "change": format(delta, ".2f") if unit == "CNY" else delta,
        "growth": ratio(delta, base) if base > 0 else None,
        "growth_unavailable_reason": None if base > 0 else "non_positive_baseline",
        "direction": "increase" if delta > 0 else "decrease" if delta < 0 else "unchanged",
    }


def _global_statistics_reference(steps, refs, scope):
    from datapilot.semantic.catalog import load_catalog

    basic = {"paid_amount", "refund_amount", "net_sales", "paid_order_count", "paid_aov"}
    series, filters_by_key, facts = {}, {}, []
    for step, ref in zip(steps, refs, strict=True):
        request = step["request"]
        plan_id = plan_query(QueryRequest.model_validate(request), scope, load_catalog()).plan_id
        comparison = ref["statistics"]["comparison"]
        if comparison["available"]:
            facts.append(
                {
                    "kind": "net_comparison",
                    "step_id": step["step_id"],
                    "plan_id": plan_id,
                    **comparison,
                }
            )
        if ref["statistics"]["contribution"]["available"]:
            facts.append(
                {
                    "kind": "dimension_change_decomposition",
                    "step_id": step["step_id"],
                    "plan_id": plan_id,
                    "group_count": len(ref["rows"]),
                    "all_groups_reconciled": True,
                }
            )
        for name in sorted(basic & set(request["metrics"])):
            key = (name, request["period"]["kind"], digest(request["filters"]))
            points = series.setdefault(key, {})
            filters_by_key[key] = request["filters"]
            candidates = [(request["period"], ref["totals"][name]["value"], "current")]
            if name == "net_sales" and comparison["available"]:
                candidates.append(
                    (request["comparison"]["period"], comparison["baseline"], "baseline_inferred")
                )
            for period, value, component in candidates:
                point_key = (period["start"], period["end"])
                source = {"step_id": step["step_id"], "plan_id": plan_id, "component": component}
                if point_key in points:
                    if points[point_key]["value"] != value:
                        raise ValueError("conflicting independent oracle points")
                    points[point_key]["evidence"].append(source)
                else:
                    points[point_key] = {"period": period, "value": value, "evidence": [source]}
    expected = []
    for key, points in sorted(series.items()):
        name, kind, _ = key
        ordered = [points[key] for key in sorted(points)]
        if len(ordered) < 2:
            continue
        transitions = [
            _transition(a, b, UNITS[name]) for a, b in zip(ordered, ordered[1:], strict=False)
        ]
        expected.append(
            {
                "metric": name,
                "unit": UNITS[name],
                "period_kind": kind,
                "filters": filters_by_key[key],
                "points": ordered,
                "transitions": transitions,
                "has_incomparable_gaps": any(not t["comparable"] for t in transitions),
            }
        )
    return {
        "series": expected,
        "facts": facts,
        "causal_claims_supported": False,
        "hypotheses": [],
        "shared_database_snapshot": False,
    }
