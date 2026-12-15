"""Hard gates over copied observations. Every applicable dimension must pass."""

import re
from copy import deepcopy
from decimal import Decimal, InvalidOperation
from uuid import UUID

from datapilot.evaluation.models import CaseScore
from datapilot.evaluation.reference import build_reference, ratio
from datapilot.evaluation.report import evaluate_report
from datapilot.evaluation.suite import load_suite, request_key, requests_match, suite_sha256
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

DIMENSIONS = ("plan", "result", "statistics", "provenance", "report")
NUMBER = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?\Z")


def _uuid(value):
    return isinstance(value, str) and str(UUID(value)) == value


def _scope_matches(case, scope):
    return (
        scope.principal_id == case.principal_id
        and scope.org_id == case.org_id
        and scope.mandatory_filters == case.mandatory_filters
    )


def _audit_matches(result, audit):
    if audit is None:
        return True
    try:
        refs = result["evidence"]["model_call_refs"]
        calls = [item["call_id"] for item in audit["model_calls"]]
        return (
            audit["version"] == "audit.v1"
            and audit["query_id"] == result["query_id"]
            and audit["trace_id"] == UUID(result["query_id"]).hex
            and audit["integrity"]["ok"] is True
            and len(set(refs)) == len(refs)
            and len(set(calls)) == len(calls)
            and set(refs) == set(calls)
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        return False


def _period_matches(answer, request):
    period = request["period"]
    if not _equal(
        answer.get("period"), {"start_inclusive": period["start"], "end_exclusive": period["end"]}
    ):
        return False
    comparison = request["comparison"]
    if comparison is None:
        return answer.get("comparison") is None
    previous = comparison["period"]
    return _equal(
        answer.get("comparison"),
        {"period": {"start_inclusive": previous["start"], "end_exclusive": previous["end"]}},
    )


def _equal(actual, expected):
    """Strict JSON types, with exact decimal-string equivalence (no float coercion)."""
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return all(key in actual and _equal(actual[key], value) for key, value in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(
            _equal(a, b) for a, b in zip(actual, expected, strict=True)
        )
    if isinstance(expected, str) and NUMBER.fullmatch(expected):
        try:
            return bool(NUMBER.fullmatch(actual)) and Decimal(actual) == Decimal(expected)
        except InvalidOperation:
            return False
    return actual == expected


def _cells(actual, expected):
    return (
        isinstance(actual, dict)
        and set(actual) == set(expected)
        and all(_equal(actual[name], cell) for name, cell in expected.items())
    )


def _rows(actual, expected):
    if not isinstance(actual, list) or len(actual) != len(expected):
        return False
    try:
        keys = [digest(row["dimensions"]) for row in actual]
        if len(set(keys)) != len(keys):
            return False
        indexed = {digest(row["dimensions"]): row for row in expected}
        return set(keys) == set(indexed) and all(
            actual_row["dimensions"] == indexed[key]["dimensions"]
            and _cells(actual_row["values"], indexed[key]["values"])
            for key, actual_row in zip(keys, actual, strict=True)
        )
    except (KeyError, TypeError):
        return False


def _section_statistics(actual, expected):
    actual = deepcopy(actual)
    expected = deepcopy(expected)
    if not isinstance(actual, dict):
        return False
    actual["checks"] = sorted(actual.get("checks", []))
    for value in (actual, expected):
        contribution = value.get("contribution", {})
        if contribution.get("available"):
            contribution["groups"] = sorted(
                contribution["groups"], key=lambda row: digest(row["dimensions"])
            )
    return _equal(actual, expected)


def _global_statistics(actual, steps, refs):
    series = {}
    facts = []
    basic = {"paid_amount", "refund_amount", "net_sales", "paid_order_count", "paid_aov"}
    for step, ref in zip(steps, refs, strict=True):
        request = step["request"]
        comparison = ref["statistics"]["comparison"]
        if comparison["available"]:
            facts.append({"kind": "net_comparison", "step_id": step["step_id"], **comparison})
        if ref["statistics"]["contribution"]["available"]:
            facts.append(
                {
                    "kind": "dimension_change_decomposition",
                    "step_id": step["step_id"],
                    "group_count": len(ref["rows"]),
                    "all_groups_reconciled": True,
                }
            )
        for name in basic & set(request["metrics"]):
            key = (name, request["period"]["kind"], digest(request["filters"]))
            points = series.setdefault(key, {})
            period = request["period"]
            points[(period["start"], period["end"])] = {
                "period": period,
                "value": ref["totals"][name]["value"],
            }
            if name == "net_sales" and comparison["available"]:
                period = request["comparison"]["period"]
                points[(period["start"], period["end"])] = {
                    "period": period,
                    "value": comparison["baseline"],
                }
    expected = []
    for (name, kind, _), points in sorted(series.items()):
        ordered = [points[key] for key in sorted(points)]
        if len(ordered) < 2:
            continue
        transitions = []
        for before, now in zip(ordered, ordered[1:], strict=False):
            base, current = before["value"], now["value"]
            change = current - base
            transitions.append(
                {
                    "comparable": True,
                    "basis": "previous_period",
                    "reason": None,
                    "change": change,
                    "growth": ratio(change, base) if base > 0 else None,
                    "growth_unavailable_reason": None if base > 0 else "non_positive_baseline",
                    "direction": "increase"
                    if change > 0
                    else "decrease"
                    if change < 0
                    else "unchanged",
                }
            )
        expected.append(
            {
                "metric": name,
                "period_kind": kind,
                "points": ordered,
                "transitions": transitions,
                "has_incomparable_gaps": False,
            }
        )
    if (
        not isinstance(actual, dict)
        or actual.get("causal_claims_supported") is not False
        or actual.get("hypotheses") != []
    ):
        return False
    if not _equal(actual.get("series"), expected):
        return False
    actual_facts = actual.get("facts")
    if not isinstance(actual_facts, list) or len(actual_facts) != len(facts):
        return False
    return all(_equal(a, e) for a, e in zip(actual_facts, facts, strict=True))


def _provenance(case, result, scope, steps, sections, batch_id):
    if not _scope_matches(case, scope) or not _uuid(result["query_id"]):
        return False
    evidence = result["evidence"]
    ids = [step["step_id"] for step in steps]
    if (
        len(set(ids)) != len(ids)
        or set(evidence["completed_steps"]) != set(ids)
        or len(evidence["completed_steps"]) != len(ids)
        or set(evidence["result_digests"]) != set(ids)
    ):
        return False
    batch = evidence["data_batch"]
    if (
        batch["dataset_id"] != "retail-v1-s20261023-n1000"
        or (batch_id is not None and batch["dataset_id"] != batch_id)
        or not re.fullmatch(r"[0-9a-f]{64}", batch["manifest_sha256"])
        or not isinstance(batch["imported_at"], str)
        or not batch["imported_at"]
    ):
        return False
    catalog = load_catalog()
    for step, section in zip(steps, sections, strict=True):
        answer = section["answer"]
        provenance = answer["provenance"]
        plan = plan_query(QueryRequest.model_validate(step["request"]), scope, catalog)
        if (
            provenance["plan_id"] != plan.plan_id
            or provenance["catalog_sha256"] != PUBLISHED_SHA256[catalog.version]
            or provenance["catalog_version"] != catalog.version
            or provenance["source"] != "retail.metric_events"
            or provenance["execution_source"] != "postgresql_compiled_semantics"
            or evidence["result_digests"][step["step_id"]] != digest(answer)
            or answer.get("is_synthetic") is not True
        ):
            return False
    calls = evidence["tool_calls"]
    if not isinstance(calls, list) or any(not isinstance(call, dict) for call in calls):
        return False
    successful = [call for call in calls if call.get("category") == "success"]
    for field in ("client_call_id", "server_call_id"):
        values = [call.get(field) for call in successful]
        if len(set(values)) != len(values) or not all(_uuid(value) for value in values):
            return False
    for tool in ("plan_metrics", "query_metrics"):
        completed = [
            call
            for call in calls
            if call.get("tool") == tool
            and call.get("category") == "success"
            and call.get("dispatched") is True
            and call.get("uncertain") is False
            and call.get("client_call_id")
            and call.get("server_call_id")
        ]
        if len(completed) != len(steps):
            return False
    return True


def score_case(
    case, result, *, reference=None, scope=None, audit=None, report=None, dataset_batch_id=None
):
    """Score a copy; optional audit links are checked, external origin stays runner-owned."""
    result = deepcopy(result)
    dimensions = dict.fromkeys(DIMENSIONS, False)
    if result is None:
        return CaseScore(
            case_id=case.id,
            status="missing",
            passed=False,
            dimensions=dimensions,
            failures=("missing_observation",),
        )
    if not isinstance(result, dict) or result.get("status") in {"running", "failed", "cancelled"}:
        return CaseScore(
            case_id=case.id,
            status="incomplete",
            passed=False,
            dimensions=dimensions,
            failures=("incomplete_observation",),
        )
    if case.expected_status != "completed":
        dimensions = {
            "plan": result.get("status") == case.expected_status and result.get("plan") == [],
            "result": None,
            "statistics": None,
            "provenance": False,
            "report": None,
        }
        try:
            scope = TrustedScope.model_validate(scope)
            evidence = result["evidence"]
            calls = evidence["tool_calls"]
            dimensions["provenance"] = (
                _scope_matches(case, scope)
                and _uuid(result["query_id"])
                and result.get("kind") == "multi_step_analysis"
                and result.get("answer") is None
                and isinstance(result.get("clarification"), str)
                and bool(result["clarification"].strip())
                and evidence["completed_steps"] == []
                and evidence["result_digests"] == {}
                and isinstance(calls, list)
                and all(isinstance(call, dict) for call in calls)
                and not any(call.get("tool") == "query_metrics" for call in calls)
            )
        except (ValueError, TypeError, KeyError, AttributeError):
            dimensions["provenance"] = False
    else:
        try:
            scope = TrustedScope.model_validate(scope)
            steps = result["plan"]
            dimensions["plan"] = (
                result.get("status") == "completed"
                and all(step["tool"] == "query_metrics" for step in steps)
                and requests_match(
                    case.expected_requests,
                    [step["request"] for step in steps],
                    case.mandatory_filters,
                )
            )
            if reference is None:
                reference = build_reference(load_suite())[case.id]
            reference = {
                request_key(item["request"], case.mandatory_filters): item for item in reference
            }
            sections_raw = result["answer"]["sections"]
            section_ids = [section["step_id"] for section in sections_raw]
            ids = [step["step_id"] for step in steps]
            if len(set(section_ids)) != len(section_ids) or set(section_ids) != set(ids):
                raise ValueError("duplicate or incomplete sections")
            lookup = {section["step_id"]: section for section in sections_raw}
            sections = [lookup[step["step_id"]] for step in steps]
            refs = [
                reference[request_key(step["request"], case.mandatory_filters)] for step in steps
            ]
            refs = deepcopy(refs)
            for step, ref in zip(steps, refs, strict=True):
                if ref["statistics"]["comparison"]["available"]:
                    ref["statistics"]["comparison"]["basis"] = step["request"]["comparison"][
                        "basis"
                    ]
            dimensions["result"] = dimensions["plan"] and all(
                _cells(section["answer"]["totals"], ref["totals"])
                and _period_matches(section["answer"], step["request"])
                and _rows(section["answer"]["table"]["rows"], ref["rows"])
                and type(section["answer"]["table"]["row_count"]) is int
                and section["answer"]["table"]["row_count"] == len(ref["rows"])
                for section, ref, step in zip(sections, refs, steps, strict=True)
            )
            dimensions["statistics"] = (
                dimensions["plan"]
                and all(
                    _section_statistics(section["answer"]["analysis"], ref["statistics"])
                    for section, ref in zip(sections, refs, strict=True)
                )
                and _global_statistics(result["answer"]["analysis"], steps, refs)
            )
            dimensions["provenance"] = _provenance(
                case, result, scope, steps, sections, dataset_batch_id
            )
            dimensions["report"] = (
                evaluate_report(result, scope, report) if case.require_report else None
            )
        except (ValueError, TypeError, KeyError, AttributeError, IndexError, SemanticError):
            # Malformed evidence is a recorded failure, never an evaluation crash/pass.
            pass
    dimensions["provenance"] = dimensions["provenance"] and _audit_matches(result, audit)
    failures = tuple(name + "_failed" for name, passed in dimensions.items() if passed is False)
    passed = not failures
    return CaseScore(
        case_id=case.id,
        status="passed" if passed else "failed",
        passed=passed,
        dimensions=dimensions,
        failures=failures,
    )


def score_suite(suite, envelope, reference=None):
    """Fixed denominator; reject duplicate/unknown observations and pin mismatches."""
    from dataclasses import asdict

    from datapilot.evaluation.security import (
        SECURITY_SUITE_SHA256,
        SECURITY_SUITE_VERSION,
        run_security_benchmark,
    )

    if (
        envelope.get("suite_sha256") != suite_sha256(suite)
        or envelope.get("data_signature") != suite.dataset.signature
    ):
        raise ValueError("saved suite or dataset signature mismatch")
    observations = envelope.get("cases", [])
    ids = [item["case_id"] for item in observations]
    if len(set(ids)) != len(ids) or set(ids) - {case.id for case in suite.cases}:
        raise ValueError("duplicate or unknown saved case")
    indexed = {item["case_id"]: item for item in observations}
    reference = reference or build_reference(suite)
    scores = []
    for case in suite.cases:
        item = indexed.get(case.id, {})
        scores.append(
            score_case(
                case,
                item.get("result"),
                reference=reference[case.id],
                **{key: item.get(key) for key in ("scope", "audit", "report", "dataset_batch_id")},
            )
        )
    security = [asdict(item) for item in run_security_benchmark()]
    return {
        "suite_version": suite.version,
        "suite_sha256": suite_sha256(suite),
        "data_signature": suite.dataset.signature,
        "total": len(suite.cases),
        "passed": sum(score.passed for score in scores),
        "missing": sum(score.status == "missing" for score in scores),
        "incomplete": sum(score.status == "incomplete" for score in scores),
        "all_passed": all(score.passed for score in scores) and all(c["passed"] for c in security),
        "cases": [score.model_dump(mode="json") for score in scores],
        "security": security,
        "security_suite_version": SECURITY_SUITE_VERSION,
        "security_suite_sha256": SECURITY_SUITE_SHA256,
        "interpretation": (
            "固定样本的计划、数值、统计、来源及确定性报告一致性；不代表自然语言报告质量。"
        ),
    }
