"""Offline review wire checks from public events and real production DTOs.

This file is self-contained so --noconftest avoids the local credential-reading
report hook. It never constructs a database, Docker client or provider client.
"""

import json
from copy import deepcopy
from datetime import date
from types import SimpleNamespace

import pytest

from datapilot.analysis.answer import build_answer
from datapilot.analysis.dynamic import PlanningRuntime
from datapilot.analysis.plans import PlanDecision, PlanState, TaskLimits, TaskStep
from datapilot.datasets.generate import generate_dataset
from datapilot.datasets.reference import build_events
from datapilot.evaluation.reference import reference_request
from datapilot.model.contracts import MAX_BODY_BYTES, MODEL, PRICE_VERSION
from datapilot.model.errors import ModelError
from datapilot.model.planning import (
    CONTEXT_ENCODING,
    CONTEXT_RULES,
    PLAN_PROMPT_VERSION,
    _without_schema_titles,
    compact_context,
    planning_body,
)
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query, public_plan

QUESTION = (
    "对比2026年9月与8月，请用两个查询步骤：第一步按渠道、第二步按历史品类，"
    "分别分析净销售额、净销售额变化额、净销售额变化率和净销售额变化贡献率，"
    "且各自保留独立总计。"
)
REFERENCE = date(2026, 10, 29)
COMPARISON_METRICS = ("net_sales", "net_sales_change", "net_sales_growth", "net_sales_contribution")


def byte_size(value):
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


@pytest.fixture(scope="module")
def scope():
    catalog = load_catalog()
    return TrustedScope(
        principal_id="local-reference",
        label="模拟参考组织",
        org_id="org_reference",
        metric_ids=frozenset(m.id for m in catalog.metrics),
        dimension_ids=frozenset(d.id for d in catalog.dimensions),
    )


@pytest.fixture(scope="module")
def events():
    return build_events(generate_dataset())


def actual_context(
    scope, events, count=2, metrics=COMPARISON_METRICS, comparison=True, completed=None
):
    """Independent Python oracle -> canonical DTO -> production answer/context."""
    catalog = load_catalog()
    steps, results = [], {}
    for index in range(count):
        month = 9 if count == 2 else index + 4
        request = QueryRequest(
            catalog_version=catalog.version,
            metrics=metrics,
            period={
                "kind": "calendar_month",
                "start": f"2026-{month:02}-01",
                "end": f"2026-{month + 1:02}-01",
            },
            comparison={
                "basis": "previous_period",
                "period": {
                    "kind": "calendar_month",
                    "start": f"2026-{month - 1:02}-01",
                    "end": f"2026-{month:02}-01",
                },
            }
            if comparison
            else None,
            group_by=("channel" if index % 2 == 0 else "category",),
        )
        step = TaskStep(
            step_id=f"s{index + 1}",
            tool="query_metrics",
            depends_on=() if index == 0 else (f"s{index}",),
            request=request,
        )
        steps.append(step)
        reference = reference_request(
            events,
            request,
            SimpleNamespace(org_id=scope.org_id, mandatory_filters=scope.mandatory_filters),
        )
        public = public_plan(plan_query(request, scope, catalog), scope, catalog)
        dto = {
            k: public[k]
            for k in (
                "plan_id",
                "catalog_version",
                "catalog_sha256",
                "scope",
                "selection",
                "warnings",
            )
        }
        dto.update(
            totals=reference["totals"],
            rows=reference["rows"],
            row_count=len(reference["rows"]),
            truncated=False,
            execution_source="postgresql_compiled_semantics",
        )
        results[step.step_id] = build_answer(dto, catalog, scope)
    done = tuple(s.step_id for s in steps[:completed])
    state = PlanState(
        query_id="0321f543-6f2a-43b0-8456-2e729f7f9a20",
        scope_sha256=digest(scope),
        catalog_sha256=PUBLISHED_SHA256[catalog.version],
        steps=tuple(steps),
        done=done,
        results={key: results[key] for key in done},
    )
    runner = SimpleNamespace(
        scope=scope,
        catalog=catalog,
        limits=TaskLimits(),
        model_attempts=count + 1,
        tool_attempts=count * 2,
        committed_micro=8795,
    )
    return PlanningRuntime.model_context(runner, state, False)


def decode_context(encoded):
    """Test-only independent inverse: compare every field, not selected examples."""

    def expand(value):
        if isinstance(value, dict):
            if set(value) == {"$context_ref"}:
                return expand(encoded["shared_values"][value["$context_ref"]])
            if set(value) == {"$metric_cells"}:
                table = expand(value["$metric_cells"])
                return {
                    metric: {
                        "value": item,
                        "unit": encoded["metric_units"][metric],
                        "unavailable_reason": reason,
                    }
                    for metric, item, reason in zip(
                        table["columns"], table["values"], table["unavailable_reasons"], strict=True
                    )
                }
            return {key: expand(item) for key, item in value.items()}
        if isinstance(value, list):
            return [expand(item) for item in value]
        return value

    assert encoded["encoding"] == CONTEXT_ENCODING
    return expand(encoded["payload"])


def measure_context(scope, context):
    """Build original and whitespace-only variants without lifting the hard guard."""
    body = planning_body(QUESTION, scope, REFERENCE, {"phase": "review"})
    user = json.loads(body["input"]["messages"][1]["content"])
    user["execution_context"] = context
    user["schema"] = PlanDecision.model_json_schema()
    body["input"]["messages"][1]["content"] = json.dumps(user, ensure_ascii=False)
    legacy = byte_size(body)
    user["schema"] = _without_schema_titles(user["schema"])
    body["input"]["messages"][1]["content"] = json.dumps(
        user, ensure_ascii=False, separators=(",", ":")
    )
    simple = byte_size(body)
    user["execution_context"] = compact_context(context)
    body["input"]["messages"][1]["content"] = json.dumps(
        user, ensure_ascii=False, separators=(",", ":")
    )
    body["input"]["messages"][0]["content"] += CONTEXT_RULES
    return {
        "legacy_body_bytes": legacy,
        "json_schema_only_bytes": simple,
        "new_body_bytes": byte_size(body),
        "context_bytes": byte_size(context),
        "context_parts_bytes": {k: byte_size(v) for k, v in context.items()},
    }


def test_two_business_steps_reproduce_old_limit_and_keep_every_evidence_field(scope, events):
    context = actual_context(scope, events)
    original = deepcopy(context)
    measurements = measure_context(scope, context)
    print("TWO_STEP_BYTES=" + json.dumps(measurements, sort_keys=True))
    assert measurements["legacy_body_bytes"] > MAX_BODY_BYTES
    assert measurements["json_schema_only_bytes"] > MAX_BODY_BYTES
    body = planning_body(QUESTION, scope, REFERENCE, context)
    assert byte_size(body) == measurements["new_body_bytes"] <= MAX_BODY_BYTES
    wire = json.loads(body["input"]["messages"][1]["content"])
    assert decode_context(wire["execution_context"]) == context == original
    assert wire["execution_context"]["payload"]["completed_steps"] == ["s1", "s2"]
    assert wire["execution_context"]["payload"]["pending_steps"] == []
    assert wire["execution_context"]["payload"]["remaining_limits"] == context["remaining_limits"]


@pytest.mark.parametrize(
    "metrics,comparison,fits",
    [
        (("net_sales",), False, True),
        (COMPARISON_METRICS, True, False),
        (tuple(m.id for m in load_catalog().metrics), True, False),
    ],
)
def test_six_real_dto_steps_are_lossless_and_keep_hard_limit(
    scope, events, metrics, comparison, fits
):
    context = actual_context(scope, events, 6, metrics, comparison)
    measurements = measure_context(scope, context)
    print(
        "SIX_STEP_BYTES=" + json.dumps({"metrics": list(metrics), **measurements}, sort_keys=True)
    )
    assert decode_context(compact_context(context)) == context
    assert (measurements["new_body_bytes"] <= MAX_BODY_BYTES) is fits
    if fits:
        assert byte_size(planning_body(QUESTION, scope, REFERENCE, context)) <= MAX_BODY_BYTES
    else:
        with pytest.raises(ModelError) as rejected:
            planning_body(QUESTION, scope, REFERENCE, context)
        assert rejected.value.code == "model_input_limit"


def test_six_approved_steps_keep_pending_dependencies_and_authorized_catalog(scope, events):
    restricted = scope.model_copy(update={"metric_ids": frozenset(COMPARISON_METRICS)})
    context = actual_context(restricted, events, count=6, completed=1)
    body = planning_body(QUESTION, restricted, REFERENCE, context)
    user = json.loads(body["input"]["messages"][1]["content"])
    decoded = decode_context(user["execution_context"])
    assert decoded == context
    assert decoded["completed_steps"] == ["s1"]
    assert decoded["pending_steps"] == ["s2", "s3", "s4", "s5", "s6"]
    assert decoded["approved_steps"][5]["depends_on"] == ["s5"]
    assert {m["id"] for m in user["authorized_catalog"]["metrics"]} == set(COMPARISON_METRICS)


def test_null_reasons_residuals_and_explicit_omissions_round_trip(scope, events):
    context = actual_context(scope, events)
    stats = context["observations"][0]["verified_statistics"]["contribution"]
    assert "rounding_residual" in stats and "rounding_tolerance" in stats
    # Explicitly exercise an already-declared omitted sample without claiming
    # that this public three-channel fixture actually has additional groups.
    context["observations"][0]["rows_omitted"] = 7
    context["observations"][0]["row_count"] += 7
    context["validation_feedback"] = {"code": "plan_redundant_total", "covered_by": "s1"}
    context["observations"][0]["totals"]["net_sales_growth"] = {
        "value": None,
        "unit": "ratio",
        "unavailable_reason": "non_positive_baseline",
    }
    assert decode_context(compact_context(context)) == context


def test_oversize_safe_refusal_and_initial_schema_and_pricing_contracts(scope):
    context = {"phase": "review", "observations": [{"evidence": "界" * 20000}]}
    with pytest.raises(ModelError) as rejected:
        planning_body("明确期间净额", scope, REFERENCE, context)
    assert rejected.value.code == "model_input_limit"
    initial = {"phase": "initial", "approved_steps": [], "observations": []}
    body = planning_body("明确期间净额", scope, REFERENCE, initial)
    user = json.loads(body["input"]["messages"][1]["content"])
    assert user["execution_context"] == initial
    assert user["schema"] == _without_schema_titles(PlanDecision.model_json_schema())
    period = user["schema"]["$defs"]["PeriodSpec"]["properties"]
    assert "排他结束日期" in period["end"]["description"]
    assert "不重复加一天" in period["end"]["description"]
    assert MAX_BODY_BYTES == 24000
    assert PLAN_PROMPT_VERSION == "datapilot-task-plan-v11"
    assert MODEL == "qwen-plus-2025-12-01"
    assert PRICE_VERSION == "beijing-qwen-plus-2025-12-01-2026-10-23"
