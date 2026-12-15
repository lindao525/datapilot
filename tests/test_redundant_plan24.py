"""Semantic totals coverage and bounded planning correction, with free tool/model peers."""

from copy import deepcopy

import pytest
from test_planning import Harness, decision, task

from datapilot.analysis.dynamic import RESERVATION_MICRO
from datapilot.analysis.plans import TaskLimits, TaskStep, authorize_steps
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError


def pair(*, metrics=("net_sales",), deps=()):
    grouped = task(grouped=True)
    grouped["request"]["metrics"] = list(metrics)
    total = task("s2", deps=deps)
    total["request"]["metrics"] = list(metrics)
    return grouped, total


def authorize(scope, *steps, existing=()):
    return authorize_steps(
        tuple(TaskStep.model_validate(step) for step in existing),
        tuple(TaskStep.model_validate(step) for step in steps),
        scope,
        load_catalog(),
        6,
    )


@pytest.mark.parametrize("metrics", [("net_sales",), ("paid_order_count", "paid_aov")])
@pytest.mark.parametrize("deps", [(), ("s1",)])
def test_independent_grouped_totals_reject_redundant_total_without_mutation(
    gateway_scope, metrics, deps
):
    grouped, total = pair(metrics=metrics, deps=deps)
    grouped["request"]["group_by"] = ["category"]
    original = deepcopy((grouped, total))
    with pytest.raises(SemanticError) as caught:
        authorize(gateway_scope, grouped, total)
    assert caught.value.code == "plan_redundant_total"
    assert caught.value.details == {"step_id": "s2", "covered_by": "s1"}
    assert (grouped, total) == original


def test_metric_subset_and_normalized_dimension_labels_are_covered(gateway_scope):
    grouped, total = pair(metrics=("net_sales", "paid_amount"))
    total["request"]["metrics"] = ["净销售额"]
    grouped["request"]["filters"] = [{"dimension": "region", "values": ["华东"]}]
    total["request"]["filters"] = [{"dimension": "region", "values": ["east"]}]
    with pytest.raises(SemanticError) as caught:
        authorize(gateway_scope, grouped, total)
    assert caught.value.code == "plan_redundant_total"


@pytest.mark.parametrize("difference", ["period", "filters", "comparison", "metric", "dependency"])
def test_meaningfully_different_query_or_evidence_dependency_remains_valid(
    gateway_scope, difference
):
    grouped, total = pair()
    extra = []
    if difference == "period":
        total["request"]["period"] = {
            "kind": "calendar_month",
            "start": "2026-08-01",
            "end": "2026-09-01",
        }
    elif difference == "filters":
        total["request"]["filters"] = [{"dimension": "region", "values": ["east"]}]
    elif difference == "comparison":
        total["request"]["comparison"] = {
            "basis": "previous_period",
            "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
        }
    elif difference == "metric":
        total["request"]["metrics"] = ["paid_amount"]
    else:
        extra = [task("s3", metric="paid_amount")]
        total["depends_on"] = ["s3"]
    assert len(authorize(gateway_scope, grouped, total, *extra)) == 2 + len(extra)


def test_later_grouping_and_approved_historical_totals_are_not_rewritten(gateway_scope):
    grouped, total = pair()
    grouped["depends_on"] = ["s2"]
    assert len(authorize(gateway_scope, grouped, total)) == 2
    grouped["depends_on"] = []
    extra = task("s3", metric="paid_amount")
    assert len(authorize(gateway_scope, extra, existing=(grouped, total))) == 3
    assert len(authorize(gateway_scope, grouped, existing=(total,))) == 2


@pytest.mark.parametrize(
    "fault,code",
    [
        ("duplicate", "plan_duplicate_query"),
        ("cycle", "plan_cycle"),
        ("missing", "plan_missing_dependency"),
    ],
)
def test_existing_duplicate_and_invalid_dag_errors_keep_precedence(gateway_scope, fault, code):
    grouped, total = pair()
    if fault == "duplicate":
        grouped["request"]["group_by"] = []
    elif fault == "cycle":
        grouped["depends_on"], total["depends_on"] = ["s2"], ["s1"]
    else:
        total["depends_on"] = ["s9"]
    with pytest.raises(SemanticError) as caught:
        authorize(gateway_scope, grouped, total)
    assert caught.value.code == code


def test_initial_rejection_is_traced_and_corrected_before_any_tool_dispatch(gateway_scope):
    grouped, total = pair()
    harness = Harness(
        gateway_scope, [decision(grouped, total), decision(grouped), decision(outcome="complete")]
    )
    result = harness.run()
    assert result["status"] == "completed", result["error"]
    assert [step["step_id"] for step in result["plan"]] == ["s1"]
    assert len(harness.model.calls) == 3
    assert len(harness.gateways[0].calls) == 2
    feedback = harness.model.calls[1]["context"]["validation_feedback"]
    assert feedback["code"] == "plan_redundant_total" and feedback["covered_by"] == "s1"
    assert set(feedback) == {"code", "step_id", "covered_by", "message", "rejected_steps"}
    assert all(
        set(step) == {"step_id", "tool", "depends_on", "request"}
        for step in feedback["rejected_steps"]
    )
    events = result["evidence"]["planning_events"]
    assert [event["accepted"] for event in events] == [False, True, True]
    assert events[0]["validation_code"] == "plan_redundant_total"
    assert result["evidence"]["revisions"] == 1
    assert result["evidence"]["budget"]["model_attempts"] == 3
    assert result["evidence"]["budget"]["known_receipt_cost_micro_cny"] == 540
    assert len(result["evidence"]["model_calls"]) == 3


def test_review_correction_keeps_completed_steps_receipts_and_never_reexecutes(gateway_scope):
    grouped, total = pair(deps=("s1",))
    harness = Harness(
        gateway_scope, [decision(grouped), decision(total), decision(outcome="complete")]
    )
    result = harness.run()
    assert result["status"] == "completed", result["error"]
    assert result["evidence"]["completed_steps"] == ["s1"]
    context = harness.model.calls[2]["context"]
    assert context["completed_steps"] == ["s1"]
    assert [step["step_id"] for step in context["approved_steps"]] == ["s1"]
    assert context["validation_feedback"]["step_id"] == "s2"
    assert len(result["plan"]) == 1 and len(harness.gateways[0].calls) == 2
    assert len(result["evidence"]["model_calls"]) == 3
    assert result["evidence"]["budget"]["known_receipt_cost_micro_cny"] == 540
    assert result["evidence"]["revisions"] == 1


def test_review_continue_correction_keeps_consumed_budget_for_later_review(gateway_scope):
    grouped, total = pair(deps=("s1",))
    pending = task("s3", metric="paid_amount", deps=("s1",))
    harness = Harness(
        gateway_scope,
        [
            decision(grouped, pending),
            decision(total),
            decision(outcome="continue"),
            decision(total),
        ],
        limits=TaskLimits(max_replans=1),
    )
    result = harness.run()
    assert result["status"] == "failed" and result["error"]["code"] == "plan_revision_limit"
    assert result["evidence"]["revisions"] == 1
    assert result["evidence"]["completed_steps"] == ["s1", "s3"]
    assert len(harness.model.calls) == 4 and len(harness.gateways[0].calls) == 4


@pytest.mark.parametrize(
    "limits,responses,code,calls",
    [
        ({"max_replans": 0}, 1, "plan_revision_limit", 1),
        ({"max_replans": 2}, 3, "plan_revision_limit", 3),
        ({"max_model_calls": 1}, 1, "task_model_limit", 1),
        ({"max_cost_micro_cny": RESERVATION_MICRO}, 1, "task_cost_limit", 1),
    ],
)
def test_correction_cannot_escape_existing_replan_model_or_cost_budget(
    gateway_scope, limits, responses, code, calls
):
    grouped, total = pair()
    harness = Harness(
        gateway_scope, [decision(grouped, total)] * responses, limits=TaskLimits(**limits)
    )
    result = harness.run()
    assert result["status"] == "failed" and result["error"]["code"] == code
    assert len(harness.model.calls) == calls and not harness.gateways
    assert result["answer"] is None and result["plan"] == []
    assert len(result["evidence"]["model_calls"]) == calls
    assert result["evidence"]["budget"]["known_receipt_cost_micro_cny"] == calls * 180
    assert all(not event["accepted"] for event in result["evidence"]["planning_events"])
