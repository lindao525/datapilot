"""Real compiled planning graphs, with deterministic models and metric tool peers."""

import asyncio
import json
from copy import deepcopy
from datetime import date
from threading import Event, Timer
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from pydantic import ValidationError
from test_analysis_service import MemoryJournal, ScriptedGateway, ScriptedModel, selection

from datapilot.analysis.dynamic import PlanningService, planning_topology
from datapilot.analysis.plans import (
    PlanDecision,
    PlanState,
    TaskInput,
    TaskLimits,
    TaskStep,
    apply_decision,
    authorize_steps,
    observations,
    ready_step,
)
from datapilot.model.errors import ModelError
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter

DATE = date(2026, 10, 23)


def task(identifier="s1", *, grouped=False, metric="net_sales", deps=(), **changes):
    return {
        "step_id": identifier,
        "tool": "query_metrics",
        "depends_on": list(deps),
        "request": selection(metric, grouped=grouped),
    } | changes


def decision(*steps, outcome="plan", clarification=None):
    return {"outcome": outcome, "steps": list(steps), "clarification": clarification}


def state_for(scope):
    catalog = load_catalog()
    return PlanState(
        query_id=str(uuid4()),
        scope_sha256=digest(scope),
        catalog_sha256=PUBLISHED_SHA256[catalog.version],
    )


class PlanModel(ScriptedModel):
    def plan(self, question, scope, reference_date, *, context):
        return self.propose(question, scope, reference_date, "planning", context=context)


class Harness:
    def __init__(
        self,
        scope,
        responses=None,
        *,
        limits=None,
        overrides=None,
        journal=None,
        cleanup=True,
        clock=None,
    ):
        self.scope = scope
        self.model = PlanModel(responses or [decision(task()), decision(outcome="complete")])
        self.journal, self.gateways = journal or MemoryJournal(), []
        self.body = TaskInput(
            question="查询2026年9月净销售额并依据结果补充拆分。",
            reference_date=DATE,
            limits=limits or TaskLimits(),
        )

        def gateway_factory(settings, scope, engine):
            gateway = ScriptedGateway(scope, overrides=overrides)
            gateway.cleanup_ok = cleanup
            self.gateways.append(gateway)
            return gateway

        kwargs = {"clock": clock} if clock is not None else {}
        self.service = PlanningService(
            SimpleNamespace(model_enabled=True),
            object(),
            journal=self.journal,
            model_factory=lambda *_: self.model,
            gateway_factory=gateway_factory,
            **kwargs,
        )

    def run(self):
        return anyio.run(self.service.run, self.body, self.scope)


@pytest.mark.parametrize(
    "key,value",
    [
        ("max_steps", 7),
        ("max_steps", True),
        ("max_replans", 3),
        ("max_model_calls", 9),
        ("max_tool_calls", 13),
        ("admission_seconds", 241),
        ("max_cost_micro_cny", 500001),
        ("max_cost_micro_cny", 0),
    ],
)
def test_request_cannot_raise_hard_limits(key, value):
    with pytest.raises(ValidationError):
        TaskLimits(**{key: value})


@pytest.mark.parametrize(
    "payload",
    [
        task(tool="query_sql"),
        task(step_id="shell"),
        task(org_id="forged"),
        task(request=selection() | {"sql": "hidden"}),
    ],
)
def test_step_rejects_tool_identity_and_executable_payload(payload):
    with pytest.raises(ValidationError):
        TaskStep.model_validate(payload)


@pytest.mark.parametrize(
    "steps,code",
    [
        ([task(), task()], "plan_duplicate_id"),
        ([task(), task("s2")], "plan_duplicate_query"),
        ([task(deps=("s2",))], "plan_missing_dependency"),
        ([task(deps=("s1",))], "plan_cycle"),
        ([task(deps=("s2",)), task("s2", grouped=True, deps=("s1",))], "plan_cycle"),
        ([task(), task("s2", grouped=True, deps=("s1", "s1"))], "plan_duplicate_dependency"),
    ],
)
def test_invalid_dependency_graphs_never_become_executable(gateway_scope, steps, code):
    with pytest.raises(SemanticError) as error:
        authorize_steps(
            (), tuple(TaskStep.model_validate(s) for s in steps), gateway_scope, load_catalog(), 6
        )
    assert error.value.code == code


def test_canonical_aliases_cannot_evade_duplicate_detection(gateway_scope):
    first, second = task(), task("s2", metric="净销售额")
    with pytest.raises(SemanticError, match="重复"):
        authorize_steps(
            (),
            tuple(TaskStep.model_validate(s) for s in (first, second)),
            gateway_scope,
            load_catalog(),
            6,
        )


def test_metric_order_cannot_disguise_a_duplicate_query(gateway_scope):
    first = task(request=selection() | {"metrics": ["net_sales", "paid_amount"]})
    second = task("s2", request=selection() | {"metrics": ["paid_amount", "net_sales"]})
    with pytest.raises(SemanticError) as error:
        authorize_steps(
            (),
            tuple(TaskStep.model_validate(s) for s in (first, second)),
            gateway_scope,
            load_catalog(),
            6,
        )
    assert error.value.code == "plan_duplicate_query"


def test_missing_metric_and_scope_filters_rejected_before_dispatch(gateway_scope):
    partial = gateway_scope.model_copy(
        update={
            "metric_ids": frozenset({"net_sales"}),
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    for invalid in [
        task(metric="paid_amount"),
        task(request=selection() | {"filters": [{"dimension": "region", "values": ["west"]}]}),
    ]:
        with pytest.raises(SemanticError):
            authorize_steps((), (TaskStep.model_validate(invalid),), partial, load_catalog(), 6)


def test_selector_is_topological_and_deterministic(gateway_scope):
    steps = authorize_steps(
        (),
        tuple(
            TaskStep.model_validate(s)
            for s in [
                task("s2", grouped=True, deps=("s1",)),
                task(),
                task("s3", metric="paid_amount"),
            ]
        ),
        gateway_scope,
        load_catalog(),
        6,
    )
    assert ready_step(steps, ()).step_id == "s1"
    assert ready_step(steps, ("s1",)).step_id == "s2"
    with pytest.raises(SemanticError):
        ready_step(steps, ("s1", "s2", "s3"))


@pytest.mark.parametrize(
    "payload",
    [
        decision(),
        decision(task(), outcome="complete"),
        decision(outcome="clarify"),
        decision(task(), clarification="extra"),
    ],
)
def test_decision_branches_are_strict(payload):
    with pytest.raises(ValidationError):
        PlanDecision.model_validate(payload)


def test_initial_and_no_progress_decisions_are_rejected(gateway_scope):
    state = state_for(gateway_scope)
    for outcome, code, initial in [
        ("complete", "plan_initial_invalid", True),
        ("continue", "plan_no_progress", False),
        ("complete", "plan_premature_completion", False),
    ]:
        with pytest.raises(SemanticError) as error:
            apply_decision(
                state,
                PlanDecision.model_validate(decision(outcome=outcome)),
                gateway_scope,
                load_catalog(),
                TaskLimits(),
                initial=initial,
            )
        assert error.value.code == code


def test_real_graph_replans_from_completed_aggregate_evidence(gateway_scope):
    harness = Harness(
        gateway_scope,
        [
            decision(task()),
            decision(task("s2", grouped=True, deps=("s1",))),
            decision(outcome="complete"),
        ],
    )
    result = harness.run()
    assert result["status"] == "completed", result["error"]
    evidence = result["evidence"]
    assert evidence["completed_steps"] == ["s1", "s2"] and evidence["revisions"] == 1
    assert evidence["workflow"]["visited_nodes"] == [
        "plan_initial",
        "tools",
        "select",
        "execute",
        "review",
        "select",
        "execute",
        "review",
        "compose",
        "completed",
    ]
    assert evidence["budget"]["model_attempts"] == 3 and evidence["budget"]["tool_attempts"] == 4
    assert evidence["budget"]["known_receipt_cost_micro_cny"] == 540
    assert result["answer"]["sections"][1]["answer"]["totals"]["net_sales"]["value"] == 25000
    review = harness.model.calls[1]["context"]
    assert review["phase"] == "review" and review["completed_steps"] == ["s1"]
    assert review["observations"][0]["totals"]["net_sales"]["value"] == 25000
    assert evidence["planning_events"][1]["observed_steps"] == ["s1"]
    assert harness.journal.finished == [result]
    assert (
        len(harness.gateways) == 1
        and harness.gateways[0].entered == harness.gateways[0].exited == 1
    )
    # Neither a raw question nor executable SQL is persisted.
    text = json.dumps(result, ensure_ascii=False)
    assert harness.body.question not in text and '"sql"' not in text


def test_initial_dependency_plan_continues_without_rewriting_steps(gateway_scope):
    harness = Harness(
        gateway_scope,
        [
            decision(task("s2", grouped=True, deps=("s1",)), task()),
            decision(outcome="continue"),
            decision(outcome="complete"),
        ],
    )
    result = harness.run()
    assert result["status"] == "completed" and result["evidence"]["revisions"] == 0
    assert result["evidence"]["completed_steps"] == ["s1", "s2"]


def test_six_approved_steps_fit_the_global_call_limits(gateway_scope):
    steps = []
    for index, month in enumerate(range(4, 10), 1):
        request = selection(grouped=False)
        request["period"] = {
            "kind": "calendar_month",
            "start": f"2026-{month:02d}-01",
            "end": f"2026-{month + 1:02d}-01",
        }
        steps.append(
            task(f"s{index}", request=request, deps=() if index == 1 else (f"s{index - 1}",))
        )
    harness = Harness(
        gateway_scope,
        [
            decision(*steps),
            *[decision(outcome="continue") for _ in range(5)],
            decision(outcome="complete"),
        ],
    )
    result = harness.run()
    assert result["status"] == "completed", result["error"]
    assert result["evidence"]["budget"]["model_attempts"] == 7
    assert result["evidence"]["budget"]["tool_attempts"] == 12
    assert len(result["answer"]["sections"]) == 6


def test_every_new_step_must_be_linked_to_observed_evidence(gateway_scope):
    harness = Harness(
        gateway_scope,
        [
            decision(task()),
            decision(task("s2", grouped=True, deps=("s1",)), task("s3", metric="paid_amount")),
        ],
    )
    result = harness.run()
    assert result["error"]["code"] == "plan_evidence_required"
    assert result["evidence"]["planning_events"][-1]["accepted"] is False
    assert result["evidence"]["completed_steps"] == ["s1"]


@pytest.mark.parametrize(
    "outcome,status", [("clarify", "clarification_required"), ("unsupported", "unsupported")]
)
def test_nonready_initial_never_opens_mcp(gateway_scope, outcome, status):
    harness = Harness(gateway_scope, [decision(outcome=outcome, clarification="请明确口径。")])
    result = harness.run()
    assert result["status"] == status and not harness.gateways and result["answer"] is None


@pytest.mark.parametrize(
    "responses,limits,code,models,tools",
    [
        ([decision(task()), decision(task("s2"))], {}, "plan_duplicate_query", 2, 2),
        ([decision(task()), decision(outcome="continue")], {}, "plan_no_progress", 2, 2),
        (
            [
                decision(task(), task("s2", grouped=True, metric="paid_amount")),
                decision(outcome="complete"),
            ],
            {},
            "plan_premature_completion",
            2,
            2,
        ),
        (
            [decision(task()), decision(task("s2", grouped=True, deps=("s1",)))],
            {"max_replans": 0},
            "plan_revision_limit",
            2,
            2,
        ),
        (
            [decision(task()), decision(task("s2", grouped=True, deps=("s1",)))],
            {"max_steps": 1},
            "plan_step_limit",
            2,
            2,
        ),
        ([decision(task())], {"max_model_calls": 1}, "task_model_limit", 1, 2),
        ([decision(task())], {"max_tool_calls": 1}, "task_tool_limit", 1, 1),
        ([decision(task())], {"max_cost_micro_cny": 1}, "task_cost_limit", 0, 0),
    ],
)
def test_failures_stop_without_answers_or_implicit_retries(
    gateway_scope, responses, limits, code, models, tools
):
    harness = Harness(gateway_scope, responses, limits=TaskLimits(**limits))
    result = harness.run()
    assert result["status"] == "failed" and result["error"]["code"] == code, result
    assert result["answer"] is None
    assert len(harness.model.calls) == models
    assert sum(len(g.calls) for g in harness.gateways) == tools
    assert len(harness.journal.finished) == 1


def test_permission_error_is_not_a_replanning_opportunity(gateway_scope):
    harness = Harness(
        gateway_scope, overrides={"query_metrics": SemanticError("scope_conflict", "denied")}
    )
    result = harness.run()
    assert result["error"]["code"] == "scope_conflict" and len(harness.model.calls) == 1
    assert harness.gateways[0].exited == 1


def test_cleanup_failure_withholds_completed_answer(gateway_scope):
    result = Harness(gateway_scope, cleanup=False).run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "query_cleanup_failed"


def test_batch_changes_between_steps_stop_execution(gateway_scope):
    class ChangingJournal(MemoryJournal):
        count = 0

        def data_batch(self):
            self.count += 1
            return super().data_batch() | {
                "manifest_sha256": ("b" if self.count == 1 else "c") * 64
            }

    result = Harness(gateway_scope, journal=ChangingJournal()).run()
    assert result["error"]["code"] == "task_data_changed" and result["answer"] is None


def test_admission_deadline_stops_new_effects(gateway_scope):
    ticks = iter([0, 241])
    harness = Harness(gateway_scope, clock=lambda: next(ticks))
    result = harness.run()
    assert result["error"]["code"] == "task_time_limit"
    assert not harness.model.calls and not harness.gateways


def test_known_failed_model_id_survives_without_next_call(gateway_scope):
    identifier = str(uuid4())
    failure = ModelError(
        "model_invalid_plan",
        "invalid",
        details={"model_call_id": identifier, "execution_uncertain": False},
    )
    harness = Harness(gateway_scope, [failure])
    result = harness.run()
    assert result["status"] == "failed" and result["evidence"]["model_call_refs"] == [identifier]
    assert result["evidence"]["budget"]["charged_or_reserved_micro_cny"] > 0
    assert not harness.gateways


def test_cancel_waits_for_started_model_and_retains_settled_receipt(gateway_scope):
    harness = Harness(gateway_scope)
    entered, release, settled = Event(), Event(), Event()
    original = harness.model.plan

    def blocked(*args, **kwargs):
        entered.set()
        assert release.wait(3)
        response = original(*args, **kwargs)
        settled.set()
        return response

    harness.model.plan = blocked

    async def run():
        async with anyio.create_task_group() as group:
            group.start_soon(harness.service.run, harness.body, gateway_scope)
            with anyio.fail_after(3):
                while not entered.is_set():
                    await anyio.sleep(0.001)
            timer = Timer(0.05, release.set)
            timer.start()
            group.cancel_scope.cancel()
        assert settled.is_set()

    anyio.run(run)
    result = harness.journal.finished[0]
    assert result["status"] == "cancelled" and result["answer"] is None
    assert len(result["evidence"]["model_calls"]) == 1
    assert not harness.gateways


def test_cancel_in_tool_does_not_replan_or_replay(gateway_scope):
    entered = anyio.Event()

    async def cancelled(*_):
        entered.set()
        await anyio.sleep_forever()

    harness = Harness(gateway_scope, overrides={"query_metrics": cancelled})

    async def run():
        async with anyio.create_task_group() as group:
            group.start_soon(harness.service.run, harness.body, gateway_scope)
            await entered.wait()
            group.cancel_scope.cancel()

    anyio.run(run)
    assert harness.journal.finished[0]["status"] == "cancelled"
    assert len(harness.model.calls) == 1 and harness.gateways[0].exited == 1


def test_native_child_cancellation_cannot_be_reported_as_success(gateway_scope):
    async def cancelled(*_):
        raise asyncio.CancelledError

    harness = Harness(gateway_scope, overrides={"query_metrics": cancelled})
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert len(harness.model.calls) == 1 and harness.gateways[0].exited == 1


def test_finish_failure_never_delivers_answer(gateway_scope):
    with pytest.raises(SemanticError) as error:
        Harness(gateway_scope, journal=MemoryJournal(fail="finish")).run()
    assert error.value.code == "query_journal_unavailable"


def test_concurrent_invocations_do_not_share_plans(gateway_scope):
    first, second = Harness(gateway_scope), Harness(gateway_scope)

    async def run():
        results = await asyncio.gather(
            first.service.run(first.body, gateway_scope),
            second.service.run(second.body, gateway_scope),
        )
        assert all(result["status"] == "completed" for result in results)
        assert results[0]["query_id"] != results[1]["query_id"]
        assert (
            results[0]["evidence"]["model_call_refs"] != results[1]["evidence"]["model_call_refs"]
        )

    anyio.run(run)


def test_compiled_topology_contains_real_review_loop():
    topology = planning_topology()
    assert topology["checkpointed"] is False and topology["automatic_retry"] is False
    assert len(topology["parent_node_names"]) == 6 and len(topology["child_node_names"]) == 4
    assert (
        "review -.-> select" in topology["child_mermaid"]
        or "review -." in topology["child_mermaid"]
    )


def test_observations_exclude_question_and_limit_sample(gateway_scope):
    harness = Harness(gateway_scope)
    result = harness.run()
    answer = deepcopy(result["answer"]["sections"][0]["answer"])
    answer["table"]["row_count"] = 9
    answer["table"]["rows"] = [
        {"dimensions": {"channel": str(index)}, "values": answer["totals"]} for index in range(9)
    ]
    state = state_for(gateway_scope).model_copy(
        update={
            "steps": (TaskStep.model_validate(task()),),
            "done": ("s1",),
            "results": {"s1": answer},
        }
    )
    summary = observations(state)[0]
    assert len(summary["rows_sample"]) == 3 and summary["rows_omitted"] == 6
    assert "question" not in json.dumps(summary) and "display" not in json.dumps(summary)
