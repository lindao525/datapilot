"""Untrusted task proposals become an append-only, authorized dependency graph."""

import json
from typing import Annotated, Literal

from pydantic import ConfigDict, Field, model_validator

from datapilot.analysis.models import QueryInput
from datapilot.analysis.state import GraphState, RunStatus
from datapilot.analysis.statistics import prepare_request, review_summary
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Contract, QueryRequest

StepID = Annotated[str, Field(pattern=r"^s[1-9][0-9]?$")]


class TaskLimits(Contract):
    max_steps: int = Field(default=6, ge=1, le=6, strict=True)
    max_replans: int = Field(default=2, ge=0, le=2, strict=True)
    max_model_calls: int = Field(default=8, ge=1, le=8, strict=True)
    max_tool_calls: int = Field(default=12, ge=1, le=12, strict=True)
    max_cost_micro_cny: int = Field(default=500_000, ge=1, le=500_000, strict=True)
    admission_seconds: int = Field(default=240, ge=1, le=240, strict=True)


class TaskInput(QueryInput):
    # Multi-step execution uses canonical metrics; single-turn SQL remains available.
    mode: Literal["intent"] = "intent"
    limits: TaskLimits = Field(default_factory=TaskLimits)


class TaskStep(Contract):
    step_id: StepID
    tool: Literal["query_metrics"]
    depends_on: tuple[StepID, ...] = Field(max_length=5)
    request: QueryRequest


class PlanDecision(Contract):
    outcome: Literal["plan", "continue", "complete", "clarify", "unsupported"]
    steps: tuple[TaskStep, ...] = Field(max_length=6)
    clarification: str | None = Field(max_length=600)

    @model_validator(mode="after")
    def selected_branch(self):
        if self.outcome == "plan":
            valid = bool(self.steps) and self.clarification is None
        elif self.outcome in {"continue", "complete"}:
            valid = not self.steps and self.clarification is None
        else:
            valid = not self.steps and bool(self.clarification and self.clarification.strip())
        if not valid:
            raise ValueError("decision fields must match their branch")
        return self


DynamicNode = Literal[
    "plan_initial",
    "tools",
    "select",
    "execute",
    "review",
    "compose",
    "completed",
    "clarification",
    "unsupported",
    "failed",
]


class PlanState(Contract):
    model_config = ConfigDict(
        frozen=True, extra="forbid", hide_input_in_errors=True, revalidate_instances="always"
    )
    query_id: str
    scope_sha256: str
    catalog_sha256: str
    status: RunStatus = "running"
    steps: tuple[TaskStep, ...] = Field(default=(), max_length=6)
    done: tuple[StepID, ...] = Field(default=(), max_length=6)
    active: StepID | None = None
    results: dict[str, dict] = Field(default_factory=dict)
    revisions: int = Field(default=0, ge=0, le=2, strict=True)
    decision: Literal["continue", "complete"] = "continue"
    planning_events: tuple[dict, ...] = Field(default=(), max_length=8)
    visited: tuple[DynamicNode, ...] = Field(default=(), max_length=64)
    answer: dict | None = None
    clarification: str | None = None
    error: dict | None = None
    data_batch: dict | None = None

    @model_validator(mode="after")
    def invariant(self):
        GraphState(
            query_id=self.query_id,
            mode="intent",
            scope_sha256=self.scope_sha256,
            catalog_sha256=self.catalog_sha256,
        )
        ids = [step.step_id for step in self.steps]
        if (
            len(ids) != len(set(ids))
            or len(self.done) != len(set(self.done))
            or set(self.done) != self.results.keys()
            or not set(self.done) <= set(ids)
            or (self.active is not None and (self.active not in ids or self.active in self.done))
        ):
            raise ValueError("execution ledger does not match the task graph")
        encoded = json.dumps(self.model_dump(mode="json"), allow_nan=False, ensure_ascii=False)
        if len(encoded.encode("utf-8")) > 1024 * 1024:
            raise ValueError("plan state exceeds one MiB")
        return self


def reject(code, message):
    raise SemanticError(code, message)


def authorize_steps(existing, additions, scope, catalog, maximum):
    """Canonicalize before duplicate detection, then validate the complete DAG."""
    all_steps = [
        TaskStep.model_validate(step.model_dump(mode="json")) for step in (*existing, *additions)
    ]
    if len(all_steps) > maximum:
        reject("plan_step_limit", "计划超过整项分析的步骤上限")
    normalized, ids, fingerprints = [], set(), set()
    for step in all_steps:
        if step.step_id in ids:
            reject("plan_duplicate_id", "计划步骤编号重复，不允许改写已有步骤")
        ids.add(step.step_id)
        request = prepare_request(step.request, scope, catalog)
        signature = request.model_dump(mode="json")
        signature["metrics"] = sorted(signature["metrics"])
        signature["group_by"] = sorted(signature["group_by"])
        signature["period"].pop("kind")
        if signature["comparison"]:
            signature["comparison"].pop("basis")
            signature["comparison"]["period"].pop("kind")
        fingerprint = digest(signature)
        if fingerprint in fingerprints:
            reject("plan_duplicate_query", "计划包含重复的规范查询，已停止循环式重规划")
        fingerprints.add(fingerprint)
        if len(step.depends_on) != len(set(step.depends_on)):
            reject("plan_duplicate_dependency", "步骤依赖不能重复")
        normalized.append(TaskStep(**(step.model_dump() | {"request": request})))
    for step in normalized:
        if set(step.depends_on) - ids:
            reject("plan_missing_dependency", "计划引用了不存在的步骤")
        if step.step_id in step.depends_on:
            reject("plan_cycle", "步骤不能依赖自身")
    remaining, visited = {s.step_id: set(s.depends_on) for s in normalized}, set()
    while remaining:
        ready = {identifier for identifier, deps in remaining.items() if deps <= visited}
        if not ready:
            reject("plan_cycle", "计划存在循环依赖，不能执行")
        visited.update(ready)
        remaining = {
            identifier: deps for identifier, deps in remaining.items() if identifier not in ready
        }
    ancestors = {}

    def prerequisites(identifier):
        if identifier not in ancestors:
            direct = set(next(s.depends_on for s in normalized if s.step_id == identifier))
            ancestors[identifier] = direct | set().union(*(prerequisites(s) for s in direct))
        return ancestors[identifier]

    def total_signature(request):
        value = request.model_dump(mode="json")
        value.pop("metrics")
        value.pop("group_by")
        return value

    existing_ids = {step.step_id for step in existing}
    for total in normalized:
        if total.request.group_by or total.step_id in existing_ids:
            continue
        for grouped in normalized:
            if (
                grouped.request.group_by
                and set(total.request.metrics) <= set(grouped.request.metrics)
                and total_signature(total.request) == total_signature(grouped.request)
                and total.step_id not in prerequisites(grouped.step_id)
                and prerequisites(total.step_id) - {grouped.step_id}
                == prerequisites(grouped.step_id)
            ):
                raise SemanticError(
                    "plan_redundant_total",
                    "无分组步骤的指标已由同口径分组步骤的独立总计覆盖，请修正规划",
                    details={"step_id": total.step_id, "covered_by": grouped.step_id},
                )
    return tuple(normalized)


def ready_step(steps, done):
    ready = [
        step for step in steps if step.step_id not in done and set(step.depends_on) <= set(done)
    ]
    if not ready:
        reject("plan_no_ready_step", "计划没有可执行步骤，不允许空转")
    return min(ready, key=lambda step: int(step.step_id[1:]))


def apply_decision(state, decision, scope, catalog, limits, *, initial=False):
    # Revalidate even model_construct/model_copy instances supplied by an internal adapter.
    decision = PlanDecision.model_validate(decision.model_dump(mode="json"))
    if decision.outcome in {"clarify", "unsupported"}:
        return {
            "status": "clarification_required" if decision.outcome == "clarify" else "unsupported",
            "clarification": decision.clarification,
        }
    if initial and decision.outcome != "plan":
        reject("plan_initial_invalid", "初始规划必须提出至少一个可执行步骤")
    pending = set(s.step_id for s in state.steps) - set(state.done)
    if decision.outcome == "complete":
        if pending or not state.done:
            reject("plan_premature_completion", "尚有未完成步骤，不能结束分析")
        return {"decision": "complete"}
    if decision.outcome == "continue":
        if not pending:
            reject("plan_no_progress", "没有待执行步骤，不能通过继续决策空转")
        return {"decision": "continue"}
    if not initial and state.revisions >= limits.max_replans:
        reject("plan_revision_limit", "已达到受控重规划次数上限")
    steps = authorize_steps(state.steps, decision.steps, scope, catalog, limits.max_steps)
    if not initial:
        evidence_bound = set(state.done)
        remaining = list(decision.steps)
        while remaining:
            bound = [step for step in remaining if set(step.depends_on) & evidence_bound]
            if not bound:
                reject("plan_evidence_required", "每个新增步骤都必须依赖已完成证据或其后续步骤")
            evidence_bound.update(step.step_id for step in bound)
            remaining = [step for step in remaining if step not in bound]
    return {
        "steps": steps,
        "decision": "continue",
        "revisions": state.revisions + int(not initial),
    }


def observations(state):
    """Only bounded, authorized aggregates; never executable text or credentials."""
    result = []
    for identifier in state.done:
        answer = state.results[identifier]
        table = answer["table"]
        # Include negative groups first, retaining the original facts and units.
        ordered = sorted(
            table["rows"],
            key=lambda row: (
                not any(
                    isinstance(item["value"], int) and item["value"] < 0
                    for item in row["values"].values()
                )
            ),
        )
        result.append(
            {
                "verified_statistics": review_summary(answer),
                "step_id": identifier,
                "period": answer["period"],
                "comparison": answer["comparison"],
                "totals": {
                    key: {k: value[k] for k in ("value", "unit", "unavailable_reason")}
                    for key, value in answer["totals"].items()
                },
                "row_count": table["row_count"],
                "rows_sample": [
                    {
                        "dimensions": row["dimensions"],
                        "values": {
                            key: {k: value[k] for k in ("value", "unit", "unavailable_reason")}
                            for key, value in row["values"].items()
                        },
                    }
                    for row in ordered[:3]
                ],
                "rows_omitted": max(0, table["row_count"] - 3),
            }
        )
    return result
