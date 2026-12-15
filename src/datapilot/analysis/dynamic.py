"""A bounded plan/execute/review loop; resources and financial settlement stay owned."""

import asyncio
from contextlib import AsyncExitStack
from copy import deepcopy
from functools import lru_cache, partial
from time import monotonic

import anyio
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime

from datapilot.analysis.answer import build_answer
from datapilot.analysis.graph import observe_node_result
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import (
    PlanDecision,
    PlanState,
    TaskInput,
    apply_decision,
    observations,
    ready_step,
)
from datapilot.analysis.runtime import RECEIPT_FIELDS, QueryRuntime
from datapilot.analysis.service import invoke_graph
from datapilot.analysis.state import ExecutionContext
from datapilot.analysis.statistics import analyze_steps, review_steps_summary
from datapilot.analysis.tracing import isolated_tracing
from datapilot.mcp_client.factory import create_gateway
from datapilot.model.contracts import INPUT_RESERVATION, MAX_OUTPUT_TOKENS, cost_micro
from datapilot.model.provider import ModelService
from datapilot.observability import current_recorder, current_span, get_recorder
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.planner import plan_query, public_plan

VERSION = "datapilot-plan-graph-1.1.0"
RESERVATION_MICRO = cost_micro(INPUT_RESERVATION, MAX_OUTPUT_TOKENS)
PARENT = ("plan_initial", "tools", "completed", "clarification", "unsupported", "failed")
CHILD = ("select", "execute", "review", "compose")


class PlanningRuntime(QueryRuntime):
    TOOL_CALL_LIMIT = 12

    def __init__(self, *args, clock=monotonic):
        super().__init__(*args)
        self.clock, self.started = clock, clock()
        self.committed_micro = 0
        self.limits = self.body.limits

    def _check_binding(self, state):
        if (
            state.query_id != self.identifier
            or state.scope_sha256 != digest(self.scope)
            or state.catalog_sha256 != self.catalog_sha256
        ):
            raise SemanticError("graph_context_mismatch", "计划状态与可信上下文不一致")

    def _update(self, state, **patch):
        updated = PlanState.model_validate(state.model_dump(mode="python") | patch)
        self._check_binding(updated)
        self.latest = updated
        return updated

    def admit(self):
        if self.clock() - self.started >= self.limits.admission_seconds:
            raise SemanticError("task_time_limit", "分析准入时长预算已耗尽，停止新调用")

    def failure(self, state, exc):
        code = exc.code if isinstance(exc, SemanticError) else "analysis_failed"
        return self._update(
            state,
            status="failed",
            answer=None,
            clarification=None,
            active=None,
            error={
                "code": code,
                "message": "多步分析未完成，未交付业务结论",
                "stage": self.stage,
                "execution_uncertain": (
                    bool(exc.details.get("execution_uncertain"))
                    if isinstance(exc, SemanticError)
                    else self.stage == "query_metrics"
                ),
            },
        )

    def cancel(self):
        return self._update(
            self.latest,
            status="cancelled",
            answer=None,
            clarification=None,
            active=None,
            error={
                "code": "analysis_cancelled",
                "message": "多步分析已取消",
                "stage": self.stage,
                "execution_uncertain": self.model_state_uncertain
                if self.stage == "model_intent"
                else self.stage == "query_metrics",
            },
        )

    async def _call(self, tool, arguments):
        self.admit()
        if self.tool_attempts >= self.limits.max_tool_calls:
            raise SemanticError("task_tool_limit", "整项分析的业务工具调用预算已耗尽")
        return await super()._call(tool, arguments)

    def model_context(self, state, initial):
        return {
            "phase": "initial" if initial else "review",
            "approved_steps": [step.model_dump(mode="json") for step in state.steps],
            "completed_steps": list(state.done),
            "pending_steps": [
                step.step_id for step in state.steps if step.step_id not in state.done
            ],
            "observations": observations(state),
            "verified_analysis": review_steps_summary(
                analyze_steps(
                    tuple(step for step in state.steps if step.step_id in state.done),
                    state.results,
                    self.scope,
                    self.catalog,
                )
            ),
            "remaining_limits": {
                "steps": self.limits.max_steps - len(state.steps),
                "replans": self.limits.max_replans - state.revisions,
                "model_calls_after_this": self.limits.max_model_calls - self.model_attempts,
                "tool_calls": self.limits.max_tool_calls - self.tool_attempts,
                "cost_micro_cny_after_reservation": self.limits.max_cost_micro_cny
                - self.committed_micro,
            },
        }

    def rejected_proposal(self, state, decision, event, error):
        """Only a proven redundant total can request a budgeted model correction."""
        rejected = event | {"accepted": False}
        if isinstance(error, SemanticError):
            rejected["validation_code"] = error.code
        state = self._update(state, planning_events=(*state.planning_events, rejected))
        if not isinstance(error, SemanticError) or error.code != "plan_redundant_total":
            raise error
        if state.revisions >= self.limits.max_replans:
            raise SemanticError("plan_revision_limit", "规划纠正次数已达到现有重规划上限")
        state = self._update(state, revisions=state.revisions + 1)
        return state, {
            "code": error.code,
            "step_id": error.details["step_id"],
            "covered_by": error.details["covered_by"],
            "message": "分组查询已有独立总体总计，请修正被拒提案；不得重写或重执行已批准步骤。",
            "rejected_steps": [step.model_dump(mode="json") for step in decision.steps],
        }

    async def propose(self, state, *, initial, validation_feedback=None):
        await self._authorize()
        self.admit()
        if self.model_attempts >= self.limits.max_model_calls:
            raise SemanticError("task_model_limit", "整项分析的模型调用预算已耗尽")
        if self.committed_micro + RESERVATION_MICRO > self.limits.max_cost_micro_cny:
            raise SemanticError("task_cost_limit", "整项分析的费用预算不足以预留下一次请求")
        self.model_attempts += 1
        self.committed_micro += RESERVATION_MICRO
        context = self.model_context(state, initial)
        if validation_feedback is not None:
            context["validation_feedback"] = validation_feedback
        if self.model is None:
            self.model = self.model_factory(self.settings, self.engine)
        self.model_state_uncertain = True
        worker = asyncio.create_task(
            anyio.to_thread.run_sync(
                partial(
                    self.model.plan,
                    self.body.question,
                    self.scope,
                    self.body.reference_date,
                    context=context,
                )
            ),
            name="datapilot-plan-settlement",
        )
        cancellation, failure, response = None, None, None
        try:
            response = await asyncio.shield(worker)
        except asyncio.CancelledError as exc:
            cancellation = exc
            with anyio.CancelScope(shield=True):
                while not worker.done():
                    try:
                        await asyncio.shield(worker)
                    except asyncio.CancelledError:
                        continue
                    except BaseException:
                        break
            try:
                response = worker.result()
            except BaseException as exc:
                failure = exc
        except BaseException as exc:
            failure = exc
        if failure is not None:
            if isinstance(failure, SemanticError):
                self.model_state_uncertain = bool(failure.details.get("execution_uncertain"))
                identifier = failure.details.get("model_call_id")
                if identifier:
                    self._remember_model_call(identifier)
                    with anyio.CancelScope(shield=True):
                        await self._event(failure.code, model_call_id=identifier)
            raise cancellation or failure
        receipt = response["receipt"]
        self.model_state_uncertain = False
        self._remember_model_call(receipt["model_call_id"])
        charged = receipt["cost_micro_cny"]
        if type(charged) is not int or charged < 0:
            raise SemanticError("model_invalid_response", "模型费用回执无效")
        self.model_calls.append({key: receipt[key] for key in RECEIPT_FIELDS})
        self.committed_micro += charged - RESERVATION_MICRO
        if cancellation is not None:
            raise cancellation
        await self._event(
            "plan_initial" if initial else "plan_review", model_call_id=receipt["model_call_id"]
        )
        if self.committed_micro > self.limits.max_cost_micro_cny:
            raise SemanticError("task_cost_limit", "实际回执超过任务费用上限，停止新调用")
        decision = PlanDecision.model_validate(response["proposal"])
        event = {
            "phase": context["phase"],
            "model_call_id": receipt["model_call_id"],
            "context_sha256": digest(context),
            "observed_steps": list(state.done),
            "decision": decision.outcome,
            "decision_sha256": digest(decision),
            "revision_before": state.revisions,
        }
        try:
            patch = apply_decision(
                state, decision, self.scope, self.catalog, self.limits, initial=initial
            )
        except Exception as error:
            state, feedback = self.rejected_proposal(state, decision, event, error)
            return await self.propose(state, initial=initial, validation_feedback=feedback)
        return patch | {
            "revisions": patch.get("revisions", state.revisions),
            "planning_events": (
                *state.planning_events,
                event
                | {
                    "accepted": True,
                    "added_steps": [step.step_id for step in decision.steps],
                    "revision_after": patch.get("revisions", state.revisions),
                },
            ),
        }

    async def step(self, node, state):
        self.stage = {
            "plan_initial": "model_intent",
            "review": "model_intent",
            "tools": "semantic_plan",
            "select": "semantic_plan",
            "execute": "query_metrics",
            "compose": "answer",
        }.get(node, self.stage)
        try:
            state = PlanState.model_validate(state)
            self._check_binding(state)
            state = self._update(state, visited=(*state.visited, node))
            if node == "plan_initial":
                patch = await self.propose(state, initial=True)
            elif node == "tools":
                self.admit()
                patch = {}
            elif node == "select":
                self.admit()
                patch = {"active": ready_step(state.steps, state.done).step_id}
            elif node == "execute":
                step = next(step for step in state.steps if step.step_id == state.active)
                if not set(step.depends_on) <= set(state.done):
                    raise SemanticError("plan_dependency_unfinished", "依赖尚未完成，不能执行")
                before = await anyio.to_thread.run_sync(self.journal.data_batch)
                if state.data_batch is not None and before != state.data_batch:
                    raise SemanticError("task_data_changed", "分析期间数据批次改变，已停止")
                plan = plan_query(step.request, self.scope, self.catalog)
                self.stage = "semantic_plan"
                remote = await self._call(
                    "plan_metrics", {"request": plan.request.model_dump(mode="json")}
                )
                if remote != public_plan(plan, self.scope, self.catalog):
                    raise SemanticError("query_plan_mismatch", "远端计划与授权本地计划不一致")
                self.stage = "query_metrics"
                data = await self._call(
                    "query_metrics", {"request": plan.request.model_dump(mode="json")}
                )
                answer = build_answer(data, self.catalog, self.scope)
                after = await anyio.to_thread.run_sync(self.journal.data_batch)
                if before != after:
                    raise SemanticError("task_data_changed", "查询期间数据批次改变，已停止")
                analyze_steps(
                    tuple(s for s in state.steps if s.step_id in (*state.done, step.step_id)),
                    state.results | {step.step_id: answer},
                    self.scope,
                    self.catalog,
                )
                patch = {
                    "results": state.results | {step.step_id: answer},
                    "done": (*state.done, step.step_id),
                    "active": None,
                    "data_batch": after,
                }
            elif node == "review":
                patch = await self.propose(state, initial=False)
            elif node == "compose":
                self.admit()
                if state.decision != "complete" or len(state.done) != len(state.steps):
                    raise SemanticError("plan_premature_completion", "计划尚未完成")
                patch = {
                    "status": "completed",
                    "answer": {
                        "analysis": analyze_steps(
                            state.steps, state.results, self.scope, self.catalog
                        ),
                        "is_synthetic": True,
                        "summary": f"已完成{len(state.done)}个受控查询步骤，以下为模拟数据事实。",
                        "sections": [
                            {"step_id": identifier, "answer": state.results[identifier]}
                            for identifier in state.done
                        ],
                        "limitations": [
                            "数据变化和维度拆分不能证明经营因果。",
                            "不同查询采用独立只读事务，不保证同一数据库快照。",
                        ],
                    },
                }
                await self._event()
            else:
                expected = {
                    "completed": "completed",
                    "clarification": "clarification_required",
                    "unsupported": "unsupported",
                    "failed": "failed",
                }
                if state.status != expected[node] or (node == "completed" and not state.answer):
                    raise SemanticError("graph_invalid_terminal", "计划图终态无效")
                patch = {}
            return self._update(state, **patch)
        except Exception as exc:
            return self.failure(self.latest, exc)


def node(name):
    async def execute(state: PlanState, runtime: Runtime[ExecutionContext]):
        async with current_recorder().aspan("node", name) as span:
            checked = await runtime.context.runtime.step(name, PlanState.model_validate(state))
            observe_node_result(span, name, checked)
            return checked.model_dump(mode="python")

    return execute


@lru_cache(maxsize=1)
def child_graph():
    graph = StateGraph(PlanState, context_schema=ExecutionContext)
    for name in CHILD:
        graph.add_node(name, node(name))
    graph.add_edge(START, "select")
    for source, target in (("select", "execute"), ("execute", "review")):
        graph.add_conditional_edges(
            source,
            lambda state, target=target: target if state.status == "running" else END,
            [target, END],
        )
    graph.add_conditional_edges(
        "review",
        lambda state: (
            END
            if state.status != "running"
            else "compose"
            if state.decision == "complete"
            else "select"
        ),
        [END, "select", "compose"],
    )
    graph.add_edge("compose", END)
    return graph.compile(checkpointer=None, name="datapilot_dynamic_steps")


async def owned_tools(state: PlanState, runtime: Runtime[ExecutionContext]):
    async with current_recorder().aspan("node", "tools") as span:
        result = await _owned_tools(state, runtime)
        observe_node_result(span, "tools", PlanState.model_validate(result))
        return result


async def _owned_tools(state: PlanState, runtime: Runtime[ExecutionContext]):
    runner = runtime.context.runtime
    state = await runner.step("tools", state)
    if state.status != "running":
        return state.model_dump(mode="python")
    try:
        async with runner.tools():
            state = PlanState.model_validate(
                await child_graph().ainvoke(
                    state.model_dump(mode="python"),
                    context=runtime.context,
                    config={"callbacks": [], "recursion_limit": 64},
                )
            )
        if not runner.cleanup_ok:
            raise SemanticError("query_cleanup_failed", "工具清理失败，不交付分析")
    except Exception as exc:
        state = runner.failure(runner.latest, exc)
    return state.model_dump(mode="python")


def terminal(state):
    return {
        "completed": "completed",
        "clarification_required": "clarification",
        "unsupported": "unsupported",
    }.get(state.status, "failed")


@lru_cache(maxsize=1)
def planning_graph():
    graph = StateGraph(PlanState, context_schema=ExecutionContext)
    for name in PARENT:
        graph.add_node(name, owned_tools if name == "tools" else node(name))
    graph.add_edge(START, "plan_initial")
    graph.add_conditional_edges(
        "plan_initial",
        lambda state: "tools" if state.status == "running" else terminal(state),
        ["tools", "failed", "clarification", "unsupported"],
    )
    graph.add_conditional_edges(
        "tools", terminal, ["completed", "clarification", "unsupported", "failed"]
    )
    for name in ("completed", "clarification", "unsupported", "failed"):
        graph.add_edge(name, END)
    return graph.compile(checkpointer=None, name="datapilot_planning_workflow")


def planning_topology():
    return {
        "graph_version": VERSION,
        "engine": "langgraph",
        "checkpointed": False,
        "automatic_retry": False,
        "parent_node_names": list(PARENT),
        "child_node_names": list(CHILD),
        "parent_mermaid": planning_graph().get_graph().draw_mermaid(),
        "child_mermaid": child_graph().get_graph().draw_mermaid(),
    }


def result_snapshot(state, runner, termination):
    return {
        "query_id": state.query_id,
        "kind": "multi_step_analysis",
        "mode": "intent",
        "status": state.status,
        "answer": state.answer,
        "clarification": state.clarification,
        "error": state.error,
        "plan": [step.model_dump(mode="json") for step in state.steps],
        "evidence": {
            "workflow": {
                "engine": "langgraph",
                "version": VERSION,
                "checkpointed": False,
                "visited_nodes": list(state.visited),
                "terminal": state.status,
                "termination": termination,
            },
            "completed_steps": list(state.done),
            "revisions": state.revisions,
            "planning_events": deepcopy(list(state.planning_events)),
            "result_digests": {key: digest(value) for key, value in state.results.items()},
            "model_calls": deepcopy(runner.model_calls),
            "model_call_refs": list(runner.model_call_refs),
            "tool_calls": deepcopy(runner.tool_calls),
            "data_batch": state.data_batch,
            "budget": {
                "limits": runner.limits.model_dump(),
                "model_attempts": runner.model_attempts,
                "tool_attempts": runner.tool_attempts,
                "charged_or_reserved_micro_cny": runner.committed_micro,
                "known_receipt_cost_micro_cny": sum(
                    item["cost_micro_cny"] for item in runner.model_calls
                ),
            },
        },
    }


class PlanningService:
    def __init__(
        self,
        settings,
        engine,
        *,
        journal=None,
        model_factory=None,
        gateway_factory=None,
        clock=monotonic,
    ):
        self.settings, self.engine = settings, engine
        self.journal = journal or QueryJournal(engine)
        self.model_factory, self.gateway_factory = (
            model_factory or ModelService,
            gateway_factory or create_gateway,
        )
        self.clock = clock

    async def run(self, body, scope):
        body = TaskInput.model_validate(body.model_dump(mode="json"))
        if not self.settings.model_enabled:
            raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
        with isolated_tracing():
            catalog = load_catalog()
            identifier = await anyio.to_thread.run_sync(
                partial(
                    self.journal.start,
                    scope,
                    request_sha256=digest(body),
                    mode="intent",
                    reference_date=body.reference_date,
                )
            )
            recorder = get_recorder(self.engine, identifier, scope)
            async with AsyncExitStack() as observation:
                result = await self._execute(
                    body, scope, catalog, identifier, recorder, observation
                )
                current_span().outcome(
                    result["status"] if result["status"] in {"failed", "cancelled"} else "success",
                    code=result["status"],
                )
                return result

    async def _execute(self, body, scope, catalog, identifier, recorder, observation):
        initial = PlanState(
            query_id=identifier,
            scope_sha256=digest(scope),
            catalog_sha256=PUBLISHED_SHA256[catalog.version],
        )
        runner = PlanningRuntime(
            body,
            scope,
            self.settings,
            self.engine,
            self.journal,
            catalog,
            identifier,
            self.model_factory,
            self.gateway_factory,
            initial,
            clock=self.clock,
        )
        termination = "graph_terminal"
        try:
            await observation.enter_async_context(recorder.aspan("attempt", "analysis_attempt"))
            await anyio.lowlevel.checkpoint_if_cancelled()
            state = PlanState.model_validate(
                await invoke_graph(
                    planning_graph(),
                    initial.model_dump(mode="python"),
                    ExecutionContext(runner),
                    recursion_limit=64,
                )
            )
            runner._check_binding(state)
            if state.status == "running" or state.visited[-1] not in {
                "completed",
                "failed",
                "clarification",
                "unsupported",
            }:
                raise SemanticError("graph_invalid_terminal", "多步图未到达合法终态")
        except Exception as exc:
            state = runner.failure(runner.latest, exc)
            termination = "runtime_failure"
        except BaseException:
            result = result_snapshot(runner.cancel(), runner, "external_cancellation")
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(self.journal.finish, identifier, scope, result)
            raise
        result = result_snapshot(state, runner, termination)
        try:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(self.journal.finish, identifier, scope, result)
        except Exception:
            raise SemanticError(
                "query_journal_unavailable",
                "多步分析终态未保存，不交付业务答案",
                status=503,
                details={"query_id": identifier},
            ) from None
        return result
