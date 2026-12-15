"""Per-invocation dependencies and business steps; never serialized as graph state."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from functools import partial
from uuid import UUID

import anyio

from datapilot.analysis.answer import assert_sql_equivalent, build_answer
from datapilot.analysis.state import GraphState
from datapilot.model.contracts import Proposal
from datapilot.semantic.access import authorize_runtime_scope
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query, public_plan

STAGES = {
    "model_intent": "model_intent",
    "normalize": "model_intent",
    "tools": "semantic_plan",
    "semantic_plan": "semantic_plan",
    "model_sql": "model_sql",
    "query_sql": "query_sql",
    "query_metrics": "query_metrics",
    "answer": "answer",
}
RECEIPT_FIELDS = (
    "model_call_id",
    "model",
    "price_version",
    "profile_sha256",
    "input_tokens",
    "output_tokens",
    "cost_micro_cny",
)


class QueryRuntime:
    MODEL_CALL_LIMIT = 2
    TOOL_CALL_LIMIT = 3

    def __init__(
        self,
        body,
        scope,
        settings,
        engine,
        journal,
        catalog,
        identifier,
        model_factory,
        gateway_factory,
        initial,
    ):
        self.body, self.scope, self.settings, self.engine = body, scope, settings, engine
        self.journal, self.catalog, self.identifier = journal, catalog, identifier
        self.model_factory, self.gateway_factory = model_factory, gateway_factory
        self.model, self.gateway = None, None
        self.cleanup_ok, self.stage = True, "model_intent"
        self.model_calls, self.tool_calls = [], []
        self.model_call_refs = []
        self.model_attempts, self.tool_attempts = 0, 0
        self.model_state_uncertain = False
        self.latest = initial
        self.catalog_sha256 = initial.catalog_sha256

    def _update(self, state, **patch):
        updated = GraphState.model_validate(
            state.model_dump(mode="python")
            | patch
            | {
                "model_calls": deepcopy(self.model_calls),
                "tool_calls": deepcopy(self.tool_calls),
            }
        )
        self._check_binding(updated)
        self.latest = updated
        return self.latest

    def _check_binding(self, state):
        if (
            state.query_id != self.identifier
            or state.mode != self.body.mode
            or state.scope_sha256 != digest(self.scope)
            or state.catalog_sha256 != self.catalog_sha256
        ):
            raise SemanticError("graph_context_mismatch", "图状态与当前可信运行上下文不一致")

    def failure(self, state, exc):
        if isinstance(exc, SemanticError):
            error = {
                "code": exc.code,
                "message": exc.message,
                "stage": self.stage,
                "execution_uncertain": bool(exc.details.get("execution_uncertain")),
            }
        else:
            error = {
                "code": "analysis_failed",
                "message": "本次分析未完成，未交付业务答案",
                "stage": self.stage,
                "execution_uncertain": self.stage in {"query_sql", "query_metrics"},
            }
        return self._update(
            state,
            status="failed",
            answer=None,
            clarification=None,
            error=error,
            sql_verification=None,
        )

    def resource_failure(self, state, exc):
        return self.failure(self.latest, exc)

    async def _authorize(self):
        await anyio.to_thread.run_sync(
            authorize_runtime_scope, self.settings, self.engine, self.scope
        )

    async def step(self, node, state):
        state = GraphState.model_validate(state)
        self.stage = STAGES.get(node, self.stage)
        try:
            self._check_binding(state)
            state = self._update(state, visited=(*state.visited, node))
            patch = await self._perform(node, state)
            return self._update(state, **patch)
        except Exception as exc:
            return self.failure(self.latest, exc)

    async def _event(self, code="ok", **links):
        await anyio.to_thread.run_sync(
            partial(
                self.journal.append,
                self.identifier,
                self.scope,
                self.stage,
                code,
                links=links or None,
            )
        )

    async def _propose(self, mode, **kwargs):
        await self._authorize()
        if self.model_attempts >= self.MODEL_CALL_LIMIT:
            raise SemanticError("graph_call_limit", "本次图执行已达到模型调用次数上限")
        self.model_attempts += 1
        if self.model is None:
            self.model = self.model_factory(self.settings, self.engine)
        self.model_state_uncertain = True
        worker = asyncio.create_task(
            anyio.to_thread.run_sync(
                partial(
                    self.model.propose,
                    self.body.question,
                    self.scope,
                    self.body.reference_date,
                    mode,
                    **kwargs,
                )
            ),
            name="datapilot-model-settlement",
        )
        cancellation, failure, response = None, None, None
        try:
            response = await asyncio.shield(worker)
        except asyncio.CancelledError as exc:
            cancellation = exc
            # Native graph cancellation must not abandon an already-running,
            # potentially billed provider request in its worker thread.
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
            if not isinstance(failure, SemanticError):
                raise cancellation or failure
            exc = failure
            self.model_state_uncertain = bool(exc.details.get("execution_uncertain"))
            links = (
                {"model_call_id": exc.details["model_call_id"]}
                if exc.details.get("model_call_id")
                else {}
            )
            if links:
                self._remember_model_call(links["model_call_id"])
            with anyio.CancelScope(shield=bool(links)):
                await self._event(exc.code, **links)
            raise cancellation or failure
        receipt = response["receipt"]
        self.model_state_uncertain = False
        self._remember_model_call(receipt["model_call_id"])
        self.model_calls.append({key: receipt[key] for key in RECEIPT_FIELDS})
        if cancellation is not None:
            # The public cancellation snapshot can now retain the known receipt;
            # no proposal validation, tool call or next model call is started.
            raise cancellation
        await self._event(model_call_id=receipt["model_call_id"])
        proposal = Proposal.model_validate(response["proposal"])
        if proposal.outcome == "ready":
            valid = proposal.clarification is None and (
                (mode == "intent" and proposal.query is not None and proposal.sql is None)
                or (mode == "sql" and proposal.query is None and bool(proposal.sql))
            )
        else:
            valid = proposal.query is None and proposal.sql is None and bool(proposal.clarification)
        if not valid:
            raise SemanticError("model_invalid_proposal", "模型候选未通过结构校验")
        return proposal

    def _remember_model_call(self, identifier):
        try:
            normalized = str(UUID(identifier))
        except (ValueError, TypeError, AttributeError):
            raise SemanticError("model_invalid_response", "模型调用编号无效") from None
        if normalized not in self.model_call_refs:
            self.model_call_refs.append(normalized)

    @staticmethod
    def _non_ready(proposal):
        return {
            "status": "clarification_required" if proposal.outcome == "clarify" else "unsupported",
            "clarification": proposal.clarification,
        }

    @asynccontextmanager
    async def tools(self):
        await self._authorize()
        gateway = self.gateway_factory(self.settings, self.scope, self.engine)
        self.gateway = gateway
        try:
            async with gateway:
                yield
        finally:
            self.cleanup_ok = gateway.cleanup_ok
            self.gateway = None

    async def _call(self, tool, arguments):
        await self._authorize()
        if self.gateway is None:
            raise SemanticError("graph_resource_unavailable", "当前图节点没有活动工具上下文")
        if self.tool_attempts >= self.TOOL_CALL_LIMIT:
            raise SemanticError("graph_call_limit", "本次图执行已达到业务工具调用次数上限")
        self.tool_attempts += 1
        reply = await self.gateway.call(tool, arguments)
        metadata = {
            "tool": tool,
            "client_call_id": reply.client_call_id,
            "server_call_id": reply.server_call_id,
            "category": reply.category,
            "code": reply.code,
            "dispatched": reply.dispatched,
            "uncertain": reply.uncertain,
        }
        if reply.category == "state" and reply.code == "connection_failed":
            metadata["bootstrap"] = {
                "elapsed_ms": getattr(self.gateway, "bootstrap_elapsed_ms", None),
                "failure_kind": getattr(self.gateway, "bootstrap_failure_kind", None),
            }
        self.tool_calls.append(metadata)
        await self._event(
            reply.code,
            **{k: metadata[k] for k in ("client_call_id", "server_call_id") if metadata[k]},
        )
        if reply.category != "success":
            raise SemanticError(
                reply.code,
                "受控工具未返回可交付的结果，本次查询已停止",
                status=502,
                details={
                    "execution_uncertain": reply.uncertain
                    or (
                        reply.dispatched
                        and reply.category
                        in {"timeout", "transport", "protocol", "cancelled", "journal"}
                    )
                },
            )
        return reply.data

    async def _perform(self, node, state):
        if node == "model_intent":
            proposal = await self._propose("intent")
            return {"proposal": proposal.model_dump(mode="json")} | (
                {} if proposal.outcome == "ready" else self._non_ready(proposal)
            )
        if node == "normalize":
            request = QueryRequest.model_validate(state.proposal["query"])
            plan = plan_query(request, self.scope, self.catalog)
            return {"selection": plan.request, "plan_id": plan.plan_id}
        if node == "tools":
            return {}
        if node == "semantic_plan":
            plan = plan_query(state.selection, self.scope, self.catalog)
            remote = await self._call(
                "plan_metrics", {"request": state.selection.model_dump(mode="json")}
            )
            if remote != public_plan(plan, self.scope, self.catalog):
                raise SemanticError("query_plan_mismatch", "工具计划与本地计划不一致")
            return {}
        if node == "model_sql":
            proposal = await self._propose("sql", expected_query=state.selection)
            return (
                {"candidate_sql": proposal.sql}
                if proposal.outcome == "ready"
                else self._non_ready(proposal)
            )
        if node == "query_sql":
            return {
                "sql_data": await self._call(
                    "query_sql",
                    {
                        "catalog_version": self.catalog.version,
                        "sql": state.candidate_sql,
                    },
                )
            }
        if node == "query_metrics":
            data = await self._call(
                "query_metrics", {"request": state.selection.model_dump(mode="json")}
            )
            if data["plan_id"] != state.plan_id:
                raise SemanticError("query_plan_mismatch", "结果计划标识不一致")
            return {"semantic_data": data}
        if node == "answer":
            if state.sql_data is not None:
                assert_sql_equivalent(state.semantic_data, state.sql_data, self.catalog)
            answer = build_answer(state.semantic_data, self.catalog, self.scope)
            batch = await anyio.to_thread.run_sync(self.journal.data_batch)
            await self._event()
            patch = {"answer": answer, "data_batch": batch, "status": "completed"}
            if state.sql_data is not None:
                patch["sql_verification"] = {
                    "fingerprint": state.sql_data["fingerprint"],
                    "scope": "matching_results_on_this_dataset_at_declared_precision",
                    "shared_database_snapshot": False,
                }
            return patch
        expected = {
            "completed": "completed",
            "clarification": "clarification_required",
            "unsupported": "unsupported",
            "failed": "failed",
        }
        if node not in expected or state.status != expected[node]:
            raise SemanticError("graph_invalid_terminal", "执行图进入了不符合状态的终态节点")
        if node == "completed" and (state.answer is None or state.data_batch is None):
            raise SemanticError("graph_invalid_terminal", "完成节点缺少已验证回答或数据批次")
        return {}

    def cancel(self):
        uncertain = (
            self.model_state_uncertain
            if self.stage in {"model_intent", "model_sql"}
            else self.stage in {"query_sql", "query_metrics"}
        )
        return self._update(
            self.latest,
            status="cancelled",
            answer=None,
            clarification=None,
            sql_verification=None,
            error={
                "code": "analysis_cancelled",
                "message": "分析流程已取消",
                "stage": self.stage,
                "execution_uncertain": uncertain,
            },
        )
