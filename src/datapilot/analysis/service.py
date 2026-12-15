"""LangGraph execution with request-local runtime and durable safe result snapshots."""

import asyncio
from contextlib import AsyncExitStack
from functools import partial

import anyio

from datapilot.analysis.graph import GRAPH_VERSION, ExecutionContext, get_workflow
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.runtime import QueryRuntime
from datapilot.analysis.state import GraphState
from datapilot.analysis.tracing import isolated_tracing
from datapilot.mcp_client.factory import create_gateway
from datapilot.model.provider import ModelService
from datapilot.observability import current_span, get_recorder
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError


async def invoke_graph(
    graph,
    initial,
    context,
    *,
    recursion_limit=16,
    configurable=None,
    durability=None,
    interrupt_after=None,
):
    """Translate level cancellation into one native graph cancellation, then join.

    AnyIO callers repeatedly deliver cancellation at await points, while the
    LangGraph executor must await its task teardown. Let that teardown finish
    before propagating the original cancellation to the service finalizer.
    """
    config = {"callbacks": [], "recursion_limit": recursion_limit}
    if configurable is not None:
        config["configurable"] = configurable
    options = {"context": context, "config": config}
    if durability is not None:
        options["durability"] = durability
    if interrupt_after:
        options["interrupt_after"] = interrupt_after
    owner = asyncio.create_task(
        graph.ainvoke(initial, **options),
        name="datapilot-query-graph",
    )
    try:
        return await asyncio.shield(owner)
    except asyncio.CancelledError:
        with anyio.CancelScope(shield=True):
            if not owner.done():
                owner.cancel()
            while not owner.done():
                try:
                    await asyncio.shield(owner)
                except asyncio.CancelledError:
                    continue
                except BaseException:
                    break
            if owner.done() and not owner.cancelled():
                owner.exception()  # Consume teardown errors without masking cancellation.
        raise


def public_result(state, *, termination="graph_terminal", model_call_refs=()):
    evidence = {
        "model_calls": state.model_calls,
        "tool_calls": state.tool_calls,
        "data_batch": state.data_batch,
        "model_call_refs": list(model_call_refs),
        "workflow": {
            "engine": "langgraph",
            "version": GRAPH_VERSION,
            "visited_nodes": list(state.visited),
            "step_count": len(state.visited),
            "terminal": state.status,
            "termination": termination,
            "checkpointed": False,
        },
    }
    if state.sql_verification is not None:
        evidence["sql_verification"] = state.sql_verification
    return {
        "query_id": state.query_id,
        "status": state.status,
        "mode": state.mode,
        "selection": state.selection.model_dump(mode="json") if state.selection else None,
        "answer": state.answer,
        "clarification": state.clarification,
        "error": state.error,
        "evidence": evidence,
    }


class AnalysisService:
    def __init__(self, settings, engine, *, model_factory=None, gateway_factory=None, journal=None):
        self.settings, self.engine = settings, engine
        self.model_factory = model_factory or ModelService
        self.gateway_factory = gateway_factory or create_gateway
        self.journal = journal or QueryJournal(engine)

    async def run(self, body, scope):
        catalog = load_catalog()
        if not self.settings.model_enabled:
            raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
        if body.mode == "sql" and scope.metric_ids != frozenset(m.id for m in catalog.metrics):
            raise SemanticError(
                "sql_access_not_granted", "当前身份应使用结构化指标模式", status=403
            )
        with isolated_tracing():
            return await self._execute(body, scope, catalog)

    async def _execute(self, body, scope, catalog):
        identifier = await anyio.to_thread.run_sync(
            partial(
                self.journal.start,
                scope,
                request_sha256=digest(body),
                mode=body.mode,
                reference_date=body.reference_date,
            )
        )
        recorder = get_recorder(self.engine, identifier, scope)
        async with AsyncExitStack() as observation:
            result = await self._execute_query(
                body, scope, catalog, identifier, recorder, observation
            )
            current_span().outcome(
                result["status"] if result["status"] in {"failed", "cancelled"} else "success",
                code=result["status"],
            )
            return result

    async def _execute_query(self, body, scope, catalog, identifier, recorder, observation):
        initial = GraphState(
            query_id=identifier,
            mode=body.mode,
            scope_sha256=digest(scope),
            catalog_sha256=PUBLISHED_SHA256[catalog.version],
        )
        context = QueryRuntime(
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
        )
        termination = "graph_terminal"
        try:
            # BEGIN is cancellable IO and belongs inside the existing business
            # finalizer boundary, after journal creation established the query.
            await observation.enter_async_context(recorder.aspan("attempt", "analysis_attempt"))
            await anyio.lowlevel.checkpoint_if_cancelled()
            final = await invoke_graph(
                get_workflow(),
                initial.model_dump(mode="python"),
                ExecutionContext(runtime=context),
            )
            final = GraphState.model_validate(final)
            context._check_binding(final)
            if (
                final.status == "running"
                or not final.visited
                or final.visited[-1]
                not in {
                    "completed",
                    "clarification",
                    "unsupported",
                    "failed",
                }
            ):
                raise SemanticError("graph_invalid_terminal", "执行图未到达合法终态")
        except Exception as exc:
            final = context.failure(context.latest, exc)
            termination = "runtime_failure"
        except BaseException:
            final = context.cancel()
            result = public_result(
                final, termination="external_cancellation", model_call_refs=context.model_call_refs
            )
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(self.journal.finish, identifier, scope, result)
            raise
        result = public_result(
            final, termination=termination, model_call_refs=context.model_call_refs
        )
        try:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(self.journal.finish, identifier, scope, result)
        except Exception:
            raise SemanticError(
                "query_journal_unavailable",
                "查询终态未能保存，未交付业务答案",
                status=503,
                details={"query_id": identifier},
            ) from None
        return result
