"""Fenced, idempotent analysis jobs with real LangGraph checkpoint continuation."""

import asyncio
from contextlib import AsyncExitStack
from functools import partial
from importlib.metadata import version
from uuid import UUID

import anyio
from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime

from datapilot.analysis.dynamic import result_snapshot
from datapilot.analysis.graph import observe_node_result
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import PlanState, TaskInput
from datapilot.analysis.service import invoke_graph
from datapilot.analysis.state import ExecutionContext
from datapilot.analysis.statistics import VERSION as STATISTICS_VERSION
from datapilot.analysis.tracing import isolated_tracing
from datapilot.mcp_client.factory import create_gateway
from datapilot.model.planning import PLAN_PROMPT_VERSION
from datapilot.model.provider import ModelService
from datapilot.observability import current_recorder, current_span, get_recorder
from datapilot.query.policy import POLICY_VERSION
from datapilot.recovery.crypto import Vault, guard_input
from datapilot.recovery.runtime import DurableRuntime, FencedJournal, RecoveryInterrupted
from datapilot.recovery.saver import FencedPostgresSaver
from datapilot.recovery.store import DEFAULT_LIMITS, TERMINAL, JobStore
from datapilot.semantic.catalog import PUBLISHED_SHA256, digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import TaskCancellationRequested, cancelled_result

DURABLE_VERSION = "datapilot-durable-plan-1.0.0"
STATE_VERSION = "datapilot-plan-state-1.0.0"
NODES = (
    "plan_initial",
    "select",
    "execute",
    "review",
    "compose",
    "completed",
    "clarification",
    "unsupported",
    "failed",
)


def _terminal(state):
    return {
        "completed": "completed",
        "clarification_required": "clarification",
        "unsupported": "unsupported",
    }.get(state.status, "failed")


def durable_graph(saver=None):
    graph = StateGraph(PlanState, context_schema=ExecutionContext)
    for name in NODES:

        def make_node(label):
            async def node(state: PlanState, runtime: Runtime[ExecutionContext]):
                async with current_recorder().aspan("node", label) as span:
                    checked = await runtime.context.runtime.step(
                        label, PlanState.model_validate(state)
                    )
                    observe_node_result(span, label, checked)
                    return checked.model_dump(mode="json")

            return node

        graph.add_node(name, make_node(name))
    graph.add_edge(START, "plan_initial")
    graph.add_conditional_edges(
        "plan_initial",
        lambda s: "select" if s.status == "running" else _terminal(s),
        ["select", "clarification", "unsupported", "failed"],
    )
    graph.add_conditional_edges(
        "select",
        lambda s: "execute" if s.status == "running" else _terminal(s),
        ["execute", "failed"],
    )
    graph.add_conditional_edges(
        "execute",
        lambda s: "review" if s.status == "running" else _terminal(s),
        ["review", "failed"],
    )
    graph.add_conditional_edges(
        "review",
        lambda s: (
            _terminal(s)
            if s.status != "running"
            else "compose"
            if s.decision == "complete"
            else "select"
        ),
        ["failed", "clarification", "unsupported", "compose", "select"],
    )
    graph.add_conditional_edges("compose", _terminal, ["completed", "failed"])
    for name in ("completed", "clarification", "unsupported", "failed"):
        graph.add_edge(name, END)
    return graph.compile(checkpointer=saver, name="datapilot_durable_analysis")


def durable_topology():
    return {
        "engine": "langgraph",
        "graph_version": DURABLE_VERSION,
        "checkpointed": True,
        "durability": "sync",
        "node_names": list(NODES),
        "mermaid": durable_graph().get_graph().draw_mermaid(),
        "automatic_redispatch": False,
        "state_version": STATE_VERSION,
    }


def input_binding(idem_sha, request_sha, scope, binding, vault):
    return {
        "purpose": "analysis_input_v1",
        "idem_sha256": idem_sha,
        "request_sha256": request_sha,
        "scope_sha256": digest(scope),
        "binding_sha256": digest(binding),
        "key_id": vault.key_id,
    }


class DurablePlanningService:
    def __init__(
        self,
        settings,
        engine,
        *,
        store=None,
        model_factory=None,
        gateway_factory=None,
        binding_factory=None,
        hook=None,
        pause_after=None,
    ):
        self.settings, self.engine = settings, engine
        self.store, self.journal = store or JobStore(engine), QueryJournal(engine)
        self.model_factory, self.gateway_factory = (
            model_factory or ModelService,
            gateway_factory or create_gateway,
        )
        self.binding_factory, self.hook, self.pause_after = binding_factory, hook, pause_after

    def _binding(self, body, scope, vault):
        if self.binding_factory is not None:
            return self.binding_factory(body, scope, vault)
        model = ModelService(self.settings, self.engine)
        profile = model.profile | {
            "prompt_version": PLAN_PROMPT_VERSION,
            "purpose": "task_planning",
        }
        return {
            "graph": DURABLE_VERSION,
            "state": STATE_VERSION,
            "schema_sha256": digest(PlanState.model_json_schema()),
            "statistics": STATISTICS_VERSION,
            "sql_policy": POLICY_VERSION,
            "catalog_sha256": PUBLISHED_SHA256[load_catalog().version],
            "model_profile_sha256": digest(profile),
            "credential_sha256": digest(
                [model.credential.host, model.credential.api_key.get_secret_value()]
            ),
            "key_id": vault.key_id,
            "serializer": "strict-json-v1",
            "migration": "0007_recovery_epoch_lock",
            "packages": {
                name: version(name)
                for name in (
                    "langgraph",
                    "langgraph-checkpoint",
                    "langchain-core",
                    "pydantic",
                    "mcp",
                    "sqlglot",
                    "cryptography",
                )
            },
            "mode": body.mode,
            "reference_date": body.reference_date.isoformat(),
            "batch": self.journal.data_batch(),
        }

    async def start(self, body, scope, idempotency_key, *, enqueue=False):
        if not self.settings.model_enabled:
            raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
        body = TaskInput.model_validate(body.model_dump(mode="json"))
        try:
            idem = str(UUID(str(idempotency_key)))
        except (ValueError, TypeError, AttributeError):
            raise SemanticError(
                "recovery_invalid_input", "需要有效的UUID幂等键", status=422
            ) from None
        with isolated_tracing():
            payload = body.model_dump(mode="json")
            await anyio.to_thread.run_sync(guard_input, payload, self.settings)
            vault = await anyio.to_thread.run_sync(Vault, self.settings.data_dir)
            epoch = await anyio.to_thread.run_sync(self.store.data_version)
            binding = await anyio.to_thread.run_sync(self._binding, body, scope, vault)
            request_sha, idem_sha = digest(body), digest(idem)
            sealed = vault.seal(
                payload, binding=input_binding(idem_sha, request_sha, scope, binding, vault)
            )
            job = await anyio.to_thread.run_sync(
                self.store.create_or_get,
                scope,
                idem_sha,
                request_sha,
                binding,
                sealed,
                {key: getattr(body.limits, key) for key in DEFAULT_LIMITS},
                epoch,
            )
            if enqueue or not job["created"]:
                return await self.status(str(job["query_id"]), scope)
            return await self._drive(job, body, scope, vault, binding)

    async def resume(self, query_id, scope, *, worker_mode=False, enqueue=False):
        if not self.settings.model_enabled:
            raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
        with isolated_tracing():
            job = await anyio.to_thread.run_sync(self.store.get, query_id, scope)
            if job is None:
                raise SemanticError("recovery_not_found", "未找到当前身份可见的任务", status=404)
            if job["status"] in TERMINAL:
                return await self.status(query_id, scope)
            if (enqueue or worker_mode) and job["status"] == "blocked":
                raise SemanticError(
                    "queue_not_resumable", "结果不确定的任务需要先核对记录", status=409
                )
            vault = await anyio.to_thread.run_sync(Vault, self.settings.data_dir)
            payload = vault.open(
                job["encrypted_body"],
                binding=input_binding(
                    job["idem_sha256"],
                    job["request_sha256"],
                    scope,
                    job["binding"],
                    vault,
                ),
            )
            body = TaskInput.model_validate(payload)
            if digest(body) != job["request_sha256"]:
                raise SemanticError("recovery_binding_changed", "恢复输入摘要不一致", status=409)
            await anyio.to_thread.run_sync(guard_input, payload, self.settings)
            binding = await anyio.to_thread.run_sync(self._binding, body, scope, vault)
            if digest(binding) != job["binding_sha256"]:
                raise SemanticError(
                    "recovery_binding_changed", "权限或运行版本已变化，不能混合恢复", status=409
                )
            if enqueue:
                if job["data_version"] != await anyio.to_thread.run_sync(self.store.data_version):
                    raise SemanticError(
                        "recovery_data_changed", "数据版本已变化，不能恢复", status=409
                    )
                await anyio.to_thread.run_sync(self.store.enqueue_existing, query_id, scope)
                return await self.status(query_id, scope)
            return await self._drive(job, body, scope, vault, binding, worker_mode=worker_mode)

    async def status(self, query_id, scope):
        job = await anyio.to_thread.run_sync(self.store.get, query_id, scope)
        if job is None:
            raise SemanticError("recovery_not_found", "未找到当前身份可见的任务", status=404)
        history = await anyio.to_thread.run_sync(self.journal.read, query_id, scope)
        return {
            "query_id": str(job["query_id"]),
            "status": job["status"],
            # Retain the latest suspension diagnostic; status/result.status are
            # authoritative for current scheduling/business completion.
            "code": job["code"],
            "checkpointed": True,
            "fence": job["fence"],
            "attempt_id": str(job["attempt_id"]) if job["attempt_id"] else None,
            "lease_until": job["lease_until"].isoformat() if job["lease_until"] else None,
            "deadline": job["deadline"].isoformat(),
            "budget": {
                "model_attempts": job["model_count"],
                "tool_attempts": job["tool_count"],
                "known_cost_micro_cny": job["cost_micro"],
                "reserved_micro_cny": job["reserved_micro"],
            },
            "result": history["result"] if history else None,
        }

    async def _drive(self, job, body, scope, vault, binding, *, worker_mode=False):
        claimed = await anyio.to_thread.run_sync(
            self.store.claim,
            str(job["query_id"]),
            scope,
            digest(binding),
            await anyio.to_thread.run_sync(self.store.data_version),
        )
        token = claimed["token"]
        recorder = get_recorder(
            self.engine, token.query_id, scope, attempt_id=token.attempt_id, fence=token.fence
        )
        async with AsyncExitStack() as observation:
            result = await self._drive_claimed(
                token,
                body,
                scope,
                vault,
                binding,
                recorder=recorder,
                observation=observation,
                worker_mode=worker_mode,
            )
            # status() reads durable business truth, including suspension and
            # cancellation; lack of a Python exception is not proof of success.
            status = result.get("status")
            current_span().outcome(
                status
                if status in {"failed", "cancelled", "suspended", "blocked"}
                else "success"
                if status in TERMINAL
                else "unknown",
                code=status,
            )
            return result

    async def _drive_claimed(
        self, token, body, scope, vault, binding, *, recorder, observation, worker_mode=False
    ):
        saver = FencedPostgresSaver(self.store, token, vault)
        graph = durable_graph(saver)
        config = {
            "configurable": {"thread_id": str(token.query_id)},
            "callbacks": [],
            "recursion_limit": 64,
        }
        catalog = load_catalog()
        initial = PlanState(
            query_id=str(token.query_id),
            scope_sha256=digest(scope),
            catalog_sha256=PUBLISHED_SHA256[catalog.version],
        )
        runner = DurableRuntime(
            body,
            scope,
            self.settings,
            self.engine,
            FencedJournal(self.store, token, self.journal),
            catalog,
            str(token.query_id),
            self.model_factory,
            self.gateway_factory,
            initial,
            store=self.store,
            token=token,
            vault=vault,
            hook=self.hook,
        )
        stop, lost = asyncio.Event(), []
        owner = asyncio.current_task()

        async def heartbeat():
            while not stop.is_set():
                try:
                    await asyncio.wait_for(stop.wait(), timeout=8)
                except TimeoutError:
                    try:
                        await anyio.to_thread.run_sync(self.store.renew, token)
                    except Exception as exc:
                        lost.append(exc)
                        owner.cancel()
                        return

        heartbeat_task = asyncio.create_task(heartbeat(), name="datapilot-recovery-heartbeat")

        async def finish_cancellation():
            # The normal operation lifetime has returned before reaching this
            # boundary, so financial receipts and encrypted results can settle.
            with anyio.CancelScope(shield=True):
                try:
                    await runner.refresh()
                except SemanticError as exc:
                    if exc.code != "recovery_data_changed":
                        raise
                    # A new data epoch invalidates analysis reads/checkpoints,
                    # but not the live owner's control-plane cancellation. The
                    # store infers unresolved external work from durable facts;
                    # public status still supplies persisted budget counters.
                    result = cancelled_result(
                        token.query_id, execution_uncertain=runner.model_state_uncertain
                    )
                else:
                    result = cancelled_result(
                        token.query_id,
                        result_snapshot(runner.cancel(), runner, "task_cancel_requested"),
                    )
                    result["evidence"]["workflow"].update(
                        version=DURABLE_VERSION, checkpointed=True
                    )
                await anyio.to_thread.run_sync(self.store.finalize, token, scope, result)
            stop.set()
            return await self.status(str(token.query_id), scope)

        try:
            # An observer BEGIN may be cancelled; let the same business cleanup
            # handle it as cancellation at the original first graph checkpoint.
            await observation.enter_async_context(recorder.aspan("attempt", "analysis_attempt"))
            await runner.check_cancelled()
            snapshot = await graph.aget_state(config)
            if snapshot.values:
                runner.latest = PlanState.model_validate(snapshot.values)
            await runner.refresh()
            await anyio.lowlevel.checkpoint_if_cancelled()
            output = await invoke_graph(
                graph,
                None if snapshot.values else initial.model_dump(mode="json"),
                ExecutionContext(runner),
                recursion_limit=64,
                configurable={"thread_id": str(token.query_id)},
                durability="sync",
                interrupt_after=self.pause_after,
            )
            state = PlanState.model_validate(output)
            await runner.check_cancelled()
            runner._check_binding(state)
            if state.status == "running":
                await anyio.to_thread.run_sync(self.store.suspend, token, "checkpoint_pause")
                stop.set()
                return await self.status(str(token.query_id), scope)
            if not state.visited or state.visited[-1] not in {
                "completed",
                "failed",
                "clarification",
                "unsupported",
            }:
                raise RecoveryInterrupted("recovery_invalid_checkpoint")
            await runner.refresh()
            result = result_snapshot(state, runner, "graph_terminal")
            result["evidence"]["workflow"].update(version=DURABLE_VERSION, checkpointed=True)
            result["evidence"]["recovery"] = {
                "attempt_id": str(token.attempt_id),
                "fence": token.fence,
                "durability": "sync",
                "state_version": STATE_VERSION,
            }
            await runner.fault_point("before_finalize")
            await anyio.to_thread.run_sync(self.store.finalize, token, scope, result)
            stop.set()
            await runner.fault_point("after_finalize")
            return await self.status(str(token.query_id), scope)
        except TaskCancellationRequested:
            return await finish_cancellation()
        except RecoveryInterrupted as exc:
            try:
                await runner.check_cancelled()
            except TaskCancellationRequested:
                return await finish_cancellation()
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(
                    partial(self.store.suspend, token, exc.code, blocked=exc.blocked)
                )
            stop.set()
            return await self.status(str(token.query_id), scope)
        except Exception as exc:
            try:
                await runner.check_cancelled()
            except TaskCancellationRequested:
                return await finish_cancellation()
            code = exc.code if isinstance(exc, SemanticError) else "recovery_runtime_interrupted"
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(self.store.suspend, token, code)
            stop.set()
            return await self.status(str(token.query_id), scope)
        except BaseException:
            if lost:
                with anyio.CancelScope(shield=True):
                    try:
                        await anyio.to_thread.run_sync(
                            self.store.suspend, token, "recovery_heartbeat_failed"
                        )
                    except Exception:
                        pass
                stop.set()
                return await self.status(str(token.query_id), scope)
            elif worker_mode:
                with anyio.CancelScope(shield=True):
                    try:
                        await anyio.to_thread.run_sync(self.store.suspend, token, "worker_shutdown")
                    except Exception:
                        pass
            else:
                with anyio.CancelScope(shield=True):
                    try:
                        await runner.refresh()
                        result = result_snapshot(runner.cancel(), runner, "external_cancellation")
                        result["evidence"]["workflow"].update(
                            version=DURABLE_VERSION, checkpointed=True
                        )
                        await anyio.to_thread.run_sync(self.store.finalize, token, scope, result)
                    except Exception:
                        pass
            raise
        finally:
            stop.set()
            heartbeat_task.cancel()
            await asyncio.gather(heartbeat_task, return_exceptions=True)
