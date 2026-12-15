"""Resume business nodes using durable operation facts, never implicit redispatch."""

import asyncio
import inspect
from functools import partial
from uuid import uuid4

import anyio

from datapilot.analysis.dynamic import RESERVATION_MICRO, PlanningRuntime
from datapilot.analysis.plans import PlanDecision, PlanState, apply_decision
from datapilot.analysis.runtime import RECEIPT_FIELDS
from datapilot.mcp_client.models import CallResult
from datapilot.model.errors import ModelError
from datapilot.recovery.model import RecoveryModelReceipt
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import TaskCancellationRequested


class RecoveryInterrupted(Exception):
    def __init__(self, code, *, blocked=False):
        self.code, self.blocked = code, blocked
        super().__init__(code)


class FencedJournal:
    def __init__(self, store, token, journal):
        self.store, self.token, self.journal = store, token, journal

    def append(self, identifier, scope, stage, code, *, links=None):
        if str(self.token.query_id) != identifier or digest(scope) != self.token.scope_sha256:
            raise SemanticError("graph_context_mismatch", "恢复事件不属于当前任务")
        return self.store.append_event_once(self.token, stage, code, links)

    def data_batch(self):
        return self.journal.data_batch()


class DurableRuntime(PlanningRuntime):
    def __init__(self, *args, store, token, vault, hook=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.store, self.token, self.vault, self.hook = store, token, vault, hook

    async def fault_point(self, name, **metadata):
        if self.hook is not None:
            result = self.hook(name, {"query_id": self.identifier, **metadata})
            if inspect.isawaitable(result):
                await result

    def admit(self):
        # The database checks the ORIGINAL absolute deadline when admitting a new
        # operation. Cached operations and local finalization need no new budget.
        return None

    def failure(self, state, exc):
        if isinstance(exc, (RecoveryInterrupted, TaskCancellationRequested)):
            raise exc
        if isinstance(exc, SemanticError) and exc.code in {
            "recovery_storage_unavailable",
            "recovery_lease_lost",
            "recovery_data_changed",
            "recovery_invalid_checkpoint",
            "recovery_checkpoint_conflict",
            "recovery_invalid_token",
            "recovery_binding_mismatch",
            "recovery_key_unavailable",
        }:
            raise RecoveryInterrupted(exc.code) from None
        return super().failure(state, exc)

    def operation_binding(self, operation):
        return {
            "purpose": "tool_or_local_operation_v1",
            "query_id": self.identifier,
            "principal_id": self.token.principal_id,
            "org_id": self.token.org_id,
            "scope_sha256": self.token.scope_sha256,
            "binding_sha256": self.token.binding_sha256,
            "data_version": self.token.data_version,
            "key_id": self.vault.key_id,
            "op_key": operation["op_key"],
            "input_sha256": operation["input_sha256"],
        }

    async def refresh(self):
        job = await anyio.to_thread.run_sync(self.store.get, self.identifier, self.scope)
        operations = await anyio.to_thread.run_sync(self.store.operations, self.token)
        self.model_attempts, self.tool_attempts = job["model_count"], job["tool_count"]
        self.committed_micro = job["cost_micro"] + job["reserved_micro"]
        self.model_calls, self.model_call_refs, self.tool_calls = [], [], []
        for operation in operations:
            callid = operation["model_call_id"]
            if callid is not None:
                self._remember_model_call(str(callid))
            if not operation["encrypted_result"]:
                continue
            if operation["kind"] == "model" and callid is not None:
                adapter = RecoveryModelReceipt(
                    self.store,
                    self.token,
                    self.vault,
                    operation["op_key"],
                    operation["input_sha256"],
                )
                payload = self.vault.open(operation["encrypted_result"], binding=adapter.binding())
                receipt = (
                    payload["result"]["receipt"] if "result" in payload else payload["receipt"]
                )
                if type(receipt["cost_micro_cny"]) is int:
                    self.model_calls.append({key: receipt[key] for key in RECEIPT_FIELDS})
            elif operation["kind"] == "tool":
                reply = CallResult.model_validate(
                    self.vault.open(
                        operation["encrypted_result"],
                        binding=self.operation_binding(operation),
                    )
                )
                self.tool_calls.append(self.tool_metadata(reply))
        return job

    async def check_cancelled(self):
        # Legacy synchronous stores and narrow runtime test doubles have no
        # interactive cancellation capability.
        check = getattr(self.store, "check_cancelled", None)
        if check is not None:
            await anyio.to_thread.run_sync(check, self.token)

    @staticmethod
    def tool_metadata(reply):
        return {
            "tool": reply.tool,
            "client_call_id": reply.client_call_id,
            "server_call_id": reply.server_call_id,
            "category": reply.category,
            "code": reply.code,
            "dispatched": reply.dispatched,
            "uncertain": reply.uncertain,
        }

    async def step(self, node, state):
        await self.check_cancelled()
        state = PlanState.model_validate(state)
        self._check_binding(state)
        self.latest = state
        await self.refresh()
        if node != "execute":
            result = await super().step(node, state)
            if result.status == "failed" and self.stage == "model_intent" and self.model_call_refs:
                await self._event(result.error["code"], model_call_id=self.model_call_refs[-1])
            return result
        # Each durable execute node owns its entire transport lifetime, so no
        # active AnyIO/MCP context has to survive a checkpoint or another task.
        try:
            interrupted = None
            async with self.tools():
                try:
                    result = await super().step(node, state)
                except BaseException as exc:
                    interrupted = exc
            if not self.cleanup_ok:
                raise SemanticError("query_cleanup_failed", "工具清理失败，不交付结果")
            if interrupted is not None:
                raise interrupted
            return result
        except Exception as exc:
            return self.failure(self.latest, exc)

    async def _call(self, tool, arguments):
        await self.check_cancelled()
        if self.gateway is None:
            raise SemanticError("graph_resource_unavailable", "缺少当前步骤的工具上下文")
        key = f"tool:{self.latest.active}:{tool}"
        operation = await anyio.to_thread.run_sync(
            partial(
                self.store.begin_operation,
                self.token,
                key,
                "tool",
                digest(arguments),
            )
        )
        if operation["status"] in {"succeeded", "failed"} and operation["encrypted_result"]:
            reply = CallResult.model_validate(
                self.vault.open(
                    operation["encrypted_result"],
                    binding=self.operation_binding(operation),
                )
            )
        elif not operation["created"]:
            raise RecoveryInterrupted("recovery_operation_uncertain", blocked=True)
        else:
            try:
                await self._authorize()
            except SemanticError as exc:
                # This is a proven pre-dispatch refusal, so settle the admitted
                # local operation without inventing a remote call or an unknown fee.
                refusal = CallResult(
                    client_call_id=str(uuid4()),
                    connection_id=str(uuid4()),
                    tool=tool,
                    category="identity",
                    code=exc.code,
                )
                encrypted = self.vault.seal(
                    refusal.model_dump(mode="json"), binding=self.operation_binding(operation)
                )
                await anyio.to_thread.run_sync(
                    partial(
                        self.store.finish_operation, self.token, key, encrypted, status="failed"
                    )
                )
                raise
            reply = await self.gateway.call(tool, arguments)
            encrypted = self.vault.seal(
                reply.model_dump(mode="json"), binding=self.operation_binding(operation)
            )
            status = (
                "uncertain"
                if reply.uncertain
                else "succeeded"
                if reply.category == "success"
                else "failed"
            )
            await anyio.to_thread.run_sync(
                partial(
                    self.store.finish_operation,
                    self.token,
                    key,
                    encrypted,
                    metadata={
                        k: v
                        for k, v in {
                            "client_call_id": reply.client_call_id,
                            "server_call_id": reply.server_call_id,
                        }.items()
                        if v
                    },
                    status=status,
                )
            )
            await self.fault_point("tool_result_saved", op_key=key)
        await self.refresh()
        await self._event(
            reply.code,
            **{
                k: v
                for k, v in {
                    "client_call_id": reply.client_call_id,
                    "server_call_id": reply.server_call_id,
                }.items()
                if v
            },
        )
        if reply.uncertain:
            raise RecoveryInterrupted("recovery_operation_uncertain", blocked=True)
        if reply.category != "success":
            raise SemanticError(reply.code, "受控工具未返回有效结果，任务已停止")
        return reply.data

    async def _adopt(self, adapter):
        row = await anyio.to_thread.run_sync(adapter.read_receipt)
        if row is None:
            return None
        self.model_state_uncertain = row["status"] == "uncertain"
        await anyio.to_thread.run_sync(
            partial(
                self.store.finish_operation,
                self.token,
                adapter.op_key,
                row["encrypted_result"],
                metadata={"model_call_id": row["model_call_id"]},
                status=row["status"],
                cost_micro=row["actual_micro"] or 0,
            )
        )
        await self.refresh()
        if row["status"] == "uncertain":
            raise RecoveryInterrupted("model_execution_uncertain", blocked=True)
        return adapter._restore(row["payload"], row["model_call_id"], row)

    async def propose(self, state, *, initial, validation_feedback=None):
        await self.check_cancelled()
        key = "model:initial" if initial else f"model:review:{len(state.done)}:{state.revisions}"
        signature_input = {
            "initial": initial,
            "steps": [s.model_dump(mode="json") for s in state.steps],
            "done": list(state.done),
            "results": state.results,
            "revision": state.revisions,
        }
        if validation_feedback is not None:
            # The rejected receipt deterministically reconstructs this state on
            # replay. Never reuse the rejected operation key or a random nonce.
            key += f":correction:{state.revisions}"
            signature_input["validation_feedback"] = validation_feedback
        signature = digest(signature_input)
        operation = await anyio.to_thread.run_sync(
            partial(
                self.store.begin_operation,
                self.token,
                key,
                "model",
                signature,
                RESERVATION_MICRO,
            )
        )
        await self.refresh()
        adapter = RecoveryModelReceipt(self.store, self.token, self.vault, key, signature)
        if operation["created"]:
            await self.fault_point("model_operation_prepared", op_key=key)
        response = await self._adopt(adapter)
        if response is None and operation["encrypted_result"]:
            payload = self.vault.open(
                operation["encrypted_result"], binding=self.operation_binding(operation)
            )
            raise ModelError(
                payload["code"], "此前模型准入失败，未重复调用", status=payload["status"]
            )
        if response is None and operation["model_call_id"] is not None:
            self.model_state_uncertain = True
            raise RecoveryInterrupted("model_execution_uncertain", blocked=True)
        if response is None:
            if not operation["created"]:
                await anyio.to_thread.run_sync(
                    self.store.reclaim_unreserved_model, self.token, key, signature
                )
            context = self.model_context(state, initial)
            if validation_feedback is not None:
                context["validation_feedback"] = validation_feedback
            try:
                await self._authorize()
                if self.model is None:
                    self.model = self.model_factory(self.settings, self.engine)
            except Exception as exc:
                code = exc.code if isinstance(exc, SemanticError) else "model_initialization_failed"
                status = exc.status if isinstance(exc, SemanticError) else 503
                encrypted = self.vault.seal(
                    {"code": code, "status": status}, binding=self.operation_binding(operation)
                )
                await anyio.to_thread.run_sync(
                    partial(
                        self.store.finish_operation,
                        self.token,
                        key,
                        encrypted,
                        status="failed",
                    )
                )
                raise
            self.model_state_uncertain = True
            worker = asyncio.create_task(
                anyio.to_thread.run_sync(
                    partial(
                        self.model.plan,
                        self.body.question,
                        self.scope,
                        self.body.reference_date,
                        context=context,
                        recovery=adapter,
                    )
                ),
                name="datapilot-durable-model-settlement",
            )
            cancellation, error = None, None
            try:
                await asyncio.shield(worker)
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
            except Exception as exc:
                error = exc
            if worker.done():
                try:
                    worker.result()
                except BaseException as exc:
                    error = exc
            with anyio.CancelScope(shield=cancellation is not None):
                receipt = await anyio.to_thread.run_sync(adapter.read_receipt)
                if receipt is not None:
                    await self.fault_point(
                        "model_receipt_saved",
                        op_key=key,
                        model_call_id=str(receipt["model_call_id"]),
                    )
                    try:
                        response = await self._adopt(adapter)
                    except Exception as exc:
                        error = exc
                elif (
                    isinstance(error, ModelError)
                    and error.code == "model_capacity_exceeded"
                    and error.details == {"admission_refused": True, "dispatched": False}
                ):
                    # Recheck the durable operation under its live fence. Only
                    # an unbound operation can pause/retry; a bound call without
                    # receipt remains uncertain and must never dispatch again.
                    await anyio.to_thread.run_sync(
                        self.store.reclaim_unreserved_model,
                        self.token,
                        key,
                        signature,
                    )
                    self.model_state_uncertain = False
                    if cancellation is not None:
                        raise cancellation
                    raise RecoveryInterrupted("model_capacity_exceeded")
                elif isinstance(error, SemanticError) and not error.details.get("model_call_id"):
                    self.model_state_uncertain = False
                    encrypted = self.vault.seal(
                        {"code": error.code, "status": error.status},
                        binding=self.operation_binding(operation),
                    )
                    await anyio.to_thread.run_sync(
                        partial(
                            self.store.finish_operation,
                            self.token,
                            key,
                            encrypted,
                            status="failed",
                        )
                    )
            if cancellation is not None:
                raise cancellation
            if error is not None:
                if isinstance(error, SemanticError) and error.details.get("execution_uncertain"):
                    raise RecoveryInterrupted("model_execution_uncertain", blocked=True) from None
                raise error
            if response is None:
                raise RecoveryInterrupted("model_execution_uncertain", blocked=True)
        self.model_state_uncertain = False
        receipt = response["receipt"]
        await self._event(
            "plan_initial" if initial else "plan_review", model_call_id=receipt["model_call_id"]
        )
        decision = PlanDecision.model_validate(response["proposal"])
        event = {
            "phase": "initial" if initial else "review",
            "model_call_id": receipt["model_call_id"],
            "context_sha256": signature,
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
                    "added_steps": [s.step_id for s in decision.steps],
                    "revision_after": patch.get("revisions", state.revisions),
                },
            ),
        }
