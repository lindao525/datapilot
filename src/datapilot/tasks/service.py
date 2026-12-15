"""HTTP admission only: commit a task and its outbox without running its graph."""

import anyio

from datapilot.analysis.plans import TaskInput
from datapilot.recovery.crypto import Vault
from datapilot.recovery.result_code import terminal_code
from datapilot.recovery.service import DurablePlanningService, input_binding
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import InteractiveStore
from datapilot.tasks.reader import TaskReader


class TaskService(DurablePlanningService):
    def __init__(self, settings, engine, **options):
        super().__init__(
            settings,
            engine,
            store=options.pop("store", None) or InteractiveStore(engine),
            **options,
        )

    def _enabled(self):
        if not self.settings.queue_enabled:
            raise SemanticError("queue_disabled", "后台任务尚未启用", status=503)

    async def start(self, body, scope, idempotency_key):
        self._enabled()
        return await super().start(body, scope, idempotency_key, enqueue=True)

    async def resume(self, query_id, scope):
        self._enabled()
        return await super().resume(query_id, scope, enqueue=True)

    async def status(self, query_id, scope):
        if hasattr(self.store, "cancellation"):
            snapshot = await anyio.to_thread.run_sync(
                TaskReader(self.engine).snapshot, query_id, scope
            )
            job = snapshot["job"]
            if (
                snapshot["result"] is not None
                and digest(snapshot["result"]) != job["result_sha256"]
            ):
                raise SemanticError("task_result_integrity", "任务结果完整性校验失败", status=409)
            body = await anyio.to_thread.run_sync(self.input_body, job, scope)
            return {
                "query_id": str(job["query_id"]),
                "status": job["status"],
                # Older finalizations left a scheduling diagnostic (often ok).
                # Derive only after the scoped snapshot's digest check above;
                # neither the historical row nor its business result is changed.
                "code": terminal_code(job["status"], snapshot["result"], job["code"]),
                "checkpointed": True,
                "execution": "independent_worker",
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
                "question": body.question,
                "reference_date": snapshot["reference_date"],
                "created_at": snapshot["created_at"],
                "result": snapshot["result"],
                "result_sha256": job["result_sha256"],
                "dispatch": snapshot["dispatch"],
                "cancellation": snapshot["cancellation"],
                "parent_query_id": snapshot["parent_query_id"],
            }
        # Custom legacy stores keep their existing contract. Production tasks
        # always use the interaction-capable store and one consistent snapshot.
        delivery = await anyio.to_thread.run_sync(self.store.status, query_id, scope)
        if delivery is None:
            raise SemanticError("queue_task_not_found", "未找到当前身份可见的后台任务", status=404)
        result = await super().status(query_id, scope)
        return result | {"execution": "independent_worker", "dispatch": delivery}

    def input_body(self, job, scope):
        vault = Vault(self.settings.data_dir)
        payload = vault.open(
            job["encrypted_body"],
            binding=input_binding(
                job["idem_sha256"], job["request_sha256"], scope, job["binding"], vault
            ),
        )
        body = TaskInput.model_validate(payload)
        if digest(body) != job["request_sha256"]:
            raise SemanticError("recovery_binding_changed", "任务输入摘要不一致", status=409)
        return body

    async def list(self, scope, *, limit=20, before=None):
        page = await anyio.to_thread.run_sync(TaskReader(self.engine).list, scope, limit, before)
        for item in page["items"]:
            snapshot = await anyio.to_thread.run_sync(
                TaskReader(self.engine).snapshot, item["query_id"], scope
            )
            job = snapshot["job"]
            if (
                snapshot["result"] is not None
                and digest(snapshot["result"]) != job["result_sha256"]
            ):
                raise SemanticError("task_result_integrity", "任务结果完整性校验失败", status=409)
            if item["status"] == job["status"]:
                item["code"] = terminal_code(job["status"], snapshot["result"], job["code"])
            item["question"] = (
                await anyio.to_thread.run_sync(self.input_body, snapshot["job"], scope)
            ).question
        return page

    async def cancel(self, query_id, scope):
        await anyio.to_thread.run_sync(self.store.request_cancel, query_id, scope)
        return await self.status(query_id, scope)

    async def clarify(self, query_id, scope, answer, idempotency_key):
        from datapilot.tasks.followups import FollowupStore

        source = await self.status(query_id, scope)
        if not source["result"] or source["result"]["status"] != "clarification_required":
            raise SemanticError("task_not_clarification", "此任务不需要补充信息", status=409)
        job = await anyio.to_thread.run_sync(self.store.get, query_id, scope)
        original = await anyio.to_thread.run_sync(self.input_body, job, scope)
        question = f"原问题：{original.question}\n补充说明：{answer}"
        try:
            body = original.model_copy(update={"question": question})
            body = TaskInput.model_validate(body.model_dump(mode="json"))
        except Exception:
            raise SemanticError(
                "clarification_too_long", "合并后的问题超出长度限制，请缩短补充信息", status=422
            ) from None
        store = FollowupStore(self.engine, query_id)
        child = TaskService(
            self.settings,
            self.engine,
            store=store,
            model_factory=self.model_factory,
            gateway_factory=self.gateway_factory,
            binding_factory=self.binding_factory,
        )
        result = await child.start(body, scope, idempotency_key)
        if result["parent_query_id"] != str(query_id):
            raise SemanticError("recovery_idempotency_conflict", "幂等键已绑定其他任务", status=409)
        return result
