"""Bounded background execution; PostgreSQL owns permission and delivery truth."""

import asyncio
import logging
from contextlib import AsyncExitStack
from functools import partial
from uuid import UUID, uuid4

import anyio

from datapilot.observability import get_recorder
from datapilot.recovery.store import TERMINAL
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

logger = logging.getLogger(__name__)

# Only interruptions known to preserve replay safety are retried automatically.
# QueueStore bounds each dispatch to three deliveries and owns its backoff.
RETRYABLE_CODES = frozenset(
    {
        "recovery_storage_unavailable",
        "recovery_heartbeat_failed",
        "worker_shutdown",
        "checkpoint_pause",
        "identity_unavailable",
        "task_execution_capacity",
        "model_capacity_exceeded",
    }
)


async def _call(function, *args, **kwargs):
    return await anyio.to_thread.run_sync(partial(function, *args, **kwargs))


async def _pause(stop, seconds):
    try:
        await asyncio.wait_for(stop.wait(), timeout=seconds)
    except TimeoutError:
        pass


def _dispatch_id(value):
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        parsed = UUID(value)
    except ValueError:
        return None
    return value if str(parsed) == value else None


class TaskWorker:
    """Run one or two jobs while an independent loop repairs the Redis outbox.

    Dependencies are injectable so fault tests need no Redis, PostgreSQL, model
    endpoint or process. This class does not own their lifecycle; the CLI does.
    """

    def __init__(
        self,
        settings,
        store,
        broker,
        service,
        *,
        concurrency=1,
        worker_id=None,
        scope_loader=load_access,
        heartbeat_seconds=10,
        poll_seconds=1,
        reclaim_seconds=15,
    ):
        if type(concurrency) is not int or concurrency not in {1, 2}:
            raise ValueError("worker concurrency must be one or two")
        if any(value <= 0 for value in (heartbeat_seconds, poll_seconds, reclaim_seconds)):
            raise ValueError("worker intervals must be positive")
        identifier = str(uuid4()) if worker_id is None else worker_id
        if _dispatch_id(identifier) is None:
            raise ValueError("worker identifier must be a canonical UUID")
        self.settings, self.store = settings, store
        self.broker, self.service = broker, service
        self.concurrency, self.worker_id = concurrency, identifier
        self.scope_loader = scope_loader
        self.heartbeat_seconds, self.poll_seconds = heartbeat_seconds, poll_seconds
        self.reclaim_seconds = reclaim_seconds

    def _scope(self, job):
        if getattr(self.settings, "auth_mode", "local_tokens") == "database":
            from datapilot.identity.models import IdentityError
            from datapilot.identity.store import IdentityStore

            try:
                context = IdentityStore(self.store.engine).authorize_binding(
                    job["principal_id"], job["org_id"], job["scope_sha256"], action="analyze"
                )
                return context.scope
            except IdentityError as exc:
                raise SemanticError(exc.code, exc.message, status=exc.status) from None
        # Read afresh for every delivery: a startup snapshot would hide revocation.
        records = self.scope_loader(self.settings.semantic_access_file)
        for record in records:
            scope = record.scope
            if (
                scope.principal_id == job["principal_id"]
                and scope.org_id == job["org_id"]
                and digest(scope) == job["scope_sha256"]
            ):
                return scope
        raise SemanticError("queue_scope_revoked", "当前可信权限与任务绑定不一致", status=409)

    async def publish_once(self):
        """A crash between XADD and published is safe: the next pass may duplicate."""
        # Also recreates the group after Redis loss; SQL outbox rows remain intact.
        await self.broker.ensure()
        rows = await _call(self.store.ready, limit=20)
        count = 0
        for row in rows:
            dispatch_id = str(row["dispatch_id"])
            message_id = await self.broker.publish(dispatch_id)
            await _call(self.store.published, dispatch_id, message_id)
            count += 1
        return count

    async def _heartbeat(self, token, done, lost):
        while not done.is_set():
            await _pause(done, self.heartbeat_seconds)
            if done.is_set():
                return
            try:
                await _call(self.store.renew, token)
            except Exception:
                # The graph has its own fenced business lease and heartbeat. Do
                # not cancel it (or mark a business cancellation) on transport loss.
                lost.set()
                logger.warning("Task dispatch heartbeat unavailable; delivery remains pending")
                return

    async def process_message(self, message_id, dispatch_id):
        """ACK only after durable disposition; storage failures leave the PEL intact."""
        dispatch_id = _dispatch_id(dispatch_id)
        if dispatch_id is None:
            await self.broker.ack(message_id)
            return
        claimed = await _call(self.store.take, dispatch_id, self.worker_id)
        if claimed["action"] in {"ack", "busy", "capacity"}:
            # A busy dispatch is repaired from PostgreSQL after the active lease;
            # ACKing a duplicate never determines completion of the actual job.
            await self.broker.ack(message_id)
            return
        if claimed["action"] != "execute":
            raise RuntimeError("unexpected dispatch claim action")
        token, job = claimed["token"], claimed["job"]
        done, lost = asyncio.Event(), asyncio.Event()
        heartbeat = asyncio.create_task(
            self._heartbeat(token, done, lost), name="datapilot-dispatch-heartbeat"
        )
        async with AsyncExitStack() as observation:
            delivery, disposition = None, None
            try:
                if job["status"] in TERMINAL or job["status"] == "blocked":
                    await _call(self.store.finish, token, job["status"], "queue_business_finished")
                else:
                    try:
                        scope = await _call(self._scope, job)
                    except SemanticError as error:
                        if error.code in RETRYABLE_CODES:
                            await _call(self.store.defer, token, error.code)
                        else:
                            await _call(self.store.reject, token, "queue_scope_revoked")
                    except Exception:
                        await _call(self.store.reject, token, "queue_scope_revoked")
                    else:
                        # Binding is reconstructed from PostgreSQL's claimed job
                        # and freshly authorized scope, never from Redis extras.
                        recorder = get_recorder(
                            getattr(self.store, "engine", None), job["query_id"], scope
                        )
                        delivery = await observation.enter_async_context(
                            recorder.aspan(
                                "delivery",
                                "dispatch_delivery",
                                dispatch_id=token["dispatch_id"],
                                claim_version=token["claim_version"],
                            )
                        )
                        try:
                            outcome = await self.service.resume(
                                str(job["query_id"]), scope, worker_mode=True
                            )
                        except SemanticError as error:
                            if error.code in RETRYABLE_CODES:
                                await _call(self.store.defer, token, error.code)
                                disposition = "delivery_deferred_ack"
                            else:
                                # Includes changed binding, blocked execution and
                                # invalid ciphertext; none authorizes another drive.
                                await _call(self.store.reject, token, "queue_resume_refused")
                                disposition = "delivery_rejected_ack"
                        except Exception:
                            await _call(self.store.reject, token, "queue_execution_unknown")
                            disposition = "delivery_rejected_ack"
                        else:
                            status = outcome.get("status") if type(outcome) is dict else None
                            code = outcome.get("code") if type(outcome) is dict else None
                            if type(status) is not str:
                                status = "unknown"
                            if type(code) is not str:
                                code = "queue_execution_unknown"
                            if status in TERMINAL or status == "blocked":
                                await _call(
                                    self.store.finish, token, status, "queue_business_finished"
                                )
                                disposition = "delivery_finished_ack"
                            elif code in RETRYABLE_CODES:
                                await _call(self.store.defer, token, code)
                                disposition = "delivery_deferred_ack"
                            else:
                                await _call(self.store.reject, token, "queue_execution_unknown")
                                disposition = "delivery_rejected_ack"
                # If renewal failed, settlement above still checks the SQL lease. A
                # successful fenced settlement is sufficient to ACK this message.
                await self.broker.ack(message_id)
                if delivery is not None:
                    # This says the delivery was settled and ACKed. A failed or
                    # blocked business task is not a failed queue delivery.
                    delivery.outcome("success", code=disposition)
            finally:
                done.set()
                await heartbeat

    async def _consume(self, message_id, dispatch_id):
        try:
            await self.process_message(message_id, dispatch_id)
        except Exception:
            # Never interpolate exceptions/payloads: they may contain private IO.
            logger.warning("Task delivery interrupted; durable state will decide recovery")

    async def _publisher(self, stop):
        while not stop.is_set():
            try:
                await self.publish_once()
            except Exception:
                logger.warning("Task outbox unavailable; publication will retry")
            await _pause(stop, self.poll_seconds)

    async def run(self, stop=None):
        """Stop claiming on a signal and drain active graphs without cancelling them."""
        stop = stop if stop is not None else asyncio.Event()
        active = set()
        publisher = asyncio.create_task(self._publisher(stop), name="datapilot-task-publisher")
        loop = asyncio.get_running_loop()
        reclaim_after = 0
        try:
            while not stop.is_set():
                active = {task for task in active if not task.done()}
                if len(active) >= self.concurrency:
                    await asyncio.wait(
                        active, timeout=self.poll_seconds, return_when=asyncio.FIRST_COMPLETED
                    )
                    continue
                try:
                    await self.broker.ensure()
                    if loop.time() >= reclaim_after:
                        messages = await self.broker.reclaim(self.worker_id)
                        reclaim_after = loop.time() + self.reclaim_seconds
                    else:
                        messages = []
                    if not messages and not stop.is_set():
                        messages = await self.broker.receive(self.worker_id, block_ms=1000)
                except Exception:
                    logger.warning("Task transport unavailable; receive will retry")
                    await _pause(stop, self.poll_seconds)
                    continue
                for message_id, dispatch_id in messages:
                    while len(active) >= self.concurrency and not stop.is_set():
                        await asyncio.wait(
                            active, timeout=self.poll_seconds, return_when=asyncio.FIRST_COMPLETED
                        )
                        active = {task for task in active if not task.done()}
                    if stop.is_set():
                        # Claimed but unstarted messages stay pending for recovery.
                        break
                    active.add(
                        asyncio.create_task(
                            self._consume(message_id, dispatch_id), name="datapilot-task-execution"
                        )
                    )
        finally:
            stop.set()
            await publisher
            if active:
                await asyncio.gather(*active)
