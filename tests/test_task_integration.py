"""Real PostgreSQL, Redis Streams and stdio MCP; provider HTTP is simulated.

Only the imported postgres fixture resets datapilot_test. Redis uses its fixed
datapilot_test stream without deleting keys or changing ACLs. The broker reads
only the project's queue credential; all model/access/vault secrets are fake and
live in the recovery fixture's isolated directory on D:.
"""

import asyncio
import json
from types import SimpleNamespace
from uuid import UUID, uuid4

import anyio
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from test_pending_write_order import verify_pending_write_order_integration
from test_postgres import postgres as postgres
from test_recovery_runtime import (
    FAKE_BEARER,
    assert_complete,
    operation,
    rows,
)
from test_recovery_runtime import (
    recovery_rig as recovery_rig,
)
from test_task_store import verify_task_store_integration

from datapilot.app import create_app
from datapilot.model.budget import BudgetLedger
from datapilot.persistence.schema_queries import query_runs
from datapilot.persistence.schema_recovery import analysis_jobs, analysis_operations, data_epoch
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.broker import StreamBroker
from datapilot.tasks.service import TaskService
from datapilot.tasks.store import MAX_DELIVERIES, QueueStore
from datapilot.tasks.worker import TaskWorker

pytestmark = pytest.mark.postgres


def test_pending_writes_precede_checkpoint_without_weakening_job_or_fence(postgres, tmp_path):
    assert all(verify_pending_write_order_integration(postgres, tmp_path).values())


@pytest.fixture
def queue_rig(recovery_rig, postgres):
    rig = recovery_rig
    rig.settings = rig.settings.model_copy(update={"queue_enabled": True})
    store = QueueStore(rig.engine)
    factories = rig.service()

    def admission(**options):
        return TaskService(
            rig.settings,
            rig.engine,
            store=store,
            model_factory=factories.model_factory,
            gateway_factory=factories.gateway_factory,
            **options,
        )

    def execution(**options):
        return DurablePlanningService(
            rig.settings,
            rig.engine,
            store=store,
            model_factory=factories.model_factory,
            gateway_factory=factories.gateway_factory,
            **options,
        )

    # Keep the project queue password in its original private file. This settings
    # object is passed only to StreamBroker, never to a model or MCP subprocess.
    transport = postgres["settings"].model_copy(
        update={"queue_enabled": True, "database_url": rig.settings.database_url}
    )
    return SimpleNamespace(
        rig=rig, store=store, admission=admission, execution=execution, transport=transport
    )


async def submit(queue):
    rig = queue.rig
    result = await queue.admission().start(rig.body, rig.scope, uuid4())
    assert result["status"] == "ready"
    assert result["dispatch"]["status"] == "pending"
    assert not rig.requests and not rig.tool_dispatches and not rig.gateways
    return result


def dispatch(queue, query_id):
    return queue.store.status(query_id, queue.rig.scope)


def make_ready(queue, dispatch_id):
    """Advance only this isolated test dispatch instead of sleeping for backoff."""
    with queue.rig.owner.begin() as connection:
        connection.execute(
            sa.update(task_dispatches)
            .where(task_dispatches.c.dispatch_id == UUID(str(dispatch_id)))
            .values(available_at=sa.func.clock_timestamp(), publish_after=sa.func.clock_timestamp())
        )


async def receive_target(broker, worker, dispatch_id):
    """ACK old deliveries after the fixture's DB reset; never delete shared keys."""
    expected = str(dispatch_id)
    for _ in range(300):
        messages = await broker.receive(worker.worker_id, block_ms=1)
        for message_id, actual in messages:
            if actual == expected:
                return message_id, actual
            await worker.process_message(message_id, actual)
        if not messages:
            break
    raise AssertionError("Expected isolated task dispatch was not delivered")


class AckRecorder:
    """Disposition-only tests retain real database claims and business state."""

    def __init__(self):
        self.acks = []

    async def ack(self, message_id):
        self.acks.append(message_id)


def test_http_202_commits_outbox_then_real_redis_worker_runs_real_mcp(queue_rig, monkeypatch):
    queue, rig = queue_rig, queue_rig.rig
    monkeypatch.setattr("datapilot.api.tasks.TaskService", lambda *_: queue.admission())
    app = create_app(rig.settings)
    key = str(uuid4())
    with TestClient(app) as client:
        headers = {"Authorization": "Bearer " + FAKE_BEARER, "Idempotency-Key": key}
        response = client.post(
            "/api/v1/tasks", headers=headers, json=rig.body.model_dump(mode="json")
        )
        assert response.status_code == 202
        admitted = response.json()
        assert admitted["execution"] == "independent_worker"
        assert admitted["dispatch"]["status"] == "pending"
        assert not rig.requests and not rig.tool_dispatches and not rig.gateways
        duplicate = client.post(
            "/api/v1/tasks", headers=headers, json=rig.body.model_dump(mode="json")
        )
        assert duplicate.status_code == 202 and duplicate.json() == admitted

    async def scenario():
        async with StreamBroker(queue.transport) as broker:
            assert broker.stream == "datapilot:tasks:v1:datapilot_test"
            assert await broker.ping()
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            assert await worker.publish_once() >= 1
            message = await receive_target(broker, worker, admitted["dispatch"]["dispatch_id"])
            await worker.process_message(*message)
            completed = await queue.admission().status(admitted["query_id"], rig.scope)
            assert_complete(rig, completed)
            assert completed["dispatch"]["status"] == "done"
            assert completed["dispatch"]["delivery_count"] == 1
            assert completed["dispatch"]["publish_count"] == 1

    anyio.run(scenario)


def test_two_real_redis_deliveries_concurrently_execute_once(queue_rig):
    queue, rig = queue_rig, queue_rig.rig
    rig.hold_initial = True

    async def scenario():
        admitted = await submit(queue)
        identifier = str(admitted["dispatch"]["dispatch_id"])
        async with StreamBroker(queue.transport) as broker:
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            other = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            await broker.publish(identifier)
            await broker.publish(identifier)
            first = await receive_target(broker, worker, identifier)
            second = await receive_target(broker, other, identifier)
            active = asyncio.create_task(worker.process_message(*first))
            try:
                assert await anyio.to_thread.run_sync(rig.initial_entered.wait, 10)
                await other.process_message(*second)
                assert len(rig.requests) == 1
                assert dispatch(queue, admitted["query_id"])["delivery_count"] == 1
            finally:
                rig.release_initial.set()
                await asyncio.gather(active)
            assert_complete(rig, await queue.admission().status(admitted["query_id"], rig.scope))

    anyio.run(scenario)


def test_xadd_before_outbox_mark_failure_republishes_without_duplicate_work(queue_rig, monkeypatch):
    queue, rig = queue_rig, queue_rig.rig

    async def scenario():
        admitted = await submit(queue)
        identifier = admitted["dispatch"]["dispatch_id"]
        async with StreamBroker(queue.transport) as broker:
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            original = queue.store.published

            def fail_mark(*_):
                raise RuntimeError("injected crash after XADD before SQL publication mark")

            with monkeypatch.context() as patch:
                patch.setattr(queue.store, "published", fail_mark)
                with pytest.raises(RuntimeError, match="injected crash"):
                    await worker.publish_once()
            assert dispatch(queue, admitted["query_id"])["publish_count"] == 0
            assert queue.store.published == original
            await worker.publish_once()
            for _ in range(2):
                await worker.process_message(*await receive_target(broker, worker, identifier))
            result = await queue.admission().status(admitted["query_id"], rig.scope)
            assert_complete(rig, result)
            assert result["dispatch"]["delivery_count"] == 1
            assert result["dispatch"]["publish_count"] == 1

    anyio.run(scenario)


def test_terminal_ack_failure_reclaims_real_pending_delivery_without_execution(
    queue_rig, monkeypatch
):
    queue, rig = queue_rig, queue_rig.rig

    async def scenario():
        admitted = await submit(queue)
        identifier = admitted["dispatch"]["dispatch_id"]
        async with StreamBroker(queue.transport) as broker:
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            await worker.publish_once()
            message = await receive_target(broker, worker, identifier)

            async def unavailable(_):
                raise SemanticError("queue_unavailable", "injected ACK failure", status=503)

            with monkeypatch.context() as patch:
                patch.setattr(broker, "ack", unavailable)
                with pytest.raises(SemanticError):
                    await worker.process_message(*message)
            completed = await queue.admission().status(admitted["query_id"], rig.scope)
            assert_complete(rig, completed)
            before = len(rig.requests), list(rig.tool_dispatches), len(rig.gateways)
            # XAUTOCLAIM proves failed XACK left an actual Redis PEL obligation.
            await asyncio.sleep(0.01)
            recovered = await broker.reclaim(str(uuid4()), min_idle_ms=1)
            assert message in recovered
            for delivery in recovered:
                await worker.process_message(*delivery)
            assert (len(rig.requests), rig.tool_dispatches, len(rig.gateways)) == before
            assert dispatch(queue, admitted["query_id"])["delivery_count"] == 1

    anyio.run(scenario)


def test_revoked_scope_is_read_again_before_first_model_or_tool(queue_rig):
    queue, rig = queue_rig, queue_rig.rig

    async def scenario():
        admitted = await submit(queue)
        rig.settings.semantic_access_file.write_text(
            json.dumps({"principals": []}), encoding="utf-8"
        )
        broker = AckRecorder()
        worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
        await worker.process_message("1-0", str(admitted["dispatch"]["dispatch_id"]))
        result = dispatch(queue, admitted["query_id"])
        assert result["status"] == "dead" and result["last_code"] == "queue_scope_revoked"
        assert broker.acks == ["1-0"]
        assert not rig.requests and not rig.tool_dispatches and not rig.gateways
        assert not rows(rig, analysis_operations, admitted["query_id"])

    anyio.run(scenario)


def test_retry_is_bounded_and_explicit_resume_preserves_deadline_and_bindings(queue_rig):
    queue, rig = queue_rig, queue_rig.rig
    calls = []

    class SafelyInterrupted:
        async def resume(self, query_id, scope, *, worker_mode=False):
            calls.append((query_id, scope, worker_mode))
            raise SemanticError(
                "recovery_storage_unavailable", "injected safe storage interruption", status=503
            )

    async def scenario():
        admitted = await submit(queue)
        query_id, identifier = admitted["query_id"], admitted["dispatch"]["dispatch_id"]
        original = queue.store.get(query_id, rig.scope)
        broker = AckRecorder()
        worker = TaskWorker(rig.settings, queue.store, broker, SafelyInterrupted())
        for attempt in range(1, MAX_DELIVERIES + 1):
            await worker.process_message(f"{attempt}-0", str(identifier))
            row = dispatch(queue, query_id)
            assert row["delivery_count"] == attempt
            assert row["status"] == ("dead" if attempt == MAX_DELIVERIES else "pending")
            if attempt < MAX_DELIVERIES:
                assert row["available_at"] > row["updated_at"]
                assert (row["available_at"] - row["updated_at"]).total_seconds() == 2**attempt
                # A duplicate before backoff expires does not spend a delivery.
                await worker.process_message(f"{attempt}-1", str(identifier))
                assert dispatch(queue, query_id)["delivery_count"] == attempt
                make_ready(queue, identifier)
        await worker.process_message("4-0", str(identifier))
        assert len(calls) == MAX_DELIVERIES
        resumed = await queue.admission().resume(query_id, rig.scope)
        assert resumed["dispatch"]["generation"] == 2
        assert resumed["dispatch"]["status"] == "pending"
        preserved = queue.store.get(query_id, rig.scope)
        for field in ("deadline", "binding_sha256", "data_version", "model_count", "tool_count"):
            assert preserved[field] == original[field]
        # Leave no live dispatch for subsequent publisher tests in this module.
        claim = queue.store.take(resumed["dispatch"]["dispatch_id"], uuid4())
        queue.store.reject(claim["token"], "mock_test_finished")
        assert not rig.requests and not rig.tool_dispatches

    anyio.run(scenario)


def test_unknown_provider_timeout_blocks_and_redis_duplicate_cannot_redispatch(queue_rig):
    queue, rig = queue_rig, queue_rig.rig
    rig.timeout = True

    async def scenario():
        admitted = await submit(queue)
        query_id, identifier = admitted["query_id"], admitted["dispatch"]["dispatch_id"]
        broker = AckRecorder()
        worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
        try:
            await worker.process_message("1-0", str(identifier))
            blocked = await queue.admission().status(query_id, rig.scope)
            assert blocked["status"] == "blocked"
            assert blocked["code"] == "model_execution_uncertain"
            assert blocked["dispatch"]["status"] == "blocked"
            assert blocked["budget"]["reserved_micro_cny"] > 0
            for number in range(2, 4):
                await worker.process_message(f"{number}-0", str(identifier))
            with pytest.raises(SemanticError) as refusal:
                await queue.admission().resume(query_id, rig.scope)
            assert refusal.value.code == "queue_not_resumable"
            assert len(rig.requests) == 1 and not rig.gateways and not rig.tool_dispatches
            assert dispatch(queue, query_id)["delivery_count"] == 1
        finally:
            fact = operation(rig, query_id, "model:initial")
            # MockTransport never contacted a supplier. Reconcile only its known
            # zero-use fixture reservation so other integration tests can run.
            if fact["model_call_id"] is not None:
                BudgetLedger(rig.engine).settle(
                    fact["model_call_id"],
                    actual_micro=0,
                    input_tokens=0,
                    output_tokens=0,
                    code="mock_http_zero_usage_reconciled",
                )

    anyio.run(scenario)


def test_transaction_rollback_after_dispatch_insert_leaves_no_job_or_outbox(queue_rig, monkeypatch):
    queue, rig = queue_rig, queue_rig.rig

    def counts():
        with rig.engine.connect() as connection:
            return tuple(
                connection.scalar(sa.select(sa.func.count()).select_from(table))
                for table in (analysis_jobs, query_runs, task_dispatches)
            )

    original = queue.store._on_created

    def inserted_then_crash(connection, row, scope):
        original(connection, row, scope)
        assert (
            connection.scalar(
                sa.select(sa.func.count())
                .select_from(task_dispatches)
                .where(task_dispatches.c.query_id == row["query_id"])
            )
            == 1
        )
        raise RuntimeError("injected interruption after outbox insertion before commit")

    before = counts()
    monkeypatch.setattr(queue.store, "_on_created", inserted_then_crash)
    with pytest.raises(RuntimeError, match="injected interruption"):
        anyio.run(queue.admission().start, rig.body, rig.scope, uuid4())
    assert counts() == before
    assert not rig.requests and not rig.gateways and not rig.tool_dispatches


def test_unknown_real_redis_uuid_is_acknowledged_without_creating_job(queue_rig):
    queue, rig = queue_rig, queue_rig.rig

    async def scenario():
        async with StreamBroker(queue.transport) as broker:
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            identifier = str(uuid4())
            await broker.publish(identifier)
            await worker.process_message(*await receive_target(broker, worker, identifier))
            assert queue.store.lookup(identifier) is None
            assert not rig.requests and not rig.gateways and not rig.tool_dispatches

    anyio.run(scenario)


@pytest.mark.parametrize("change", ["identity", "data_epoch"])
def test_changed_identity_or_epoch_refuses_queued_work_before_dispatch(queue_rig, change):
    queue, rig = queue_rig, queue_rig.rig

    async def scenario():
        admitted = await submit(queue)
        old_epoch = queue.store.data_version()
        try:
            if change == "identity":
                altered = rig.scope.model_copy(update={"principal_id": "changed-queued-identity"})
                with pytest.raises(SemanticError) as refusal:
                    await queue.admission().status(admitted["query_id"], altered)
                assert refusal.value.status == 404
                rig.settings.semantic_access_file.write_text(
                    json.dumps(
                        {
                            "principals": [
                                {"token": FAKE_BEARER, "scope": altered.model_dump(mode="json")}
                            ]
                        }
                    ),
                    encoding="utf-8",
                )
            else:
                with rig.owner.begin() as connection:
                    connection.execute(sa.update(data_epoch).values(version=old_epoch + 1))
            broker = AckRecorder()
            worker = TaskWorker(rig.settings, queue.store, broker, queue.execution())
            await worker.process_message("1-0", str(admitted["dispatch"]["dispatch_id"]))
            row = dispatch(queue, admitted["query_id"])
            assert row["status"] == "dead"
            assert row["last_code"] == (
                "queue_scope_revoked" if change == "identity" else "queue_resume_refused"
            )
            assert not rig.requests and not rig.gateways and not rig.tool_dispatches
            assert not rows(rig, analysis_operations, admitted["query_id"])
        finally:
            if change == "data_epoch":
                with rig.owner.begin() as connection:
                    connection.execute(sa.update(data_epoch).values(version=old_epoch))

    anyio.run(scenario)


def test_queue_store_privileges_and_fencing_against_real_postgres(postgres):
    result = verify_task_store_integration(postgres)
    assert all(result.values())
