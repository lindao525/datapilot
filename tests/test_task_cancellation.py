"""Cancellation contracts; provider HTTP is fake and PostgreSQL stays isolated."""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import anyio
import pytest
import sqlalchemy as sa
from test_postgres import postgres as postgres
from test_recovery_runtime import (
    assert_finished_once,
    operation,
    rows,
)
from test_recovery_runtime import (
    recovery_rig as recovery_rig,
)

from datapilot.persistence.schema_interactions import metadata, task_cancellations
from datapilot.persistence.schema_queries import query_events
from datapilot.persistence.schema_recovery import analysis_jobs, analysis_model_receipts, data_epoch
from datapilot.recovery.runtime import DurableRuntime
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import (
    InteractiveStore,
    TaskCancellationRequested,
    cancellation_dto,
    cancelled_result,
)


def test_cancellation_dto_and_safe_snapshot_keep_evidence_without_conclusion():
    now = datetime.now(UTC)
    assert cancellation_dto(None) == {
        "requested_at": None,
        "acknowledged_at": None,
        "state": "none",
    }
    assert cancellation_dto({"requested_at": now, "acknowledged_at": None})["state"] == "requested"
    assert cancellation_dto({"requested_at": now, "acknowledged_at": now})["state"] == "confirmed"
    previous = {
        "answer": {"summary": "not delivered"},
        "evidence": {"workflow": {"terminal": "completed"}},
    }
    result = cancelled_result(uuid4(), previous)
    assert "answer" not in result and result["error"]["code"] == "task_cancelled"
    assert result["evidence"]["workflow"]["terminal"] == "cancelled"
    assert previous["evidence"]["workflow"]["terminal"] == "completed"
    uncertain = cancelled_result(uuid4(), {"error": {"execution_uncertain": True}})
    assert uncertain["error"]["execution_uncertain"] is True


def test_interaction_schema_is_separate_and_followups_are_one_parent_per_child():
    assert set(metadata.tables) == {"platform.task_cancellations", "platform.task_followups"}
    assert list(metadata.tables["platform.task_followups"].primary_key.columns.keys()) == [
        "child_query_id"
    ]
    assert {
        fk.column.table.fullname for table in metadata.tables.values() for fk in table.foreign_keys
    } == {"platform.analysis_jobs"}


def test_cancellation_is_control_flow_and_legacy_store_guard_is_optional():
    runner = object.__new__(DurableRuntime)
    with pytest.raises(TaskCancellationRequested):
        runner.failure(None, TaskCancellationRequested())
    runner.store = object()
    anyio.run(runner.check_cancelled)


async def _enqueue(rig, store):
    service = rig.service(store=store)
    result = await service.start(rig.body, rig.scope, uuid4(), enqueue=True)
    return service, result


@pytest.mark.postgres
def test_queued_cancel_is_immediate_scoped_idempotent_and_zero_external_calls(recovery_rig):
    rig = recovery_rig
    store = InteractiveStore(rig.engine)
    service, queued = anyio.run(_enqueue, rig, store)
    query_id = queued["query_id"]
    hidden_scope = rig.scope.model_copy(update={"principal_id": "another-principal"})
    with pytest.raises(SemanticError) as hidden:
        store.request_cancel(query_id, hidden_scope)
    assert hidden.value.status == 404
    first = store.request_cancel(query_id, rig.scope)
    result = anyio.run(service.status, query_id, rig.scope)
    assert first["state"] == "confirmed"
    assert result["status"] == result["result"]["status"] == "cancelled"
    assert store.request_cancel(query_id, rig.scope) == first
    assert store.cancellation(query_id, rig.scope) == first
    delivery = store.status(query_id, rig.scope)
    assert store.take(delivery["dispatch_id"], uuid4())["action"] == "ack"
    assert not rig.requests and not rig.gateways and not rig.tool_dispatches
    events = rows(rig, query_events, query_id)
    assert sum(row["code"] == "cancel_requested" for row in events) == 1
    assert_finished_once(rig, result)


@pytest.mark.postgres
def test_active_cancel_drains_model_receipt_then_confirms_without_next_call(recovery_rig):
    rig = recovery_rig
    rig.hold_initial = True
    store = InteractiveStore(rig.engine)

    async def scenario():
        service, queued = await _enqueue(rig, store)
        task = asyncio.create_task(service.resume(queued["query_id"], rig.scope))
        try:
            assert await anyio.to_thread.run_sync(rig.initial_entered.wait, 5)
            pending = await anyio.to_thread.run_sync(
                store.request_cancel, queued["query_id"], rig.scope
            )
            assert pending["state"] == "requested" and not task.done()
            assert (
                await anyio.to_thread.run_sync(store.request_cancel, queued["query_id"], rig.scope)
                == pending
            )
        finally:
            rig.release_initial.set()
        return await task

    result = anyio.run(scenario)
    assert result["status"] == "cancelled"
    assert len(rig.requests) == 1 and not rig.gateways and not rig.tool_dispatches
    assert result["budget"]["known_cost_micro_cny"] == 180
    assert result["budget"]["reserved_micro_cny"] == 0
    fact = operation(rig, result["query_id"], "model:initial")
    assert fact["status"] == "succeeded" and fact["encrypted_result"]
    assert len(rows(rig, analysis_model_receipts, result["query_id"])) == 1
    assert store.cancellation(result["query_id"], rig.scope)["state"] == "confirmed"
    assert_finished_once(rig, result)


@pytest.mark.postgres
def test_cancel_between_operation_and_budget_binding_rolls_back_without_http(recovery_rig):
    rig = recovery_rig
    store = InteractiveStore(rig.engine)

    async def hook(name, metadata):
        if name == "model_operation_prepared":
            await anyio.to_thread.run_sync(store.request_cancel, metadata["query_id"], rig.scope)

    async def scenario():
        service = rig.service(store=store, hook=hook)
        queued = await service.start(rig.body, rig.scope, uuid4(), enqueue=True)
        return await service.resume(queued["query_id"], rig.scope)

    result = anyio.run(scenario)
    assert result["status"] == "cancelled"
    assert not rig.requests and not rig.tool_dispatches
    assert result["budget"]["known_cost_micro_cny"] == 0
    assert result["budget"]["reserved_micro_cny"] == 0
    fact = operation(rig, result["query_id"], "model:initial")
    assert fact["status"] == "failed" and fact["model_call_id"] is None
    assert not rows(rig, analysis_model_receipts, result["query_id"])
    assert_finished_once(rig, result)


@pytest.mark.postgres
def test_finalize_race_uses_intent_and_terminal_cancel_never_rewrites_history(recovery_rig):
    rig = recovery_rig
    store = InteractiveStore(rig.engine)
    _, queued = anyio.run(_enqueue, rig, store)
    query_id = queued["query_id"]
    job = store.get(query_id, rig.scope)
    token = store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])["token"]
    assert store.request_cancel(query_id, rig.scope)["state"] == "requested"
    result = store.finalize(
        token, rig.scope, {"query_id": query_id, "status": "completed", "answer": "discard"}
    )
    assert result["status"] == "cancelled" and "answer" not in result
    before = rows(rig, query_events, query_id)
    assert store.request_cancel(query_id, rig.scope)["state"] == "confirmed"
    assert rows(rig, query_events, query_id) == before
    assert store.finalize(token, rig.scope, result) == result
    with pytest.raises(SemanticError):
        store.begin_operation(token, "after-cancel", "tool", "a" * 64)

    _, completed = anyio.run(_enqueue, rig, store)
    other = store.get(completed["query_id"], rig.scope)
    other_token = store.claim(
        other["query_id"], rig.scope, other["binding_sha256"], other["data_version"]
    )["token"]
    store.finalize(
        other_token, rig.scope, {"query_id": completed["query_id"], "status": "completed"}
    )
    assert store.request_cancel(other["query_id"], rig.scope)["state"] == "none"


@pytest.mark.postgres
def test_expired_running_cancel_revokes_fence_and_new_operation_guard_has_no_budget(recovery_rig):
    rig = recovery_rig
    store = InteractiveStore(rig.engine)
    _, queued = anyio.run(_enqueue, rig, store)
    job = store.get(queued["query_id"], rig.scope)
    token = store.claim(job["query_id"], rig.scope, job["binding_sha256"], job["data_version"])[
        "token"
    ]
    store.request_cancel(job["query_id"], rig.scope)
    with pytest.raises(TaskCancellationRequested):
        store.begin_operation(token, "prevented", "model", "a" * 64, 500)
    assert store.get(job["query_id"], rig.scope)["model_count"] == 0
    with rig.owner.begin() as connection:
        connection.execute(
            sa.update(analysis_jobs)
            .where(analysis_jobs.c.query_id == UUID(queued["query_id"]))
            .values(lease_until=datetime.now(UTC) - timedelta(seconds=1))
        )
    assert store.request_cancel(job["query_id"], rig.scope)["state"] == "confirmed"
    assert store.get(job["query_id"], rig.scope)["fence"] == token.fence + 1
    with pytest.raises(SemanticError) as stale:
        store.finish_operation(token, "prevented", None)
    assert stale.value.code == "recovery_lease_lost"
    assert len(rows(rig, task_cancellations, queued["query_id"])) == 1


@pytest.mark.postgres
def test_changed_epoch_allows_only_cancellation_publication_with_current_lease(recovery_rig):
    rig = recovery_rig
    store = InteractiveStore(rig.engine)
    _, queued = anyio.run(_enqueue, rig, store)
    query_id = queued["query_id"]
    job = store.get(query_id, rig.scope)
    token = store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])["token"]
    with rig.owner.begin() as connection:
        old_epoch = connection.scalar(sa.select(data_epoch.c.version))
        connection.execute(sa.update(data_epoch).values(version=old_epoch + 1))
    try:
        success = {"query_id": query_id, "status": "completed", "answer": "must not publish"}
        with pytest.raises(SemanticError) as denied:
            store.finalize(token, rig.scope, success)
        assert denied.value.code == "recovery_data_changed"
        assert store.request_cancel(query_id, rig.scope)["state"] == "requested"
        with pytest.raises(SemanticError) as stale:
            store.finalize(replace(token, fence=token.fence + 1), rig.scope, success)
        assert stale.value.code == "recovery_lease_lost"
        with pytest.raises(SemanticError) as operation_denied:
            store.begin_operation(token, "epoch-after-cancel", "tool", "a" * 64)
        assert operation_denied.value.code == "recovery_data_changed"
        result = store.finalize(token, rig.scope, success)
        assert result["status"] == "cancelled" and "answer" not in result
        assert store.cancellation(query_id, rig.scope)["state"] == "confirmed"
        assert_finished_once(rig, anyio.run(rig.service(store=store).status, query_id, rig.scope))
    finally:
        with rig.owner.begin() as connection:
            connection.execute(sa.update(data_epoch).values(version=old_epoch))


@pytest.mark.postgres
def test_live_cancel_after_epoch_change_drains_financial_receipt_and_confirms(recovery_rig):
    rig = recovery_rig
    rig.hold_initial = True
    store = InteractiveStore(rig.engine)

    async def scenario():
        service, queued = await _enqueue(rig, store)
        task = asyncio.create_task(service.resume(queued["query_id"], rig.scope))
        old_epoch = None
        try:
            assert await anyio.to_thread.run_sync(rig.initial_entered.wait, 5)
            with rig.owner.begin() as connection:
                old_epoch = connection.scalar(sa.select(data_epoch.c.version))
                connection.execute(sa.update(data_epoch).values(version=old_epoch + 1))
            pending = await anyio.to_thread.run_sync(
                store.request_cancel, queued["query_id"], rig.scope
            )
            assert pending["state"] == "requested" and not task.done()
            rig.release_initial.set()
            return await task
        finally:
            rig.release_initial.set()
            try:
                if not task.done():
                    await task
            finally:
                if old_epoch is not None:
                    with rig.owner.begin() as connection:
                        connection.execute(sa.update(data_epoch).values(version=old_epoch))

    result = anyio.run(scenario)
    assert result["status"] == "cancelled" and "answer" not in result["result"]
    assert result["result"]["error"]["execution_uncertain"] is True
    assert len(rig.requests) == 1 and not rig.gateways and not rig.tool_dispatches
    receipts = rows(rig, analysis_model_receipts, result["query_id"])
    assert len(receipts) == 1 and receipts[0]["actual_micro"] == 180
    # Epoch invalidation forbids adopting analysis output into the operation;
    # its existing reservation is retained rather than reinterpreted as free.
    assert result["budget"]["reserved_micro_cny"] > 0
    assert store.cancellation(result["query_id"], rig.scope)["state"] == "confirmed"
    assert_finished_once(rig, result)
