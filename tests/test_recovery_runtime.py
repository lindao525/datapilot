"""Real PostgreSQL/LangGraph/stdio recovery; only provider HTTP is simulated.

The imported fixture resets only datapilot_test. Every key and bearer below is a
test value, never copied from developer credentials. No real provider is contacted.
"""

import asyncio
import json
from collections import Counter
from datetime import date
from threading import Event
from types import SimpleNamespace
from uuid import UUID, uuid4

import anyio
import httpx2
import pytest
import sqlalchemy as sa
from pydantic import SecretStr
from test_model_provider import envelope
from test_postgres import postgres as postgres

from datapilot.analysis.plans import TaskInput
from datapilot.mcp_client.factory import create_gateway
from datapilot.model.budget import BudgetLedger
from datapilot.model.provider import ModelService
from datapilot.persistence.local import local_url
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_checkpoints,
    analysis_jobs,
    analysis_model_receipts,
    analysis_operations,
    data_epoch,
)
from datapilot.persistence.schema_tools import call_events
from datapilot.recovery.crypto import Vault
from datapilot.recovery.runtime import RecoveryInterrupted
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.catalog import CURRENT_VERSION, digest
from datapilot.semantic.errors import SemanticError

pytestmark = pytest.mark.postgres
FAKE_KEY = "mock-recovery-http-key-not-a-provider-credential"
FAKE_BEARER = "mock-recovery-bearer-never-a-user-token-" + "t" * 32
REFERENCE = date(2026, 10, 23)


def step(identifier, *, month=9, depends_on=()):
    return {
        "step_id": identifier,
        "tool": "query_metrics",
        "depends_on": list(depends_on),
        "request": {
            "catalog_version": CURRENT_VERSION,
            "metrics": ["net_sales"],
            "period": {
                "kind": "calendar_month",
                "start": f"2026-{month:02d}-01",
                "end": f"2026-{month + 1:02d}-01",
            },
            "group_by": ["channel"],
        },
    }


class InterruptOnce:
    def __init__(self, name, *, op_key=None):
        self.name, self.op_key, self.hits = name, op_key, 0

    async def __call__(self, name, metadata):
        if name == self.name and (self.op_key is None or metadata.get("op_key") == self.op_key):
            self.hits += 1
            if self.hits == 1:
                raise RecoveryInterrupted("mock_process_interrupted")


@pytest.fixture
def recovery_rig(postgres, tmp_path, gateway_scope):
    """Fresh fake secrets and counters survive constructing a replacement service."""
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    (secrets / "model-local.json").write_text(
        json.dumps({"host": "https://dashscope.aliyuncs.com", "api_key": FAKE_KEY}),
        encoding="utf-8",
    )
    access = secrets / "semantic-access.json"
    access.write_text(
        json.dumps(
            {"principals": [{"token": FAKE_BEARER, "scope": gateway_scope.model_dump(mode="json")}]}
        ),
        encoding="utf-8",
    )
    Vault.prepare(tmp_path)
    original = postgres["settings"]
    settings = original.model_copy(
        update={
            "data_dir": tmp_path,
            "environment": "test",
            "model_enabled": True,
            "database_enabled": True,
            "semantic_access_file": access,
            "database_url": SecretStr(
                local_url(original, "app", "datapilot_test").render_as_string(hide_password=False)
            ),
            "analytics_database_url": SecretStr(
                local_url(original, "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    rig = SimpleNamespace(
        settings=settings,
        engine=postgres["engines"]["app"],
        owner=postgres["engines"]["owner"],
        scope=gateway_scope,
        requests=[],
        gateways=[],
        tool_dispatches=[],
        steps=[step("s1")],
        timeout=False,
        hold_initial=False,
        initial_entered=Event(),
        release_initial=Event(),
        body=TaskInput(question="2026年9月按渠道查询净销售额", reference_date=REFERENCE),
    )

    def handler(request):
        body = json.loads(request.content)
        context = json.loads(body["input"]["messages"][1]["content"])["execution_context"]
        rig.requests.append(context)
        if rig.timeout:
            raise httpx2.ReadTimeout(
                "simulated provider timeout; no supplier charge", request=request
            )
        if context["phase"] == "initial":
            if rig.hold_initial:
                rig.initial_entered.set()
                if not rig.release_initial.wait(timeout=10):
                    raise httpx2.ReadTimeout(
                        "simulated held HTTP exceeded its test deadline", request=request
                    )
            decision = {"outcome": "plan", "steps": rig.steps, "clarification": None}
        else:
            outcome = "continue" if context["pending_steps"] else "complete"
            decision = {"outcome": outcome, "steps": [], "clarification": None}
        return httpx2.Response(200, json=envelope(json.dumps(decision)))

    def model_factory(settings, engine):
        return ModelService(settings, engine, transport=httpx2.MockTransport(handler))

    def gateway_factory(settings, scope, engine):
        gateway = create_gateway(settings, scope, engine)
        original_call = gateway.call
        number = len(rig.gateways)
        rig.gateways.append(gateway)

        async def tracked_call(name, arguments):
            rig.tool_dispatches.append((number, name))
            return await original_call(name, arguments)

        gateway.call = tracked_call
        return gateway

    def service(**options):
        return DurablePlanningService(
            settings,
            rig.engine,
            model_factory=model_factory,
            gateway_factory=gateway_factory,
            **options,
        )

    rig.service = service
    return rig


def rows(rig, table, query_id):
    with rig.engine.connect() as connection:
        return [
            dict(row)
            for row in connection.execute(
                sa.select(table).where(table.c.query_id == UUID(query_id))
            ).mappings()
        ]


def operation(rig, query_id, key):
    return next(row for row in rows(rig, analysis_operations, query_id) if row["op_key"] == key)


def assert_finished_once(rig, result):
    query_id = result["query_id"]
    events = rows(rig, query_events, query_id)
    assert sum(event["stage"] == "finished" for event in events) == 1
    runs = rows(rig, query_runs, query_id)
    assert len(runs) == 1 and runs[0]["finished_at"] is not None
    assert runs[0]["result"] == result["result"]


def assert_complete(rig, result, *, models=2, tools=2):
    assert result["status"] == "completed", result
    assert result["result"]["status"] == "completed"
    assert result["result"]["answer"]["is_synthetic"] is True
    assert result["result"]["evidence"]["workflow"]["checkpointed"] is True
    assert result["budget"] == {
        "model_attempts": models,
        "tool_attempts": tools,
        "known_cost_micro_cny": models * 180,
        "reserved_micro_cny": 0,
    }
    assert Counter(context["phase"] for context in rig.requests) == {
        "initial": 1,
        "review": models - 1,
    }
    business = Counter(name for _, name in rig.tool_dispatches if name != "get_catalog")
    assert business == {"plan_metrics": tools // 2, "query_metrics": tools // 2}
    assert all(gateway.cleanup_ok for gateway in rig.gateways)
    facts = rows(rig, analysis_operations, result["query_id"])
    assert len(facts) == models + tools
    assert all(row["status"] == "succeeded" for row in facts)
    assert len(rows(rig, analysis_model_receipts, result["query_id"])) == models
    assert rows(rig, analysis_checkpoints, result["query_id"])
    assert_finished_once(rig, result)


def test_static_checkpoint_resumes_new_service_without_repeating_completed_step(recovery_rig):
    rig = recovery_rig
    rig.steps = [step("s1", month=8), step("s2", depends_on=("s1",))]
    rig.body = TaskInput(question="2026年8月与9月分别按渠道查询净销售额", reference_date=REFERENCE)
    paused = anyio.run(rig.service(pause_after=["execute"]).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended" and paused["code"] == "checkpoint_pause"
    assert paused["result"] is None
    assert paused["budget"]["model_attempts"] == 1
    assert paused["budget"]["tool_attempts"] == 2
    completed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert completed["fence"] == paused["fence"] + 1
    assert_complete(rig, completed, models=3, tools=4)
    attempts = sorted(rows(rig, analysis_attempts, paused["query_id"]), key=lambda r: r["fence"])
    assert [attempt["status"] for attempt in attempts] == ["suspended", "completed"]
    assert completed["result"]["evidence"]["completed_steps"] == ["s1", "s2"]


def test_financial_receipt_committed_before_node_checkpoint_is_adopted(recovery_rig):
    rig = recovery_rig
    fault = InterruptOnce("model_receipt_saved", op_key="model:initial")
    paused = anyio.run(rig.service(hook=fault).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended" and fault.hits == 1
    fact = operation(rig, paused["query_id"], "model:initial")
    assert fact["status"] == "dispatching" and fact["encrypted_result"] is None
    receipts = rows(rig, analysis_model_receipts, paused["query_id"])
    assert len(receipts) == 1 and receipts[0]["actual_micro"] == 180
    assert receipts[0]["model_call_id"] == fact["model_call_id"]
    with rig.engine.connect() as connection:
        financial = (
            connection.execute(
                sa.select(model_calls).where(model_calls.c.call_id == fact["model_call_id"])
            )
            .mappings()
            .one()
        )
    assert financial["state"] == "settled" and financial["actual_micro"] == 180
    completed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert_complete(rig, completed)
    adopted = operation(rig, paused["query_id"], "model:initial")
    assert adopted["model_call_id"] == fact["model_call_id"]
    assert adopted["encrypted_result"] == receipts[0]["encrypted_result"]
    assert completed["result"]["evidence"]["model_calls"][0]["model_call_id"] == str(
        fact["model_call_id"]
    )


def test_tool_result_committed_before_checkpoint_uses_cache_on_new_stdio_connection(recovery_rig):
    rig = recovery_rig
    fault = InterruptOnce("tool_result_saved", op_key="tool:s1:query_metrics")
    paused = anyio.run(rig.service(hook=fault).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended" and fault.hits == 1
    saved = operation(rig, paused["query_id"], "tool:s1:query_metrics")
    assert saved["status"] == "succeeded" and saved["encrypted_result"]
    assert len(rig.gateways) == 1
    completed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert_complete(rig, completed)
    assert len(rig.gateways) == 2
    assert [name for number, name in rig.tool_dispatches if number == 1] == ["get_catalog"]
    assert operation(rig, paused["query_id"], "tool:s1:query_metrics") == saved
    # Verify the append-only client journal agrees with the observing wrapper.
    with rig.engine.connect() as connection:
        calls = (
            connection.execute(
                sa.select(call_events).where(
                    call_events.c.client_call_id.in_(
                        [
                            row["client_call_id"]
                            for row in rows(rig, analysis_operations, paused["query_id"])
                            if row["kind"] == "tool"
                        ]
                    ),
                    call_events.c.phase == "finished",
                )
            )
            .mappings()
            .all()
        )
    assert Counter(call["tool"] for call in calls) == {"plan_metrics": 1, "query_metrics": 1}
    assert all(call["dispatched"] and not call["uncertain"] for call in calls)


def test_terminal_checkpoint_publishes_once_and_idempotency_is_bound(recovery_rig):
    rig = recovery_rig
    key = uuid4()
    fault = InterruptOnce("before_finalize")
    paused = anyio.run(rig.service(hook=fault).start, rig.body, rig.scope, key)
    assert paused["status"] == "suspended" and paused["result"] is None and fault.hits == 1
    before = len(rig.requests), list(rig.tool_dispatches), len(rig.gateways)
    completed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert_complete(rig, completed)
    assert (len(rig.requests), rig.tool_dispatches, len(rig.gateways)) == before
    duplicate = anyio.run(rig.service().start, rig.body, rig.scope, key)
    assert duplicate == completed
    assert anyio.run(rig.service().resume, paused["query_id"], rig.scope) == completed
    assert_finished_once(rig, completed)
    changed = rig.body.model_copy(update={"question": "2026年8月按渠道查询净销售额"})
    with pytest.raises(SemanticError) as conflict:
        anyio.run(rig.service().start, changed, rig.scope, key)
    assert conflict.value.code == "recovery_idempotency_conflict"
    changed_scope = rig.scope.model_copy(update={"dimension_ids": frozenset({"channel"})})
    with pytest.raises(SemanticError) as conflict:
        anyio.run(rig.service().start, rig.body, changed_scope, key)
    assert conflict.value.code == "recovery_idempotency_conflict"
    assert (len(rig.requests), rig.tool_dispatches, len(rig.gateways)) == before


def test_data_change_during_creation_binding_window_rolls_back_entire_job(recovery_rig):
    rig = recovery_rig
    normal_service = rig.service()
    original_epoch = normal_service.store.data_version()
    binding_calls = []

    def counts():
        with rig.engine.connect() as connection:
            return tuple(
                connection.scalar(sa.select(sa.func.count()).select_from(table))
                for table in (analysis_jobs, query_runs)
            )

    def binding_then_mutation(body, scope, vault):
        binding = normal_service._binding(body, scope, vault)
        with rig.owner.begin() as connection:
            # The real statement trigger advances the epoch even for zero rows;
            # this simulates the race without changing any product business value.
            changed = connection.execute(
                sa.text("UPDATE retail.products SET name=name WHERE false")
            )
            assert changed.rowcount == 0
        binding_calls.append(binding)
        return binding

    before = counts()
    with pytest.raises(SemanticError) as changed:
        anyio.run(
            rig.service(binding_factory=binding_then_mutation).start,
            rig.body,
            rig.scope,
            uuid4(),
        )
    assert changed.value.code == "recovery_data_changed"
    assert changed.value.status == 409
    assert len(binding_calls) == 1
    assert normal_service.store.data_version() == original_epoch + 1
    assert counts() == before
    assert not rig.requests and not rig.gateways and not rig.tool_dispatches


@pytest.mark.parametrize("change", ["data_epoch", "runtime_version", "scope"])
def test_resume_refuses_changed_bindings_before_any_new_dispatch(recovery_rig, change):
    rig = recovery_rig
    paused = anyio.run(rig.service(pause_after=["execute"]).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended"
    before = len(rig.requests), list(rig.tool_dispatches), len(rig.gateways)
    service, scope, expected = rig.service(), rig.scope, "recovery_binding_changed"
    old_epoch = None
    if change == "data_epoch":
        with rig.owner.begin() as connection:
            old_epoch = connection.scalar(sa.select(data_epoch.c.version))
            connection.execute(sa.update(data_epoch).values(version=old_epoch + 1))
        expected = "recovery_data_changed"
    elif change == "runtime_version":
        normal_binding = service._binding(rig.body, rig.scope, Vault(rig.settings.data_dir))
        service.binding_factory = lambda *_args: (
            normal_binding | {"graph": "mock-incompatible-graph-version"}
        )
    else:
        scope = rig.scope.model_copy(update={"dimension_ids": frozenset({"channel"})})
        expected = "recovery_not_found"
    try:
        with pytest.raises(SemanticError) as refusal:
            anyio.run(service.resume, paused["query_id"], scope)
        assert refusal.value.code == expected
        assert (len(rig.requests), rig.tool_dispatches, len(rig.gateways)) == before
        assert anyio.run(rig.service().status, paused["query_id"], rig.scope) == paused
    finally:
        if old_epoch is not None:
            with rig.owner.begin() as connection:
                connection.execute(sa.update(data_epoch).values(version=old_epoch))


def test_original_absolute_deadline_survives_resume_and_blocks_next_model_call(recovery_rig):
    rig = recovery_rig
    paused = anyio.run(rig.service(pause_after=["execute"]).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended"
    with rig.owner.begin() as connection:
        connection.execute(
            sa.update(analysis_jobs)
            .where(analysis_jobs.c.query_id == UUID(paused["query_id"]))
            .values(deadline=sa.func.clock_timestamp() - sa.text("INTERVAL '1 second'"))
        )
    before = len(rig.requests), list(rig.tool_dispatches)
    failed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert failed["status"] == "failed", failed
    assert failed["result"]["error"]["code"] == "recovery_deadline_exceeded"
    assert failed["result"]["answer"] is None
    assert failed["budget"]["model_attempts"] == 1
    assert failed["budget"]["tool_attempts"] == 2
    assert (len(rig.requests), rig.tool_dispatches) == before
    assert_finished_once(rig, failed)


def test_prepared_model_operation_without_financial_reservation_is_safely_claimed(recovery_rig):
    rig = recovery_rig
    fault = InterruptOnce("model_operation_prepared", op_key="model:initial")
    paused = anyio.run(rig.service(hook=fault).start, rig.body, rig.scope, uuid4())
    assert paused["status"] == "suspended" and fault.hits == 1
    prepared = operation(rig, paused["query_id"], "model:initial")
    assert prepared["status"] == "dispatching" and prepared["model_call_id"] is None
    assert prepared["encrypted_result"] is None and prepared["reservation_micro"] > 0
    assert paused["budget"] == {
        "model_attempts": 1,
        "tool_attempts": 0,
        "known_cost_micro_cny": 0,
        "reserved_micro_cny": prepared["reservation_micro"],
    }
    assert not rig.requests and not rig.gateways
    assert not rows(rig, analysis_model_receipts, paused["query_id"])
    completed = anyio.run(rig.service().resume, paused["query_id"], rig.scope)
    assert_complete(rig, completed)
    claimed = operation(rig, paused["query_id"], "model:initial")
    assert claimed["model_call_id"] is not None
    assert claimed["attempt_id"] == UUID(completed["attempt_id"])
    assert claimed["fence"] == completed["fence"] == prepared["fence"] + 1
    assert claimed["reservation_micro"] == prepared["reservation_micro"]


def test_late_receipt_survives_old_fence_without_allowing_stale_business_commit(recovery_rig):
    rig = recovery_rig
    rig.hold_initial = True
    key = uuid4()

    async def scenario():
        old_worker = asyncio.create_task(rig.service().start(rig.body, rig.scope, key))
        try:
            assert await anyio.to_thread.run_sync(rig.initial_entered.wait, 10)
            with rig.owner.connect() as connection:
                job = (
                    connection.execute(
                        sa.select(analysis_jobs).where(
                            analysis_jobs.c.principal_id == rig.scope.principal_id,
                            analysis_jobs.c.idem_sha256 == digest(str(key)),
                        )
                    )
                    .mappings()
                    .one()
                )
            query_id = str(job["query_id"])
            initial = operation(rig, query_id, "model:initial")
            call_id = initial["model_call_id"]
            assert call_id is not None and initial["status"] == "dispatching"
            assert not rows(rig, analysis_model_receipts, query_id)
            with rig.engine.connect() as connection:
                assert (
                    connection.scalar(
                        sa.select(model_calls.c.state).where(model_calls.c.call_id == call_id)
                    )
                    == "reserved"
                )
            with rig.owner.begin() as connection:
                connection.execute(
                    sa.update(analysis_jobs)
                    .where(analysis_jobs.c.query_id == job["query_id"])
                    .values(lease_until=sa.func.clock_timestamp() - sa.text("INTERVAL '1 second'"))
                )
            blocked = await rig.service().resume(query_id, rig.scope)
            assert blocked["status"] == "blocked" and blocked["result"] is None
            assert blocked["code"] == "model_execution_uncertain"
            assert blocked["fence"] == job["fence"] + 1
            assert blocked["budget"]["model_attempts"] == 1
            assert blocked["budget"]["tool_attempts"] == 0
            assert blocked["budget"]["reserved_micro_cny"] == initial["reservation_micro"]
            assert len(rig.requests) == 1 and not rig.gateways
            assert not rows(rig, analysis_model_receipts, query_id)

            rig.release_initial.set()
            with pytest.raises(SemanticError) as stale:
                await old_worker
            assert stale.value.code == "recovery_lease_lost"
            receipts = rows(rig, analysis_model_receipts, query_id)
            assert len(receipts) == 1
            assert receipts[0]["model_call_id"] == call_id
            assert receipts[0]["status"] == "succeeded" and receipts[0]["actual_micro"] == 180
            with rig.engine.connect() as connection:
                financial = (
                    connection.execute(
                        sa.select(model_calls).where(model_calls.c.call_id == call_id)
                    )
                    .mappings()
                    .one()
                )
            assert financial["state"] == "settled" and financial["actual_micro"] == 180
            # A global financial fact may commit after ownership changed; the old
            # worker cannot accept it as a business operation or publish an answer.
            assert operation(rig, query_id, "model:initial") == initial
            assert await rig.service().status(query_id, rig.scope) == blocked

            completed = await rig.service().resume(query_id, rig.scope)
            assert_complete(rig, completed)
            assert completed["fence"] == blocked["fence"] + 1
            adopted = operation(rig, query_id, "model:initial")
            assert adopted["model_call_id"] == call_id
            assert adopted["encrypted_result"] == receipts[0]["encrypted_result"]
            attempts = sorted(rows(rig, analysis_attempts, query_id), key=lambda row: row["fence"])
            assert [attempt["status"] for attempt in attempts] == [
                "abandoned",
                "blocked",
                "completed",
            ]
            assert [attempt["fence"] for attempt in attempts] == [1, 2, 3]
        finally:
            rig.release_initial.set()
            # Always consume the old task, including when an earlier assertion
            # fails, so a test failure cannot abandon a live mock HTTP worker.
            await asyncio.gather(old_worker, return_exceptions=True)

    anyio.run(scenario)


def test_unknown_mock_http_timeout_freezes_budget_and_never_redispatches(recovery_rig):
    rig = recovery_rig
    rig.timeout = True
    blocked = anyio.run(rig.service().start, rig.body, rig.scope, uuid4())
    query_id = blocked["query_id"]
    initial = operation(rig, query_id, "model:initial")
    try:
        assert blocked["status"] == "blocked", blocked
        assert blocked["code"] == "model_execution_uncertain"
        assert blocked["result"] is None
        assert blocked["budget"]["model_attempts"] == 1
        assert blocked["budget"]["tool_attempts"] == 0
        assert blocked["budget"]["reserved_micro_cny"] == initial["reservation_micro"] > 0
        assert initial["status"] == "uncertain" and initial["model_call_id"] is not None
        assert BudgetLedger(rig.engine).snapshot()["blocked"]
        for _ in range(2):
            repeated = anyio.run(rig.service().resume, query_id, rig.scope)
            assert repeated["status"] == "blocked"
            assert repeated["budget"] == blocked["budget"]
            assert repeated["fence"] > blocked["fence"]
        assert len(rig.requests) == 1 and not rig.gateways
        assert len(rows(rig, analysis_operations, query_id)) == 1
        assert len(rows(rig, analysis_model_receipts, query_id)) == 1
    finally:
        # This transport never reached a supplier and incurred no fee. Explicit
        # zero-use reconciliation prevents this isolated test's mock uncertainty
        # from freezing later tests. Never infer zero usage for a real timeout.
        if initial["model_call_id"] is not None:
            BudgetLedger(rig.engine).settle(
                initial["model_call_id"],
                actual_micro=0,
                input_tokens=0,
                output_tokens=0,
                code="mock_http_zero_usage_reconciled",
            )
