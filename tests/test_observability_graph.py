"""Execution telemetry observes actual graph/claim/delivery without paid or network IO."""

import asyncio
import json
from copy import deepcopy
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from test_analysis_service import PRIVATE_TEXT, Harness
from test_planning import Harness as PlanningHarness
from test_planning import state_for
from test_task_worker import deliver, dependencies

from datapilot.analysis import dynamic, service
from datapilot.analysis.state import ExecutionContext
from datapilot.observability import current_recorder
from datapilot.observability.recorder import Recorder
from datapilot.recovery import service as recovery
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks import worker as worker_module


class MemorySpans:
    def __init__(self, fail=None):
        self.rows = []
        self.fail = fail

    def begin(self, values):
        if self.fail == "begin":
            raise RuntimeError(PRIVATE_TEXT)
        self.rows.append(deepcopy(values))
        return True

    def finish(self, span_id, values):
        if self.fail == "finish":
            raise RuntimeError(PRIVATE_TEXT)
        row = next(row for row in self.rows if row["span_id"] == span_id)
        row.update(deepcopy(values))
        return True


def install(monkeypatch, store):
    calls = []

    def recorder(engine, query_id, scope, **refs):
        calls.append((query_id, scope, refs))
        return Recorder(query_id, scope, store, **refs)

    for module in (service, dynamic, recovery, worker_module):
        monkeypatch.setattr(module, "get_recorder", recorder)
    return calls


def test_real_nested_graph_links_actual_nodes_without_state_fields(monkeypatch, gateway_scope):
    spans = MemorySpans()
    install(monkeypatch, spans)
    harness = Harness(gateway_scope)
    result = harness.run()
    rows = spans.rows
    attempt = next(row for row in rows if row["kind"] == "attempt")
    nodes = [row for row in rows if row["kind"] == "node"]
    assert [row["name"] for row in nodes] == result["evidence"]["workflow"]["visited_nodes"]
    assert len({row["span_id"] for row in nodes}) == len(nodes)
    assert all(row["trace_id"] == attempt["query_id"].hex for row in rows)
    tools = next(row for row in nodes if row["name"] == "tools")
    for row in nodes:
        parent = tools if row["name"] in {"semantic_plan", "query_metrics", "answer"} else attempt
        assert row["parent_span_id"] == parent["span_id"]
        assert row["status"] == "success" and row["duration_ms"] >= 0
    assert harness.journal.finished[0] == json.loads(json.dumps(result))
    assert "trace_id" not in result and "span_id" not in result["evidence"]
    assert len(harness.model.calls) == 1
    assert current_recorder().trace_id is None


def test_returned_failure_marks_execution_and_attempt_but_terminal_marker_succeeds(
    monkeypatch, gateway_scope
):
    spans = MemorySpans()
    install(monkeypatch, spans)
    harness = Harness(gateway_scope, overrides={"plan_metrics": RuntimeError(PRIVATE_TEXT)})
    result = harness.run()
    by_name = {row["name"]: row for row in spans.rows}
    assert result["status"] == "failed"
    assert by_name["semantic_plan"]["status"] == "failed"
    assert by_name["tools"]["status"] == "failed"
    assert by_name["analysis_attempt"]["status"] == "failed"
    assert by_name["failed"]["status"] == "success"
    assert PRIVATE_TEXT not in repr(spans.rows)
    assert len(harness.model.calls) == 1


@pytest.mark.parametrize("failure", ["begin", "finish"])
def test_observer_storage_failure_never_reexecutes_or_changes_delivery(
    monkeypatch, gateway_scope, failure
):
    spans = MemorySpans(fail=failure)
    install(monkeypatch, spans)
    harness = Harness(gateway_scope)
    result = harness.run()
    assert result["status"] == "completed"
    assert len(harness.model.calls) == 1
    assert [name for name, _ in harness.gateways[0].calls] == ["plan_metrics", "query_metrics"]
    assert len(harness.journal.finished) == 1


def test_dynamic_graph_records_one_span_per_visit_and_keeps_planning_evidence(
    monkeypatch, gateway_scope
):
    spans = MemorySpans()
    install(monkeypatch, spans)
    harness = PlanningHarness(gateway_scope)
    result = harness.run()
    nodes = [row for row in spans.rows if row["kind"] == "node"]
    assert [row["name"] for row in nodes] == result["evidence"]["workflow"]["visited_nodes"]
    assert all(row["status"] == "success" for row in nodes)
    assert len(harness.model.calls) == 2 and len(harness.journal.finished) == 1
    assert "trace_id" not in repr(result) and "parent_span_id" not in repr(result)


@pytest.mark.parametrize("status", ["completed", "failed", "suspended", "blocked", "cancelled"])
def test_recovery_attempt_only_after_real_claim_uses_persisted_outcome(
    monkeypatch, gateway_scope, status
):
    spans = MemorySpans()
    calls = install(monkeypatch, spans)
    token = SimpleNamespace(query_id=uuid4(), attempt_id=uuid4(), fence=3)
    events = []

    def claim(*args):
        assert not spans.rows and not calls
        events.append("claim")
        return {"token": token}

    instance = object.__new__(recovery.DurablePlanningService)
    instance.engine = object()
    instance.store = SimpleNamespace(claim=claim, data_version=lambda: "v1")

    async def claimed(actual_token, *args, **kwargs):
        assert actual_token is token and events == ["claim"]
        await kwargs["observation"].enter_async_context(
            kwargs["recorder"].aspan("attempt", "analysis_attempt")
        )
        assert current_recorder().trace_id == token.query_id.hex
        return {"status": status, "code": "old_diagnostic"}

    instance._drive_claimed = claimed
    result = anyio.run(instance._drive, {"query_id": token.query_id}, None, gateway_scope, None, {})
    assert result == {"status": status, "code": "old_diagnostic"}
    assert len(spans.rows) == 1
    row = spans.rows[0]
    assert row["attempt_id"] == token.attempt_id and row["fence"] == 3
    assert row["status"] == ("success" if status == "completed" else status)
    assert row["code"] == status


def test_failed_claim_does_not_fabricate_attempt(monkeypatch, gateway_scope):
    spans = MemorySpans()
    calls = install(monkeypatch, spans)
    instance = object.__new__(recovery.DurablePlanningService)
    instance.engine = object()

    def claim(*args):
        raise SemanticError("recovery_busy", "busy", status=409)

    instance.store = SimpleNamespace(claim=claim, data_version=lambda: "v1")
    with pytest.raises(SemanticError):
        anyio.run(instance._drive, {"query_id": uuid4()}, None, gateway_scope, None, {})
    assert not spans.rows and not calls


def test_real_durable_topology_records_one_layer_of_nodes(monkeypatch, gateway_scope):
    spans = MemorySpans()
    install(monkeypatch, spans)
    initial = state_for(gateway_scope)

    class Runtime:
        async def step(self, label, state):
            status = "failed"
            return state.model_copy(update={"status": status, "visited": (*state.visited, label)})

    async def run():
        rec = Recorder(initial.query_id, gateway_scope, spans)
        async with rec.aspan("attempt", "analysis_attempt"):
            return await recovery.durable_graph().ainvoke(
                initial.model_dump(mode="json"),
                context=ExecutionContext(Runtime()),
                config={"callbacks": []},
            )

    result = anyio.run(run)
    nodes = [row for row in spans.rows if row["kind"] == "node"]
    assert [row["name"] for row in nodes] == list(result["visited"]) == ["plan_initial", "failed"]
    assert [row["status"] for row in nodes] == ["failed", "success"]


@pytest.mark.parametrize(
    "business,expected_code",
    [
        ({"status": "failed"}, "delivery_finished_ack"),
        ({"status": "suspended", "code": "checkpoint_pause"}, "delivery_deferred_ack"),
        ({"status": "suspended", "code": "unsafe"}, "delivery_rejected_ack"),
    ],
)
def test_worker_reconstructs_trace_from_claimed_job_and_distinguishes_ack_disposition(
    monkeypatch, gateway_scope, business, expected_code
):
    spans = MemorySpans()
    calls = install(monkeypatch, spans)
    worker, store, _, resume, events = dependencies(gateway_scope)
    resume.result = business
    deliver(worker)
    row = spans.rows[0]
    assert len(calls) == 1 and calls[0][0] == store.job["query_id"]
    assert calls[0][1] == gateway_scope
    assert row["trace_id"] == store.job["query_id"].hex
    assert row["dispatch_id"] == store.token["dispatch_id"]
    assert row["claim_version"] == store.token["claim_version"]
    assert row["status"] == "success" and row["code"] == expected_code
    assert events[-1] == ("ack", "1-0")


def test_worker_unauthorized_delivery_has_no_fabricated_scope_or_span(monkeypatch, gateway_scope):
    spans = MemorySpans()
    calls = install(monkeypatch, spans)
    worker, store, _, _, events = dependencies(gateway_scope)
    store.job["scope_sha256"] = digest({"forged": True})
    deliver(worker)
    assert not spans.rows and not calls
    assert events[-2:] == [("reject", "queue_scope_revoked"), ("ack", "1-0")]


def test_worker_failed_settlement_remains_pending_and_failed_span(monkeypatch, gateway_scope):
    spans = MemorySpans()
    install(monkeypatch, spans)
    worker, store, _, _, events = dependencies(gateway_scope)
    store.settlement_error = RuntimeError(PRIVATE_TEXT)
    with pytest.raises(RuntimeError):
        deliver(worker)
    assert all(event[0] != "ack" for event in events)
    assert spans.rows[0]["status"] == "failed"
    assert PRIVATE_TEXT not in repr(spans.rows)


def test_cancellation_propagates_through_recovery_attempt(monkeypatch, gateway_scope):
    spans = MemorySpans()
    install(monkeypatch, spans)
    token = SimpleNamespace(query_id=uuid4(), attempt_id=uuid4(), fence=1)
    instance = object.__new__(recovery.DurablePlanningService)
    instance.engine = object()
    instance.store = SimpleNamespace(claim=lambda *args: {"token": token}, data_version=lambda: "v")

    async def cancelled(*args, **kwargs):
        await kwargs["observation"].enter_async_context(
            kwargs["recorder"].aspan("attempt", "analysis_attempt")
        )
        raise asyncio.CancelledError

    instance._drive_claimed = cancelled
    with pytest.raises(asyncio.CancelledError):
        anyio.run(instance._drive, {"query_id": token.query_id}, None, gateway_scope, None, {})
    assert spans.rows[0]["status"] == "cancelled"


@pytest.mark.parametrize("kind", ["analysis", "planning"])
def test_observer_begin_cancellation_still_runs_existing_business_finalizer(
    monkeypatch, gateway_scope, kind
):
    harness = Harness(gateway_scope) if kind == "analysis" else PlanningHarness(gateway_scope)
    spans = MemorySpans()

    async def run():
        with anyio.CancelScope() as cancellation:

            def recorder(engine, query_id, scope):
                cancellation.cancel()
                return Recorder(query_id, scope, spans)

            target = service if kind == "analysis" else dynamic
            monkeypatch.setattr(target, "get_recorder", recorder)
            if kind == "analysis":
                from test_analysis_service import REFERENCE_DATE

                from datapilot.analysis.models import QueryInput

                body = QueryInput(question="查询九月销售额", reference_date=REFERENCE_DATE)
            else:
                body = harness.body
            await harness.service.run(body, gateway_scope)

    anyio.run(run)
    assert len(harness.journal.finished) == 1
    assert harness.journal.finished[0]["status"] == "cancelled"
    assert not harness.model.calls and not harness.gateways


def test_observer_begin_cancellation_after_claim_preserves_worker_suspend(
    monkeypatch, gateway_scope
):
    token = SimpleNamespace(query_id=uuid4(), attempt_id=uuid4(), fence=1)
    instance = object.__new__(recovery.DurablePlanningService)
    instance.engine = instance.settings = object()
    instance.model_factory = instance.gateway_factory = instance.journal = instance.hook = None
    events = []
    instance.store = SimpleNamespace(
        claim=lambda *args: {"token": token},
        data_version=lambda: "v1",
        suspend=lambda actual, code: events.append((actual, code)),
    )
    monkeypatch.setattr(recovery, "FencedPostgresSaver", lambda *args: None)
    monkeypatch.setattr(recovery, "DurableRuntime", lambda *args, **kwargs: object())

    async def run():
        with anyio.CancelScope() as cancellation:

            def recorder(engine, query_id, scope, **refs):
                cancellation.cancel()
                return Recorder(query_id, scope, MemorySpans(), **refs)

            monkeypatch.setattr(recovery, "get_recorder", recorder)
            await instance._drive(
                {"query_id": token.query_id}, None, gateway_scope, None, {}, worker_mode=True
            )

    anyio.run(run)
    assert events == [(token, "worker_shutdown")]
