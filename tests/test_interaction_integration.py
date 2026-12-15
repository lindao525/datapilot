"""Real PostgreSQL interaction history and MCP; only provider HTTP is simulated.

The shared fixture resets only datapilot_test. These tests never use Redis or
real provider credentials. Parent clarification snapshots are finalized through
the real fenced store, then child execution uses the real LangGraph/MCP chain.
"""

import json
from functools import partial
from uuid import UUID, uuid4

import anyio
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError
from sqlalchemy.sql.dml import Insert
from test_postgres import postgres as postgres
from test_recovery_runtime import FAKE_BEARER, assert_complete, rows
from test_recovery_runtime import recovery_rig as recovery_rig

from datapilot.analysis.plans import TaskInput
from datapilot.app import create_app
from datapilot.persistence.schema_interactions import task_cancellations, task_followups
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_jobs,
    analysis_operations,
)
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import InteractiveStore
from datapilot.tasks.reader import TaskReader
from datapilot.tasks.service import TaskService

pytestmark = pytest.mark.postgres


@pytest.fixture
def interaction_rig(recovery_rig):
    rig = recovery_rig
    rig.settings.queue_enabled = True
    rig.scope = rig.scope.model_copy(update={"principal_id": "interaction-" + uuid4().hex})
    rig.settings.semantic_access_file.write_text(
        json.dumps(
            {
                "principals": [
                    {
                        "token": FAKE_BEARER,
                        "scope": rig.scope.model_dump(mode="json"),
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    factories = rig.service()
    rig.store = InteractiveStore(rig.engine)
    rig.tasks = TaskService(
        rig.settings,
        rig.engine,
        store=rig.store,
        model_factory=factories.model_factory,
        gateway_factory=factories.gateway_factory,
    )
    return rig


def admit(rig, *, body=None, scope=None, key=None):
    return anyio.run(rig.tasks.start, body or rig.body, scope or rig.scope, key or uuid4())


def terminal_parent(rig, *, status="clarification_required", body=None):
    queued = admit(rig, body=body)
    query_id = queued["query_id"]
    job = rig.store.get(query_id, rig.scope)
    claim = rig.store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])
    result = {"query_id": query_id, "status": status}
    if status == "clarification_required":
        result["clarification"] = "请选择指标口径和时间范围"
    rig.store.finalize(claim["token"], rig.scope, result)
    return query_id


def clarify(rig, parent, answer="净销售额，2026年9月", key=None, scope=None):
    return anyio.run(rig.tasks.clarify, parent, scope or rig.scope, answer, key or uuid4())


def parent_ledger(rig, query_id):
    return {
        table.fullname: rows(rig, table, query_id)
        for table in (analysis_jobs, query_runs, query_events, analysis_operations, task_dispatches)
    }


def counts(rig):
    with rig.engine.connect() as connection:
        return {
            table.fullname: connection.scalar(sa.select(sa.func.count()).select_from(table))
            for table in (analysis_jobs, query_runs, query_events, task_dispatches, task_followups)
        }


def test_clarification_child_executes_real_mcp_and_leaves_parent_ledger_unchanged(interaction_rig):
    rig = interaction_rig
    parent = terminal_parent(rig)
    original = parent_ledger(rig, parent)
    status = anyio.run(rig.tasks.status, parent, rig.scope)
    assert status["status"] == "completed"
    assert status["result"]["status"] == "clarification_required"
    assert status["question"] == rig.body.question
    assert status["reference_date"] == rig.body.reference_date.isoformat()
    assert not rig.requests and not rig.tool_dispatches
    key = uuid4()
    child = clarify(rig, parent, key=key)
    child_id = child["query_id"]
    assert child_id != parent and child["parent_query_id"] == parent
    assert child["status"] == "ready" and child["dispatch"]["status"] == "pending"
    assert child["reference_date"] == status["reference_date"]
    job = rig.store.get(child_id, rig.scope)
    restored = rig.tasks.input_body(job, rig.scope)
    assert restored.question == f"原问题：{rig.body.question}\n补充说明：净销售额，2026年9月"
    assert restored.reference_date == rig.body.reference_date
    assert restored.limits == rig.body.limits and restored.mode == rig.body.mode
    before_repeat = counts(rig)
    assert clarify(rig, parent, key=key) == child
    assert counts(rig) == before_repeat
    completed = anyio.run(rig.service(store=rig.store).resume, child_id, rig.scope)
    assert_complete(rig, completed)
    section = completed["result"]["answer"]["sections"][0]["answer"]
    assert section["totals"]["net_sales"]["value"] == 25000
    assert section["totals"]["net_sales"]["unit"] == "CNY_cent"
    public = anyio.run(rig.tasks.status, child_id, rig.scope)
    assert public["parent_query_id"] == parent
    assert public["question"] == restored.question
    assert not {"encrypted_body", "binding", "scope_sha256", "request_sha256"} & public.keys()
    assert parent_ledger(rig, parent) == original


def test_clarification_idempotency_is_bound_to_answer_and_parent(interaction_rig):
    rig = interaction_rig
    first_parent, second_parent = terminal_parent(rig), terminal_parent(rig)
    key = uuid4()
    first = clarify(rig, first_parent, key=key)
    before = counts(rig)
    for parent, answer in (
        (first_parent, "另一项指标"),
        (second_parent, "净销售额，2026年9月"),
    ):
        with pytest.raises(SemanticError) as error:
            clarify(rig, parent, answer=answer, key=key)
        assert error.value.status == 409
        assert error.value.code == "recovery_idempotency_conflict"
        assert counts(rig) == before
    with rig.engine.connect() as connection:
        links = (
            connection.execute(
                sa.select(task_followups).where(
                    task_followups.c.child_query_id == UUID(first["query_id"])
                )
            )
            .mappings()
            .all()
        )
    assert len(links) == 1 and str(links[0]["parent_query_id"]) == first_parent
    assert not rig.requests and not rig.tool_dispatches


def test_clarification_gates_parent_business_status_and_scope_before_admission(interaction_rig):
    rig = interaction_rig
    ready = admit(rig)["query_id"]
    unsupported = terminal_parent(rig, status="unsupported")
    parent = terminal_parent(rig)
    before = counts(rig)
    for source in (ready, unsupported):
        with pytest.raises(SemanticError) as error:
            clarify(rig, source)
        assert (error.value.code, error.value.status) == ("task_not_clarification", 409)
    for replacement in (
        {"principal_id": "interaction-stranger"},
        {"org_id": "org_background"},
        {"metric_ids": frozenset({"net_sales"})},
        {"label": "changed scope digest"},
    ):
        hidden = rig.scope.model_copy(update=replacement)
        with pytest.raises(SemanticError) as error:
            clarify(rig, parent, scope=hidden)
        assert error.value.status == 404
    assert counts(rig) == before and not rig.requests and not rig.gateways


def test_clarification_combined_question_byte_limit_rolls_back_admission(interaction_rig):
    rig = interaction_rig
    body = TaskInput(
        question="数" * 500, reference_date=rig.body.reference_date, limits=rig.body.limits
    )
    parent = terminal_parent(rig, body=body)
    before = counts(rig)
    with pytest.raises(SemanticError) as error:
        clarify(rig, parent, answer="据" * 200)
    assert (error.value.code, error.value.status) == ("clarification_too_long", 422)
    assert counts(rig) == before
    assert not rig.requests and not rig.tool_dispatches


def test_parent_link_failure_rolls_back_child_job_journal_and_outbox(interaction_rig, monkeypatch):
    rig = interaction_rig
    parent = terminal_parent(rig)
    original = parent_ledger(rig, parent)
    before = counts(rig)
    execute = Connection.execute
    hits = []

    def interrupt_link(connection, statement, *args, **kwargs):
        if isinstance(statement, Insert) and statement.table.name == "task_followups":
            hits.append(True)
            raise RuntimeError("simulated child relation insert interruption")
        return execute(connection, statement, *args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(Connection, "execute", interrupt_link)
        with pytest.raises(RuntimeError, match="simulated child relation"):
            clarify(rig, parent)
    assert hits == [True]
    assert counts(rig) == before and parent_ledger(rig, parent) == original
    assert not rig.requests and not rig.tool_dispatches


def test_listing_decrypts_only_owned_queue_jobs_and_uses_scoped_keyset_cursor(interaction_rig):
    rig = interaction_rig
    ids = [admit(rig)["query_id"] for _ in range(3)]
    foreign = rig.scope.model_copy(update={"principal_id": "interaction-other-owner"})
    foreign_id = admit(rig, scope=foreign)["query_id"]
    # A durable job without an outbox is deliberately absent from queue history.
    durable = anyio.run(partial(rig.service().start, enqueue=True), rig.body, rig.scope, uuid4())
    rig.settings.model_enabled = False
    rig.settings.queue_enabled = False

    async def page(before=None):
        return await rig.tasks.list(rig.scope, limit=2, before=before)

    statements = []

    def observe(_connection, _cursor, statement, _parameters, _context, _executemany):
        statements.append(statement.upper())

    sa.event.listen(rig.engine, "before_cursor_execute", observe)
    try:
        first = anyio.run(page)
        second = anyio.run(page, UUID(first["next_cursor"]))
    finally:
        sa.event.remove(rig.engine, "before_cursor_execute", observe)
    assert statements and not any("FOR UPDATE" in statement for statement in statements)
    assert any("REPEATABLE READ READ ONLY" in statement for statement in statements)
    assert [item["query_id"] for item in first["items"]] == list(reversed(ids[1:]))
    assert first["next_cursor"] == ids[1]
    visible_ids = {item["query_id"] for item in first["items"] + second["items"]}
    assert visible_ids == set(ids) and second["next_cursor"] is None
    assert foreign_id not in visible_ids and durable["query_id"] not in visible_ids
    for item in first["items"]:
        assert item["question"] == rig.body.question
        assert item["reference_date"] == rig.body.reference_date.isoformat()
        assert item["parent_query_id"] is None
        assert not {"encrypted_body", "binding", "scope_sha256"} & item.keys()
    with pytest.raises(SemanticError) as error:
        anyio.run(page, UUID(foreign_id))
    assert error.value.status == 404
    with pytest.raises(SemanticError) as error:
        anyio.run(rig.tasks.status, foreign_id, rig.scope)
    assert error.value.status == 404
    assert not rig.requests and not rig.tool_dispatches


def test_terminal_sse_replay_returns_incremental_events_without_executing_again(
    interaction_rig, monkeypatch
):
    rig = interaction_rig
    query_id = terminal_parent(rig)
    reader = TaskReader(rig.engine)
    initial = reader.events(query_id, rig.scope)
    sequences = [event["sequence"] for event in initial["events"]]
    assert len(sequences) == 2 and sequences == sorted(set(sequences))
    baseline = parent_ledger(rig, query_id)
    app = create_app(rig.settings.model_copy(update={"database_enabled": False}))
    monkeypatch.setattr("datapilot.api.tasks.TaskService", lambda *_args: rig.tasks)
    headers = {"Authorization": "Bearer " + FAKE_BEARER}
    with TestClient(app, raise_server_exceptions=False) as client:
        app.state.db_engine = rig.engine
        try:
            response = client.get(
                f"/api/v1/tasks/{query_id}/events?after=0",
                headers=headers | {"Last-Event-ID": str(sequences[0])},
            )
            assert response.status_code == 200
            assert response.headers["cache-control"] == "no-store"
            assert "text/event-stream" in response.headers["content-type"]
            assert "event: snapshot\n" in response.text and "event: done\n" in response.text
            assert f"id: {sequences[-1]}\n" in response.text
            assert f"id: {sequences[0]}\n" not in response.text
            tail = client.get(
                f"/api/v1/tasks/{query_id}/events?after={sequences[-1]}", headers=headers
            )
            assert tail.status_code == 200 and "event: done\n" in tail.text
            assert "event: progress\n" not in tail.text
            assert FAKE_BEARER not in response.text + tail.text
        finally:
            app.state.db_engine = None
    assert parent_ledger(rig, query_id) == baseline
    assert not rig.requests and not rig.tool_dispatches


def test_followup_relation_is_append_only_and_analytics_role_cannot_read_it(
    interaction_rig, postgres
):
    rig = interaction_rig
    parent = terminal_parent(rig)
    child = clarify(rig, parent)
    child_id = UUID(child["query_id"])
    for statement in (
        sa.update(task_followups)
        .where(task_followups.c.child_query_id == child_id)
        .values(parent_query_id=uuid4()),
        sa.delete(task_followups).where(task_followups.c.child_query_id == child_id),
    ):
        with pytest.raises(DBAPIError) as error:
            with rig.engine.begin() as connection:
                connection.execute(statement)
        assert error.value.orig.sqlstate == "42501"
    with pytest.raises(DBAPIError) as error:
        with postgres["engines"]["reader"].begin() as connection:
            connection.exec_driver_sql("SET TRANSACTION READ WRITE")
            connection.execute(sa.select(task_followups))
    assert error.value.orig.sqlstate == "42501"
    assert anyio.run(rig.tasks.status, child["query_id"], rig.scope)["parent_query_id"] == parent


def test_legacy_resume_cannot_claim_queue_task_or_bypass_pending_cancel(
    interaction_rig, monkeypatch
):
    rig = interaction_rig
    query_id = admit(rig)["query_id"]
    # This is the legacy JobStore-backed service, with the fixture's fake HTTP
    # provider transport retained so a regression can never contact a supplier.
    legacy = rig.service()
    app = create_app(rig.settings.model_copy(update={"database_enabled": False}))
    monkeypatch.setattr("datapilot.api.recovery.DurablePlanningService", lambda *_args: legacy)
    headers = {"Authorization": "Bearer " + FAKE_BEARER}

    def ledger():
        return parent_ledger(rig, query_id) | {
            "attempts": rows(rig, analysis_attempts, query_id),
            "cancellation": rows(rig, task_cancellations, query_id),
        }

    def assert_refused(client):
        before = ledger()
        with pytest.raises(SemanticError) as error:
            anyio.run(legacy.resume, query_id, rig.scope)
        assert (error.value.code, error.value.status) == ("task_worker_required", 409)
        response = client.post(f"/api/v1/analysis-jobs/{query_id}/resume", headers=headers, json={})
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "task_worker_required"
        assert FAKE_BEARER not in response.text
        # Rejection precedes any fence, attempt, budget, outbox, cancellation or
        # query-history mutation, including abandoning an expired old attempt.
        assert ledger() == before
        assert not rig.requests and not rig.gateways and not rig.tool_dispatches

    with TestClient(app, raise_server_exceptions=False) as client:
        app.state.db_engine = rig.engine
        try:
            assert_refused(client)
            assert rows(rig, analysis_attempts, query_id) == []
            job = rig.store.get(query_id, rig.scope)
            rig.store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])
            assert rig.store.request_cancel(query_id, rig.scope)["state"] == "requested"
            # Simulate only this isolated test task's worker lease expiring.
            with rig.owner.begin() as connection:
                connection.execute(
                    sa.update(analysis_jobs)
                    .where(analysis_jobs.c.query_id == UUID(query_id))
                    .values(lease_until=sa.func.clock_timestamp() - sa.text("INTERVAL '1 second'"))
                )
            assert_refused(client)
            assert len(rows(rig, analysis_attempts, query_id)) == 1
            assert rig.store.cancellation(query_id, rig.scope)["state"] == "requested"
        finally:
            app.state.db_engine = None
