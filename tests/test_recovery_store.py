"""Recovery ledger contracts; PostgreSQL acceptance is run by the shared harness."""

from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from datapilot.analysis.journal import QueryJournal
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_jobs,
    analysis_model_receipts,
    analysis_operations,
    data_epoch,
    metadata,
)
from datapilot.recovery.store import DEFAULT_LIMITS, JobStore, LeaseToken, _limits
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope


def _scope():
    return TrustedScope(
        principal_id="recovery-" + uuid4().hex[:16],
        label="恢复测试",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )


def _create(store, scope, **changes):
    values = dict(
        idem_sha="a" * 64,
        request_sha="b" * 64,
        binding={"graph": "v14", "mode": "intent", "reference_date": "2026-10-23"},
        encrypted_body="opaque-ciphertext",
        limits={},
        data_version=0,
    )
    values.update(changes)
    return store.create_or_get(scope, **values)


@pytest.mark.parametrize(
    "changes",
    [
        {"idem_sha": "key"},
        {"request_sha": "A" * 64},
        {"binding": []},
        {"encrypted_body": ""},
        {"encrypted_body": {}},
        {"data_version": -1},
        {"data_version": True},
        {"limits": {"max_model_calls": 9}},
        {"limits": {"max_cost_micro_cny": True}},
        {"limits": {"unbounded": 1}},
        {"binding": {"mode": "auto"}},
        {"binding": {"reference_date": "bad"}},
    ],
)
def test_invalid_create_never_opens_database(changes):
    with pytest.raises(SemanticError) as error:
        _create(JobStore(None), _scope(), **changes)
    assert error.value.code == "recovery_invalid_input"


def test_limits_retain_full_job_bounds():
    assert _limits({}) == DEFAULT_LIMITS
    assert _limits({"max_model_calls": 2})["max_tool_calls"] == 12
    with pytest.raises(SemanticError):
        _limits({"max_tool_calls": 0})


def test_storage_error_does_not_disclose_driver_message():
    class Unavailable:
        def begin(self):
            raise SQLAlchemyError("password=must-never-escape")

    with pytest.raises(SemanticError) as error:
        JobStore(Unavailable()).data_version()
    assert error.value.code == "recovery_storage_unavailable"
    assert "password" not in str(error.value.public())


@pytest.mark.parametrize("version", [0, 42, None])
def test_epoch_uses_narrow_owner_function_without_app_update_permission(version):
    class Connection:
        def scalar(self, statement):
            assert "platform.lock_data_epoch()" in str(statement)
            assert statement._for_update_arg is None
            return version

    if version is None:
        with pytest.raises(SemanticError) as error:
            JobStore._epoch(Connection())
        assert error.value.code == "recovery_storage_unavailable"
    else:
        assert JobStore._epoch(Connection()) == version


def test_schema_idempotency_excludes_mutable_scope():
    unique = [c for c in analysis_jobs.constraints if isinstance(c, sa.UniqueConstraint)]
    assert [tuple(c.columns.keys()) for c in unique] == [("principal_id", "org_id", "idem_sha256")]
    assert set(metadata.tables) == {
        "platform.analysis_jobs",
        "platform.analysis_attempts",
        "platform.analysis_operations",
        "platform.analysis_checkpoints",
        "platform.analysis_pending_writes",
        "platform.analysis_event_keys",
        "platform.data_epoch",
        "platform.analysis_model_receipts",
    }


def test_tokens_cannot_be_mutated():
    token = LeaseToken(uuid4(), "p", "o", "a" * 64, uuid4(), 1, "b" * 64, 0)
    with pytest.raises(FrozenInstanceError):
        token.fence = 2


@pytest.mark.parametrize(
    "change",
    [
        {"fence": 2},
        {"attempt_id": uuid4()},
        {"principal_id": "other"},
        {"scope_sha256": "f" * 64},
        {"binding_sha256": "f" * 64},
        {"data_version": 2},
    ],
)
def test_guard_rejects_stale_or_cross_owner_token(change):
    now = datetime.now(UTC)
    token = LeaseToken(uuid4(), "p", "o", "a" * 64, uuid4(), 1, "b" * 64, 0)
    row = {
        **vars(token),
        "status": "running",
        "deadline": now + timedelta(minutes=1),
        "lease_until": now + timedelta(seconds=30),
    }

    class Result:
        def mappings(self):
            return self

        def one_or_none(self):
            return row

    class Connection:
        def execute(self, statement):
            assert statement._for_update_arg is not None
            return Result()

    store = JobStore(None)
    store._clock = lambda _: now
    store._epoch = lambda _: 0
    with pytest.raises(SemanticError) as error:
        store._checked(Connection(), replace(token, **change))
    assert error.value.code == "recovery_lease_lost"


@pytest.mark.parametrize(
    "scenario,expected",
    [
        ("expired_lease", "recovery_lease_lost"),
        ("expired_deadline", None),
        ("deadline_admission", "recovery_deadline_exceeded"),
        ("changed_epoch", "recovery_data_changed"),
        ("management_changed_epoch", None),
    ],
)
def test_guards_distinguish_business_commits_from_management(scenario, expected):
    now = datetime.now(UTC)
    token = LeaseToken(uuid4(), "p", "o", "a" * 64, uuid4(), 1, "b" * 64, 0)
    row = {
        **vars(token),
        "status": "running",
        "deadline": now - timedelta(seconds=1),
        "lease_until": now + timedelta(seconds=30),
    }
    if scenario == "expired_lease":
        row["lease_until"] = now

    class Result:
        def mappings(self):
            return self

        def one_or_none(self):
            return row

    class Connection:
        def execute(self, _):
            return Result()

    store = JobStore(None)
    store._clock = lambda _: now
    store._epoch = lambda _: int(scenario in {"changed_epoch", "management_changed_epoch"})

    def action():
        return store._checked(
            Connection(),
            token,
            deadline=scenario == "deadline_admission",
            epoch=scenario != "management_changed_epoch",
        )

    if expected:
        with pytest.raises(SemanticError) as error:
            action()
        assert error.value.code == expected
    else:
        assert action()["fence"] == 1


@pytest.mark.parametrize(
    "change,accepted",
    [
        ({}, True),
        ({"model_call_id": uuid4()}, False),
        ({"kind": "tool"}, False),
        ({"status": "uncertain"}, False),
        ({"status": "succeeded"}, False),
        ({"input_sha256": "e" * 64}, False),
    ],
)
def test_reclaim_requires_proven_unreserved_model_operation(change, accepted):
    token = LeaseToken(uuid4(), "p", "o", "a" * 64, uuid4(), 2, "b" * 64, 0)
    operation = dict(
        query_id=token.query_id,
        op_key="model:one",
        kind="model",
        status="dispatching",
        model_call_id=None,
        input_sha256="d" * 64,
        attempt_id=uuid4(),
        fence=1,
        reservation_micro=123,
    )
    operation.update(change)
    mutations = []

    class Result:
        def __init__(self, row):
            self.row = row

        def mappings(self):
            return self

        def one_or_none(self):
            return self.row

        def one(self):
            return self.row

    class Connection:
        def execute(self, statement):
            if isinstance(statement, sa.sql.dml.Update):
                assert statement.table is analysis_operations
                assert set(statement._values) == {"attempt_id", "fence"}
                mutations.append(statement)
                return Result({**operation, "attempt_id": token.attempt_id, "fence": token.fence})
            return Result(operation)

    store = JobStore(None)
    guards = []
    store._checked = lambda connection, token, **kw: guards.append(kw)

    @contextmanager
    def transaction(_):
        yield Connection()

    store.tx = transaction
    if accepted:
        result = store.reclaim_unreserved_model(token, "model:one", "d" * 64)
        assert result["reclaimed"] and result["reservation_micro"] == 123
        assert len(mutations) == 1
    else:
        with pytest.raises(SemanticError) as error:
            store.reclaim_unreserved_model(token, "model:one", "d" * 64)
        assert error.value.code == "recovery_operation_conflict"
        assert mutations == []
    assert guards == [{"deadline": True}]


@pytest.mark.parametrize("receipt_cost,accepted", [(None, True), (0, False), (10, False)])
def test_adopting_unknown_receipt_retains_reservation_and_unknown_actual(receipt_cost, accepted):
    token = LeaseToken(uuid4(), "p", "o", "a" * 64, uuid4(), 2, "b" * 64, 0)
    operation = dict(
        query_id=token.query_id,
        op_key="model:unknown",
        kind="model",
        status="dispatching",
        model_call_id=uuid4(),
        attempt_id=uuid4(),
        fence=1,
        reservation_micro=123,
        cost_micro=None,
        encrypted_result=None,
    )
    receipt = dict(
        status="uncertain", encrypted_result="encrypted-unknown", actual_micro=receipt_cost
    )
    writes = []

    class Result:
        def __init__(self, row):
            self.row = row

        def mappings(self):
            return self

        def one_or_none(self):
            return self.row

        def one(self):
            return self.row

    class Connection:
        def execute(self, statement):
            if isinstance(statement, sa.sql.dml.Update):
                assert statement.table is analysis_operations
                assert set(statement._values) == {"status", "encrypted_result"}
                writes.append(statement)
                return Result(
                    {**operation, "status": "uncertain", "encrypted_result": "encrypted-unknown"}
                )
            table = statement.get_final_froms()[0]
            assert table in (analysis_operations, analysis_model_receipts)
            return Result(operation if table is analysis_operations else receipt)

    store = JobStore(None)
    store._checked = lambda *args, **kwargs: {"reserved_micro": 123, "cost_micro": 0}

    @contextmanager
    def transaction(_):
        yield Connection()

    store.tx = transaction
    if accepted:
        result = store.finish_operation(
            token, "model:unknown", "encrypted-unknown", status="uncertain", cost_micro=0
        )
        assert result["status"] == "uncertain" and result["cost_micro"] is None
        assert result["reservation_micro"] == 123
        assert len(writes) == 1
    else:
        with pytest.raises(SemanticError) as error:
            store.finish_operation(
                token, "model:unknown", "encrypted-unknown", status="uncertain", cost_micro=0
            )
        assert error.value.code == "recovery_operation_uncertain"
        assert writes == []


def verify_recovery_store_integration(postgres):
    """No models are called. Use the existing isolated app/owner/reader fixture once."""
    app, owner, reader = (postgres["engines"][key] for key in ("app", "owner", "reader"))
    store, scope = JobStore(app), _scope()
    epoch = store.data_version()
    first = _create(store, scope, data_version=epoch)
    query_id = first["query_id"]
    assert first["created"]
    same = _create(JobStore(app), scope, data_version=epoch)
    assert same["query_id"] == query_id and not same["created"]
    for changes in ({"request_sha": "c" * 64},):
        with pytest.raises(SemanticError) as error:
            _create(store, scope, data_version=epoch, **changes)
        assert error.value.code == "recovery_idempotency_conflict"
    other_scope = scope.model_copy(update={"dimension_ids": frozenset()})
    with pytest.raises(SemanticError):
        _create(store, other_scope, data_version=epoch)
    assert store.get(query_id, other_scope) is None
    claim = store.claim(query_id, scope, first["binding_sha256"], epoch)
    token = claim["token"]
    with pytest.raises(SemanticError) as error:
        store.claim(query_id, scope, first["binding_sha256"], epoch)
    assert error.value.code == "recovery_already_running"
    op = store.begin_operation(token, "model:one", "model", "d" * 64, 100)
    assert op["created"] and op["status"] == "dispatching"
    duplicate = store.begin_operation(token, "model:one", "model", "d" * 64, 100)
    assert not duplicate["created"]
    store.finish_operation(token, "model:one", "encrypted-output", cost_micro=75)
    assert store.append_event_once(token, "model_intent", "ok")
    assert not store.append_event_once(token, "model_intent", "ok")
    store.suspend(token, "worker_shutdown")
    resumed = store.claim(query_id, scope, first["binding_sha256"], epoch)
    assert resumed["fence"] == token.fence + 1
    with pytest.raises(SemanticError) as error:
        store.append_event_once(token, "answer", "ok")
    assert error.value.code == "recovery_lease_lost"
    result = {"query_id": str(query_id), "status": "completed", "answer": {"text": "模拟结果"}}
    assert store.finalize(resumed["token"], scope, result) == result
    assert store.finalize(resumed["token"], scope, result) == result
    journal = QueryJournal(app).read(query_id, scope)
    assert [event["stage"] for event in journal["events"]] == [
        "started",
        "model_intent",
        "finished",
    ]
    assert journal["result"] == result
    stored = store.get(query_id, scope)
    assert stored["model_count"] == 1
    assert stored["cost_micro"] == 75 and stored["reserved_micro"] == 0
    with app.begin() as connection:
        attempts = (
            connection.execute(
                sa.select(analysis_attempts)
                .where(analysis_attempts.c.query_id == query_id)
                .order_by(analysis_attempts.c.fence)
            )
            .mappings()
            .all()
        )
        assert [row["status"] for row in attempts] == ["suspended", "completed"]
        assert all(row["finished_at"] >= row["started_at"] for row in attempts)
    with pytest.raises(DBAPIError):
        with app.begin() as connection:
            connection.execute(
                sa.update(analysis_attempts)
                .where(analysis_attempts.c.attempt_id == token.attempt_id)
                .values(status="failed")
            )
    for sql in (
        "UPDATE platform.analysis_jobs SET principal_id='changed' WHERE false",
        "UPDATE platform.analysis_jobs SET binding='{}'::jsonb WHERE false",
        "UPDATE platform.analysis_operations SET input_sha256='changed' WHERE false",
        "UPDATE platform.analysis_operations SET reservation_micro=0 WHERE false",
        "UPDATE platform.analysis_attempts SET fence=0 WHERE false",
    ):
        with pytest.raises(DBAPIError):
            with app.begin() as connection:
                connection.exec_driver_sql(sql)
    unreserved = _create(store, scope, idem_sha="c" * 64, data_version=epoch)
    pending_claim = store.claim(unreserved["query_id"], scope, unreserved["binding_sha256"], epoch)
    store.begin_operation(pending_claim["token"], "model:pending", "model", "d" * 64, 123)
    store.suspend(pending_claim["token"], "worker_shutdown", blocked=True)
    assert store.get(unreserved["query_id"], scope)["status"] == "blocked"
    reclaimed_claim = store.claim(
        unreserved["query_id"], scope, unreserved["binding_sha256"], epoch
    )
    adopted = store.reclaim_unreserved_model(reclaimed_claim["token"], "model:pending", "d" * 64)
    assert adopted["reclaimed"] and adopted["fence"] == reclaimed_claim["fence"]
    retained = store.get(unreserved["query_id"], scope)
    assert retained["model_count"] == 1 and retained["reserved_micro"] == 123
    store.finish_operation(
        reclaimed_claim["token"], "model:pending", "failure-envelope", cost_micro=0, status="failed"
    )
    store.finalize(
        reclaimed_claim["token"],
        scope,
        {"query_id": str(unreserved["query_id"]), "status": "failed"},
    )
    overdue = _create(store, scope, idem_sha="e" * 64, data_version=epoch)
    overdue_claim = store.claim(overdue["query_id"], scope, overdue["binding_sha256"], epoch)
    with owner.begin() as connection:
        connection.execute(
            sa.update(analysis_jobs)
            .where(analysis_jobs.c.query_id == overdue["query_id"])
            .values(
                lease_until=sa.func.clock_timestamp() - sa.text("INTERVAL '1 second'"),
                deadline=sa.func.clock_timestamp() - sa.text("INTERVAL '1 second'"),
            )
        )
    recovered = store.claim(overdue["query_id"], scope, overdue["binding_sha256"], epoch)
    assert recovered["fence"] > overdue_claim["fence"]
    with app.begin() as connection:
        abandoned = (
            connection.execute(
                sa.select(analysis_attempts).where(
                    analysis_attempts.c.attempt_id == overdue_claim["attempt_id"]
                )
            )
            .mappings()
            .one()
        )
        assert abandoned["status"] == "abandoned" and abandoned["finished_at"] is not None
    with pytest.raises(SemanticError) as error:
        store.begin_operation(recovered["token"], "tool:late", "tool", "d" * 64)
    assert error.value.code == "recovery_deadline_exceeded"
    store.finalize(
        recovered["token"], scope, {"query_id": str(overdue["query_id"]), "status": "failed"}
    )
    epoch_job = _create(store, scope, idem_sha="f" * 64, data_version=epoch)
    epoch_claim = store.claim(epoch_job["query_id"], scope, epoch_job["binding_sha256"], epoch)
    with app.begin() as connection:
        with pytest.raises(DBAPIError):
            connection.execute(sa.update(data_epoch).values(version=0))
    for table in metadata.sorted_tables:
        with pytest.raises(DBAPIError):
            with reader.begin() as connection:
                connection.execute(sa.select(table))
    # Mutations, including zero-row statements, change the global data epoch.
    with owner.begin() as connection:
        before = connection.scalar(sa.select(data_epoch.c.version))
        connection.exec_driver_sql("UPDATE retail.products SET name=name WHERE false")
        assert connection.scalar(sa.select(data_epoch.c.version)) == before + 1
    assert store.data_version() == epoch + 1
    with owner.begin() as connection:
        before = connection.scalar(sa.select(data_epoch.c.version))
        connection.exec_driver_sql(
            "UPDATE platform.import_batches SET imported_at=imported_at WHERE false"
        )
        assert connection.scalar(sa.select(data_epoch.c.version)) == before + 1
    assert store.data_version() == epoch + 2
    with pytest.raises(SemanticError) as error:
        store.begin_operation(epoch_claim["token"], "tool:old", "tool", "d" * 64)
    assert error.value.code == "recovery_data_changed"
    store.renew(epoch_claim["token"])
    store.suspend(epoch_claim["token"], "data_changed")
    with owner.connect() as connection:
        operations = (
            connection.execute(
                sa.select(analysis_operations).where(analysis_operations.c.query_id == query_id)
            )
            .mappings()
            .all()
        )
        assert len(operations) == 1 and operations[0]["encrypted_result"] == "encrypted-output"
    assert digest(first["binding"]) == first["binding_sha256"]
    return {
        "durable_idempotency": True,
        "fencing": True,
        "operation_dedup": True,
        "event_dedup": True,
        "finalize_once": True,
        "data_epoch": True,
        "whole_job_counters": True,
        "role_boundaries": True,
    }
