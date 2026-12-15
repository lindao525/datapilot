"""Queue state-machine contracts; isolated PostgreSQL checks use the shared harness."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError

from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_tasks import metadata, task_dispatches
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope
from datapilot.tasks.store import FINISHED, QueueStore, _token


def _fake(job=None, dispatch=None):
    now = datetime.now(UTC)
    job = {"query_id": uuid4(), "status": "ready", "lease_until": None, **(job or {})}
    row = {
        "dispatch_id": uuid4(),
        "query_id": job["query_id"],
        "generation": 1,
        "status": "pending",
        "available_at": now,
        "publish_after": now,
        "delivery_count": 0,
        "publish_count": 0,
        "worker_id": None,
        "claim_version": 0,
        "lease_until": None,
        "last_code": "ok",
        **(dispatch or {}),
    }
    writes = []
    store = QueueStore(None)

    @contextmanager
    def transaction():
        yield None

    def update(connection, previous, at, **values):
        writes.append(values)
        row.update(values)
        return dict(row)

    store._transaction = transaction
    store._clock = lambda _: now
    store._locked = lambda *args: (job, row)
    store._latest = lambda *args: row
    store._update = update
    return store, job, row, writes, now


@pytest.mark.parametrize(
    "value",
    [
        None,
        {},
        {"dispatch_id": uuid4()},
        {
            "dispatch_id": uuid4(),
            "worker_id": uuid4(),
            "claim_version": True,
        },
        {"dispatch_id": "invalid", "worker_id": uuid4(), "claim_version": 1},
    ],
)
def test_token_rejects_malformed_fence(value):
    with pytest.raises(SemanticError) as error:
        _token(value)
    assert error.value.code == "queue_invalid_input"


def test_claim_and_stale_token_are_fenced_without_business_mutation():
    store, job, row, writes, _ = _fake()
    original = dict(job)
    claimed = store.take(row["dispatch_id"], uuid4())
    assert claimed["action"] == "execute" and row["delivery_count"] == 1
    assert job == original
    store.renew(claimed["token"])
    with pytest.raises(SemanticError) as error:
        store.renew({**claimed["token"], "claim_version": 2})
    assert error.value.code == "queue_lease_lost"
    assert len(writes) == 2


@pytest.mark.parametrize("business,delivery", [("running", "pending"), ("ready", "processing")])
def test_busy_does_not_consume_attempt(business, delivery):
    until = datetime.now(UTC) + timedelta(minutes=1)
    store, _, row, writes, _ = _fake(
        {"status": business, "lease_until": until},
        {"status": delivery, "lease_until": until},
    )
    assert store.take(row["dispatch_id"], uuid4())["action"] == "busy"
    assert writes == []


@pytest.mark.parametrize(
    "actual,observed,expected",
    [
        ("completed", "suspended", "done"),
        ("blocked", "completed", "blocked"),
        ("suspended", "completed", "pending"),
    ],
)
def test_finish_uses_database_truth_and_bounded_retry(actual, observed, expected):
    store, job, row, _, now = _fake()
    claim = store.take(row["dispatch_id"], uuid4())
    job["status"] = actual
    result = store.finish(claim["token"], observed, "worker_shutdown")
    assert result["status"] == expected
    assert result["last_code"] == "worker_shutdown"
    if expected == "pending":
        assert result["available_at"] == now + timedelta(seconds=2)
    else:
        assert result["finished_at"] == now


def test_third_delivery_fails_closed_and_expired_fence_cannot_finish():
    store, _, row, _, now = _fake(dispatch={"delivery_count": 2})
    claim = store.take(row["dispatch_id"], uuid4())
    assert store.defer(claim["token"], "worker_unavailable")["status"] == "dead"
    store, _, row, writes, _ = _fake()
    claim = store.take(row["dispatch_id"], uuid4())
    row["lease_until"] = now - timedelta(seconds=1)
    with pytest.raises(SemanticError) as error:
        store.finish(claim["token"], "completed")
    assert error.value.code == "queue_lease_lost" and len(writes) == 1


@pytest.mark.parametrize("state", sorted(FINISHED) + ["processing"])
def test_publish_does_not_replace_live_processing_or_terminal_state(state):
    store, _, row, writes, now = _fake(dispatch={"status": state})
    row["lease_until"] = now + timedelta(seconds=20)
    assert not store.published(row["dispatch_id"], "123-0")
    assert writes == []


def test_expired_processing_republication_preserves_fence_and_backoff():
    store, _, row, _, now = _fake(dispatch={"status": "processing", "claim_version": 4})
    row["lease_until"] = now - timedelta(seconds=1)
    assert store.published(row["dispatch_id"], "123-0")
    assert row["status"] == "processing" and row["claim_version"] == 4
    assert row["publish_count"] == 1 and row["publish_after"] > now


def test_schema_has_one_active_generation_and_immutable_identifiers():
    assert set(metadata.tables) == {"platform.task_dispatches"}
    constraints = [c for c in task_dispatches.constraints if isinstance(c, sa.UniqueConstraint)]
    assert [tuple(c.columns.keys()) for c in constraints] == [("query_id", "generation")]
    active = next(
        index for index in task_dispatches.indexes if index.name == "uq_task_dispatch_active"
    )
    assert active.unique
    assert {"pending", "published", "processing"} == set(
        active.dialect_options["postgresql"]["where"].right.value
    )


def verify_task_store_integration(postgres):
    """Root's existing isolated harness owns setup and migration; no provider calls."""
    app, owner, reader = (postgres["engines"][name] for name in ("app", "owner", "reader"))
    store = QueueStore(app)
    scope = TrustedScope(
        principal_id="queue-" + uuid4().hex[:16],
        label="队列测试",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )
    epoch = store.data_version()

    def create(key):
        return store.create_or_get(
            scope,
            digest(key),
            digest("request"),
            {"graph": "v15", "mode": "intent", "reference_date": "2026-10-23"},
            "opaque-ciphertext",
            {},
            epoch,
        )

    first = create("first")
    query_id = first["query_id"]
    delivery = store.status(query_id, scope)
    assert delivery["generation"] == 1 and delivery["status"] == "pending"
    assert create("first")["query_id"] == query_id
    assert store.enqueue_existing(query_id, scope)["dispatch_id"] == delivery["dispatch_id"]
    assert store.status(query_id, scope.model_copy(update={"dimension_ids": frozenset()})) is None
    assert not {"encrypted_body", "binding", "worker_id", "scope_sha256"} & delivery.keys()
    assert any(row["dispatch_id"] == delivery["dispatch_id"] for row in store.ready())
    assert store.published(delivery["dispatch_id"], "123-0")
    claimed = store.take(delivery["dispatch_id"], uuid4())
    token = claimed["token"]
    assert store.take(delivery["dispatch_id"], uuid4())["action"] == "busy"
    assert not store.published(delivery["dispatch_id"], "124-0")
    store.renew(token)
    retry = store.defer(token, "worker_shutdown")
    assert retry["status"] == "pending" and retry["delivery_count"] == 1
    with owner.begin() as connection:
        connection.execute(
            sa.update(task_dispatches)
            .where(task_dispatches.c.dispatch_id == delivery["dispatch_id"])
            .values(available_at=sa.func.clock_timestamp(), publish_after=sa.func.clock_timestamp())
        )
    next_claim = store.take(delivery["dispatch_id"], uuid4())
    assert next_claim["token"]["claim_version"] == 2
    with pytest.raises(SemanticError):
        store.finish(token, "completed")
    store.reject(next_claim["token"], "queue_unsafe_failure")
    new_delivery = store.enqueue_existing(query_id, scope)
    assert new_delivery["generation"] == 2
    assert store.take(delivery["dispatch_id"], uuid4())["action"] == "ack"
    assert store.get(query_id, scope)["deadline"] == first["deadline"]
    assert store.get(query_id, scope)["binding_sha256"] == first["binding_sha256"]
    second_claim = store.take(new_delivery["dispatch_id"], uuid4())
    job_claim = store.claim(query_id, scope, first["binding_sha256"], epoch)
    store.suspend(job_claim["token"], "model_uncertain", blocked=True)
    assert (
        store.finish(second_claim["token"], "completed", "model_uncertain")["status"] == "blocked"
    )
    with pytest.raises(SemanticError) as error:
        store.enqueue_existing(query_id, scope)
    assert error.value.code == "queue_not_resumable"
    terminal = create("terminal")
    terminal_delivery = store.status(terminal["query_id"], scope)
    claim = store.claim(terminal["query_id"], scope, terminal["binding_sha256"], epoch)
    store.finalize(
        claim["token"], scope, {"query_id": str(terminal["query_id"]), "status": "failed"}
    )
    assert store.take(terminal_delivery["dispatch_id"], uuid4())["action"] == "ack"
    assert store.enqueue_existing(terminal["query_id"], scope)["generation"] == 1
    for sql in (
        "UPDATE platform.task_dispatches SET query_id=query_id WHERE false",
        "UPDATE platform.task_dispatches SET generation=1 WHERE false",
        "DELETE FROM platform.task_dispatches WHERE false",
    ):
        with pytest.raises(DBAPIError):
            with app.begin() as connection:
                connection.exec_driver_sql(sql)
    with pytest.raises(DBAPIError):
        with reader.begin() as connection:
            connection.execute(sa.select(task_dispatches))
    with owner.connect() as connection:
        assert (
            connection.scalar(
                sa.select(analysis_jobs.c.model_count).where(analysis_jobs.c.query_id == query_id)
            )
            == 0
        )
    return {
        "atomic_outbox": True,
        "delivery_fencing": True,
        "bounded_retry": True,
        "explicit_resume": True,
        "business_bounds_retained": True,
        "blocked_not_resumable": True,
        "queue_least_privilege": True,
    }
