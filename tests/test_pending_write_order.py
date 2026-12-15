"""Out-of-order checkpoint writes: migration and shared PostgreSQL acceptance."""

import importlib.util
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from langgraph.checkpoint.base import empty_checkpoint
from sqlalchemy import insert, inspect, select
from sqlalchemy.exc import IntegrityError

from datapilot.persistence.schema_recovery import analysis_pending_writes
from datapilot.recovery.crypto import Vault
from datapilot.recovery.saver import FencedPostgresSaver
from datapilot.recovery.store import JobStore
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope


def _migration():
    source = Path(__file__).resolve().parents[1] / "migrations/versions/0009_pending_write_order.py"
    spec = importlib.util.spec_from_file_location("pending_write_order_migration", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _old_constraint(**changes):
    return {
        "name": "analysis_pending_writes_query_id_checkpoint_ns_checkpoint__fkey",
        "constrained_columns": ["query_id", "checkpoint_ns", "checkpoint_id"],
        "referred_schema": "platform",
        "referred_table": "analysis_checkpoints",
        "referred_columns": ["query_id", "checkpoint_ns", "checkpoint_id"],
        **changes,
    }


def _fake_migration(monkeypatch, keys, owner="datapilot_owner"):
    module = _migration()
    mutations = []
    connection = SimpleNamespace(scalar=lambda _: owner)
    monkeypatch.setattr(
        module,
        "op",
        SimpleNamespace(
            get_bind=lambda: connection,
            create_foreign_key=lambda *a, **kw: mutations.append(("create", a, kw)),
            drop_constraint=lambda *a, **kw: mutations.append(("drop", a, kw)),
        ),
    )

    def foreign_keys(table, schema):
        assert table == "analysis_pending_writes" and schema == "platform"
        return keys

    monkeypatch.setattr(
        module, "inspect", lambda value: SimpleNamespace(get_foreign_keys=foreign_keys)
    )
    return module, mutations


def test_migration_replaces_only_original_fk_and_validates_job_fk_first(monkeypatch):
    module, mutations = _fake_migration(
        monkeypatch, [_old_constraint(), _old_constraint(referred_table="other_table")]
    )
    module.upgrade()
    assert module.down_revision == "0008_task_dispatches"
    assert mutations == [
        (
            "create",
            (
                "fk_analysis_pending_writes_job",
                "analysis_pending_writes",
                "analysis_jobs",
                ["query_id"],
                ["query_id"],
            ),
            {"source_schema": "platform", "referent_schema": "platform"},
        ),
        (
            "drop",
            (_old_constraint()["name"], "analysis_pending_writes"),
            {"schema": "platform", "type_": "foreignkey"},
        ),
    ]


@pytest.mark.parametrize(
    "keys",
    [
        [],
        [_old_constraint(), _old_constraint(name="duplicate")],
        [_old_constraint(constrained_columns=["query_id"])],
        [_old_constraint(referred_schema="other")],
        [_old_constraint(referred_table="analysis_jobs")],
        [_old_constraint(referred_columns=["query_id"])],
    ],
)
def test_migration_refuses_unexpected_fk_without_mutating(monkeypatch, keys):
    module, mutations = _fake_migration(monkeypatch, keys)
    with pytest.raises(RuntimeError, match="original"):
        module.upgrade()
    assert mutations == []


def test_migration_requires_owner_and_refuses_destructive_downgrade(monkeypatch):
    module, mutations = _fake_migration(monkeypatch, [_old_constraint()], "datapilot_app")
    with pytest.raises(RuntimeError, match="datapilot_owner"):
        module.upgrade()
    assert mutations == []
    with pytest.raises(RuntimeError, match="pending writes"):
        module.downgrade()


def verify_pending_write_order_integration(postgres, directory):
    """Use the caller's migrated DB fixture; never reset or migrate from here."""
    app = postgres["engines"]["app"]
    owner = postgres["engines"]["owner"]
    store = JobStore(app)
    vault = Vault.prepare(directory)
    scope = TrustedScope(
        principal_id="pending-order-" + uuid4().hex[:16],
        label="待写入顺序验证",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )
    epoch = store.data_version()

    def create(idem):
        job = store.create_or_get(
            scope,
            idem_sha=idem * 64,
            request_sha="b" * 64,
            binding={"graph": "v14", "mode": "intent", "reference_date": "2026-10-23"},
            encrypted_body="opaque-test-body",
            limits={},
            data_version=epoch,
        )
        claim = store.claim(job["query_id"], scope, job["binding_sha256"], epoch)
        return FencedPostgresSaver(store, claim["token"], vault)

    def config(saver, identifier=None):
        values = {"thread_id": str(saver.token.query_id), "checkpoint_ns": "order-test"}
        if identifier is not None:
            values["checkpoint_id"] = identifier
        return {"configurable": values}

    first, second = create("a"), create("c")
    before = config(first, "001")
    first.put_writes(before, [("n", 7)], "task-one", "first")
    assert first.get_tuple(before) is None
    assert list(first.list(None)) == []
    with app.connect() as connection:
        original_ciphertext = connection.scalar(
            select(analysis_pending_writes.c.writes_bundle).where(
                analysis_pending_writes.c.query_id == first.token.query_id
            )
        )
        assert original_ciphertext
    # Simulate a process restart after writes commit but before snapshot commit.
    restarted = FencedPostgresSaver(store, first.token, vault)
    snapshot = empty_checkpoint()
    snapshot["id"] = "001"
    restarted.put(config(first), snapshot, {"step": 0}, {})
    assert restarted.get_tuple(before).pending_writes == [("task-one", "n", 7)]

    with pytest.raises(SemanticError) as error:
        first.put_writes(config(second, "001"), [("n", 99)], "task-one")
    assert error.value.code == "recovery_invalid_checkpoint"
    forged = FencedPostgresSaver(store, replace(first.token, query_id=second.token.query_id), vault)
    with pytest.raises(SemanticError) as error:
        forged.put_writes(config(second, "001"), [("n", 99)], "task-one")
    assert error.value.code == "recovery_lease_lost"

    # A valid job FK does not make another job's authenticated ciphertext valid.
    second.put_writes(config(second, "001"), [("n", 8)], "task-one", "first")
    second.put(config(second), snapshot, {"step": 0}, {})
    with owner.begin() as connection:
        connection.execute(
            analysis_pending_writes.update()
            .where(analysis_pending_writes.c.query_id == second.token.query_id)
            .values(writes_bundle=original_ciphertext)
        )
    with pytest.raises(SemanticError) as error:
        second.get_tuple(config(second, "001"))
    assert error.value.code == "recovery_binding_mismatch"

    with pytest.raises(IntegrityError) as error:
        with app.begin() as connection:
            connection.execute(
                insert(analysis_pending_writes).values(
                    query_id=uuid4(),
                    checkpoint_ns="order-test",
                    checkpoint_id="001",
                    task_id="missing-job",
                    write_index=0,
                    writes_bundle="opaque-test-ciphertext",
                )
            )
    assert error.value.orig.sqlstate == "23503"
    with owner.connect() as connection:
        foreign_keys = inspect(connection).get_foreign_keys(
            "analysis_pending_writes", schema="platform"
        )
    assert len(foreign_keys) == 1
    assert foreign_keys[0]["constrained_columns"] == ["query_id"]
    assert foreign_keys[0]["referred_schema"] == "platform"
    assert foreign_keys[0]["referred_table"] == "analysis_jobs"
    store.suspend(first.token, "worker_shutdown")
    with pytest.raises(SemanticError) as error:
        restarted.put_writes(before, [("n", 10)], "stale-task")
    assert error.value.code == "recovery_lease_lost"
    store.finalize(
        second.token,
        scope,
        {"query_id": str(second.token.query_id), "status": "completed"},
    )
    return {
        "writes_before_checkpoint": True,
        "pending_invisible_without_checkpoint": True,
        "job_foreign_key": True,
        "cross_job_binding": True,
        "fencing": True,
    }
