"""Offline checks for the authorization-preserving, isolated RLS candidate."""

import hashlib
import importlib.util
import json
import subprocess
import sys
from itertools import product
from pathlib import Path
from types import SimpleNamespace

import pytest

from datapilot.datasets.generate import generate_dataset
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import DimensionFilter, TrustedScope
from scripts import verify_rls_performance22 as verify


def test_direct_cli_help_imports_without_opening_database():
    completed = subprocess.run(
        [sys.executable, str(verify.ROOT / "scripts/verify_rls_performance22.py"), "--help"],
        cwd=verify.ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 0
    assert "--run" in completed.stdout
    assert "Traceback" not in completed.stderr


def scope(org="org_reference", filters=()):
    catalog = load_catalog()
    return TrustedScope(
        principal_id="rls22-offline",
        label="离线验证",
        org_id=org,
        metric_ids=frozenset(item.id for item in catalog.metrics),
        dimension_ids=frozenset(item.id for item in catalog.dimensions),
        mandatory_filters=filters,
    )


def test_frozen_0013_predicates_are_exactly_the_reversible_baseline(monkeypatch):
    path = Path(__file__).resolve().parents[1] / "migrations/versions/0013_retail_row_security.py"
    spec = importlib.util.spec_from_file_location("frozen_rls13", path)
    frozen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(frozen)
    statements = []
    monkeypatch.setattr(frozen, "op", SimpleNamespace(execute=statements.append))
    frozen.upgrade()
    for table, expression in verify.load_migration().policy_using(optimized=False).items():
        prefix = f"CREATE POLICY reader_delegation ON retail.{table} "
        statement = next(value for value in statements if value.startswith(prefix))
        original = statement.split("USING (", 1)[1][:-1]
        assert "".join(expression.split()) == "".join(original.split())


def test_candidate_only_changes_parent_membership_and_keeps_all_key_components():
    migration = verify.load_migration()
    assert migration.down_revision == "0016_query_cache_source"
    for table, candidate in migration.policy_using().items():
        baseline = migration.policy_using(optimized=False)[table]
        assert candidate.split(" AND ")[:1] == baseline.split(" AND ")[:1]
        maintenance = "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest')"
        assert maintenance in candidate
        assert "org_id=(SELECT platform.reader_scope()->>'org_id')" in candidate
        assert "EXISTS" not in candidate
        assert "SECURITY DEFINER" not in candidate
        if table == "order_items":
            assert "'category',category_snapshot" in candidate
        if table in ("order_items", "payments"):
            assert "(org_id,order_id) IN (SELECT o.org_id,o.id FROM retail.orders o)" in candidate
        else:
            assert "(org_id,order_item_id,order_id) IN" in candidate
            assert "SELECT i.org_id,i.id,i.order_id FROM retail.order_items i" in candidate


@pytest.mark.parametrize("width", [2, 3])
def test_exists_and_membership_accept_identical_composite_keys(width):
    # Cross-organization identifiers, wrong order for the same item, duplicate
    # parents and absent parents exercise the keys whose removal would widen RLS.
    universe = list(product(("a", "b"), repeat=width))
    allowed = universe[::3] + universe[::3]
    for candidate in universe:
        correlated_exists = any(
            all(a == b for a, b in zip(candidate, parent, strict=True)) for parent in allowed
        )
        assert correlated_exists == (candidate in set(allowed))
    if width == 3:
        assert ("a", "a", "b") not in {("a", "a", "a"), ("b", "a", "b")}


def test_every_membership_key_is_not_null_in_frozen_schema():
    for table, columns in verify.load_migration().KEY_COLUMNS.items():
        assert all(RETAIL_TABLES[table].c[column].nullable is False for column in columns)


@pytest.mark.parametrize("missing", [False, True])
def test_migration_refuses_nullable_or_missing_keys(missing):
    class Connection:
        def execute(self, _statement, parameters):
            columns = verify.load_migration().KEY_COLUMNS[parameters["table"]]
            rows = [(column, True) for column in columns]
            rows = rows[1:] if missing else [(rows[0][0], False), *rows[1:]]
            return SimpleNamespace(all=lambda: rows)

    with pytest.raises(RuntimeError, match="NOT NULL"):
        verify.load_migration().assert_not_null(Connection())


def test_reference_propagates_org_region_channel_and_historical_category():
    dataset = generate_dataset(seed=20261023, background_orders=30)
    full = verify.reference_visible(dataset, scope())
    narrowed_scope = scope(
        filters=(
            DimensionFilter(dimension="region", values=("east",)),
            DimensionFilter(dimension="channel", values=("online",)),
            DimensionFilter(dimension="category", values=("数码",)),
        )
    )
    narrowed = verify.reference_visible(dataset, narrowed_scope)
    assert all(rows <= full[table] for table, rows in narrowed.items())
    assert all(org == "org_reference" for rows in narrowed.values() for org, _ in rows)
    assert ("org_reference", "ref-a-refund-1") in narrowed["refunds"]
    assert ("org_reference", "ref-a-refund-2") not in narrowed["refunds"]
    # Product current category deliberately differs from historical snapshots in
    # the fixtures; the reference must follow the snapshot, never product joins.
    assert len(narrowed["order_items"]) < len(full["order_items"])
    assert (
        narrowed["payments"]
        == verify.reference_visible(
            dataset,
            scope(
                filters=(
                    DimensionFilter(dimension="region", values=("east",)),
                    DimensionFilter(dimension="channel", values=("online",)),
                )
            ),
        )["payments"]
    )


def test_sample_includes_every_reference_row_and_fixed_background_keys():
    dataset = generate_dataset(seed=20261023, background_orders=30)
    one, two = verify.sampled_keys(dataset), verify.sampled_keys(dataset)
    assert one == two
    for table, keys in one.items():
        reference = {
            (row.org_id, row.id) for row in dataset.tables[table] if row.org_id == "org_reference"
        }
        assert reference <= keys
        assert sum(org == "org_background" for org, _ in keys) <= 16


def test_public_plan_never_retains_expressions_sql_or_capability():
    raw = [
        {
            "Plan": {
                "Node Type": "Seq Scan",
                "Actual Loops": 3,
                "Filter": "hashed SubPlan 4 SECRET_CAPABILITY",
                "Plans": [
                    {
                        "Node Type": "Index Scan",
                        "Parent Relationship": "SubPlan",
                        "Subplan Name": "SubPlan 4",
                        "Index Cond": "SECRET_CAPABILITY",
                    }
                ],
            },
            "Query Text": "SECRET_SQL",
            "Execution Time": 4.2,
        }
    ]
    shape = verify.plan_shape(raw)
    assert shape == {"nodes": 2, "correlated_subplans": 0, "hashed_subplans": 1, "hash_nodes": 0}
    public = verify.bench.sanitize_plan(raw)
    assert "SECRET" not in str(public)
    assert public[0]["Plan"]["Actual Loops"] == 3


def test_isolated_target_and_evidence_path_guard():
    assert verify.bench.DATABASE == "datapilot_perf22"
    assert verify.bench.safe_path(verify.RESULT).is_relative_to(verify.bench.DATA.resolve())
    with pytest.raises(ValueError):
        verify.bench.safe_path(verify.ROOT / "outside.json")


def test_identity_restoration_does_not_mask_failed_database_statement():
    calls = []

    class Connection:
        def exec_driver_sql(self, sql):
            calls.append(sql)

        def execute(self, _sql):
            return SimpleNamespace(one=lambda: ("datapilot_reader", "datapilot_reader"))

    with pytest.raises(TimeoutError):
        with verify.identity(Connection(), "datapilot_reader"):
            raise TimeoutError("censored")
    # The outer savepoint, not a statement in an aborted transaction, restores
    # LOCAL authorization. This preserves the original 57014 diagnostic.
    assert calls == ["SET LOCAL SESSION AUTHORIZATION datapilot_reader"]


def load_epoch_migration():
    path = verify.ROOT / "migrations/experiments/0018_cache_policy_epoch.py"
    spec = importlib.util.spec_from_file_location("cache_policy_epoch18", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    return migration


def test_policy_epoch_migration_requires_owner_before_any_update(monkeypatch):
    migration = load_epoch_migration()
    updates = []
    connection = SimpleNamespace(
        scalar=lambda _statement: "datapilot_reader",
        execute=lambda statement: updates.append(str(statement)),
    )
    monkeypatch.setattr(migration, "op", SimpleNamespace(get_bind=lambda: connection))
    with pytest.raises(RuntimeError, match="requires datapilot_owner"):
        migration.upgrade()
    assert updates == []


def test_policy_epoch_migration_advances_only_singleton_and_checks_rowcount(monkeypatch):
    migration = load_epoch_migration()
    assert migration.down_revision == "0017_rls_scope_sets"
    for rowcount in (1, 0, 2):
        statements = []

        def execute(statement, rowcount=rowcount, statements=statements):
            statements.append(str(statement))
            return SimpleNamespace(rowcount=rowcount)

        connection = SimpleNamespace(scalar=lambda _statement: "datapilot_owner", execute=execute)
        monkeypatch.setattr(
            migration, "op", SimpleNamespace(get_bind=lambda connection=connection: connection)
        )
        if rowcount == 1:
            migration.upgrade()
        else:
            with pytest.raises(RuntimeError, match="generation is unavailable"):
                migration.upgrade()
        assert statements == ["UPDATE platform.data_epoch SET version=version+1 WHERE singleton=1"]


def test_experimental_migrations_are_unregistered_and_epoch_rollback_is_monotonic(monkeypatch):
    assert verify.MIGRATION.parent == verify.ROOT / "migrations/experiments"
    assert verify.load_migration().revision == "0017_rls_scope_sets"
    for name in ("0017_rls_scope_sets.py", "0018_cache_policy_epoch.py"):
        assert not (verify.ROOT / "migrations/versions" / name).exists()
    epoch = load_epoch_migration()
    statements = []
    connection = SimpleNamespace(
        scalar=lambda _statement: "datapilot_owner",
        execute=lambda statement: statements.append(str(statement)) or SimpleNamespace(rowcount=1),
    )
    monkeypatch.setattr(epoch, "op", SimpleNamespace(get_bind=lambda: connection))
    epoch.downgrade()
    assert statements == ["UPDATE platform.data_epoch SET version=version+1 WHERE singleton=1"]


def test_saved_source_alias_requires_exact_archive_bytes_and_never_loads_settings(
    tmp_path, monkeypatch
):
    archive = tmp_path / "archive"
    archive.mkdir()
    archived = archive / "measured.source"
    archived.write_bytes(b"historical-source-bytes")
    digest = hashlib.sha256(archived.read_bytes()).hexdigest()
    alias = "migrations/versions/0018_cache_policy_epoch.py"
    (archive / "sources.json").write_text(
        json.dumps({alias: {"sha256": digest, "path": str(archived)}}), encoding="utf-8"
    )
    monkeypatch.setattr(verify, "SOURCE_ARCHIVE", archive)
    monkeypatch.setattr(verify.bench, "DATA", tmp_path)
    original_safe_path = verify.bench.safe_path
    monkeypatch.setattr(
        verify.bench, "safe_path", lambda path, parent=tmp_path: original_safe_path(path, parent)
    )
    monkeypatch.setattr(verify, "Settings", lambda: pytest.fail("resume must not load secrets"))
    artifact = tmp_path / "candidate.json"
    artifact.write_text(
        json.dumps(
            {
                "method": verify.METHOD,
                "database": verify.bench.DATABASE,
                "status": "passed",
                "method_sources": {alias.replace("/", "\\"): digest},
                "sampled_equivalence": True,
                "restoration": {"security_state_exact": True},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(verify, "RESULT", artifact)
    before = artifact.read_bytes()
    result = verify.resume()
    assert result["archived_source_count"] == 1
    assert result["adoption"] == "not_adopted_performance_regression"
    assert artifact.read_bytes() == before
    archived.write_bytes(b"tampered-source")
    with pytest.raises(ValueError, match="digest mismatch"):
        verify.resume()


def test_canonical_refund_index_requires_owner_and_only_changes_reviewed_index(monkeypatch):
    path = verify.ROOT / "migrations/versions/0017_refund_time_index.py"
    spec = importlib.util.spec_from_file_location("canonical_refund_index17", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.revision == "0017_refund_time_index"
    assert migration.down_revision == "0016_query_cache_source"
    calls = []
    role = "datapilot_reader"

    def scalar(statement):
        assert str(statement) == "SELECT current_user"
        return role

    monkeypatch.setattr(
        migration,
        "op",
        SimpleNamespace(
            get_bind=lambda: SimpleNamespace(scalar=scalar),
            create_index=lambda *args, **kwargs: calls.append(("create", args, kwargs)),
            drop_index=lambda *args, **kwargs: calls.append(("drop", args, kwargs)),
        ),
    )
    with pytest.raises(RuntimeError, match="requires datapilot_owner"):
        migration.upgrade()
    assert calls == []
    role = "datapilot_owner"
    migration.upgrade()
    kind, args, kwargs = calls[0]
    assert (kind, args) == (
        "create",
        ("ix_refunds_org_success_time", "refunds", ["org_id", "succeeded_at"]),
    )
    assert set(kwargs) == {"schema", "postgresql_where"}
    assert kwargs["schema"] == "retail"
    assert str(kwargs["postgresql_where"]) == "status='succeeded'"
    migration.downgrade()
    assert calls[1] == (
        "drop",
        ("ix_refunds_org_success_time",),
        {"table_name": "refunds", "schema": "retail"},
    )
    assert len(calls) == 2
