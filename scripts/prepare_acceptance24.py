"""Explicit preparation/bootstrap for the fixed, separate acceptance24 cluster.

No mode starts Docker or changes .env. Initialization and the controlled upgrade
require an explicitly frozen, unique migration revision.
"""

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
from datetime import UTC, datetime
from pathlib import Path

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.engine import URL

from datapilot.config import Settings
from datapilot.datasets.bundle import canonical_json, publish_bundle
from datapilot.persistence.importer import import_bundle
from datapilot.persistence.local import ROLES, engine_for
from datapilot.persistence.migrate import prepare_rls_view_role
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.recovery.crypto import _read_private
from datapilot.runtime_resources import _validate_private_file, _write_private_new

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data" / "acceptance24"
PORT = 55435
SEED = 20261023
SCALES = {
    "small": ("datapilot", 1000),
    "mid": ("datapilot_perf24_mid", 5000),
    "large": ("datapilot_perf24_large", 10000),
}
DATABASES = {database for database, _ in SCALES.values()}
BUILTIN_POSTGRES_COMMENT = "default administrative connection database"
ACTIVE_STAGE = "startup"
SUPPORTED_HEADS = frozenset(
    {"0019_dimension_initplans", "0020_parent_tuple_sets", "0021_fullscope_fk_fastpath"}
)
REVISION20_SHA = "b6bf3d3f4cb4f902045e61771cc372b29d575f40f0c563089afd02c4efe11b78"
REVISION21_SHA = "597e170e9feda40966d64a93c3cc97a108d31011b2dd6f5690c08313a047a8b3"
UPGRADE_FROM = {
    "0020_parent_tuple_sets": "0019_dimension_initplans",
    "0021_fullscope_fk_fastpath": "0020_parent_tuple_sets",
}


class PreparationError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def stage(name):
    global ACTIVE_STAGE
    ACTIVE_STAGE = name


def validate_container_topology(record):
    """Bind bootstrap authorization to the actual dedicated Docker container."""
    labels = record.get("Config", {}).get("Labels", {})
    mounts = record.get("Mounts", [])
    pg_mounts = [m for m in mounts if m.get("Destination") == "/var/lib/postgresql"]
    valid = (
        labels.get("com.docker.compose.project") == "datapilot-acceptance24"
        and labels.get("com.docker.compose.service") == "postgres"
        and Path(labels.get("com.docker.compose.project.config_files", "")).resolve()
        == (ROOT / "deploy/compose.acceptance24.yaml").resolve()
        and len(pg_mounts) == 1
        and pg_mounts[0].get("Type") == "bind"
        and pg_mounts[0].get("RW") is True
        and Path(pg_mounts[0].get("Source", "")).resolve() == (DATA / "postgres").resolve()
        and record.get("NetworkSettings", {}).get("Ports", {}).get("5432/tcp")
        == [{"HostIp": "127.0.0.1", "HostPort": str(PORT)}]
        and record.get("State", {}).get("Running") is True
        and record.get("State", {}).get("Health", {}).get("Status") == "healthy"
        and record.get("HostConfig", {}).get("Memory") == 768 * 1024 * 1024
        and record.get("HostConfig", {}).get("NanoCpus") == 1_000_000_000
    )
    if not valid:
        raise PreparationError("acceptance_container_topology_rejected")
    return {
        "container_id": record["Id"],
        "project": "datapilot-acceptance24",
        "postgres_bind": str(DATA / "postgres"),
        "port": PORT,
        "memory_bytes": 768 * 1024 * 1024,
        "nano_cpus": 1_000_000_000,
    }


def inspect_container_topology():
    inspected = subprocess.run(
        ["docker", "inspect", "datapilot-acceptance24-postgres-1"],
        capture_output=True,
        check=True,
        text=True,
        timeout=10,
    )
    records = json.loads(inspected.stdout)
    if len(records) != 1:
        raise PreparationError("acceptance_container_topology_rejected")
    return validate_container_topology(records[0])


def validate_fresh_cluster(comment, roles, databases, custom_relations, *, topology_verified):
    """The stock postgres comment is accepted only for a fully verified empty cluster."""
    if (
        topology_verified is not True
        or comment != BUILTIN_POSTGRES_COMMENT
        or set(roles) != {"datapilot_admin"}
        or set(databases) != {"postgres"}
        or custom_relations
    ):
        raise PreparationError("acceptance_fresh_cluster_rejected")


def safe_path(path, *, root=DATA):
    path, root = Path(path), Path(root)
    if (
        not path.is_absolute()
        or path.resolve() != path
        or root.resolve() != root
        or not path.is_relative_to(root)
        or path.is_symlink()
        or path.is_junction()
    ):
        raise ValueError("acceptance path must stay in the fixed project D-drive root")
    return path


def write_record(path, value, *, exclusive=False):
    path = safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb" if exclusive else "wb") as output:
        output.write(canonical_json(value))


def private_record():
    path = safe_path(DATA / "secrets" / "db-local.json")
    _validate_private_file(path)
    value = json.loads(_read_private(path, limit=8192))
    if (
        set(value) != {"port", "passwords"}
        or value["port"] != PORT
        or set(value["passwords"]) != set(ROLES)
        or any(not isinstance(p, str) or len(p) < 32 for p in value["passwords"].values())
    ):
        raise ValueError("fixed acceptance role record required")
    return value


def url(role, database="datapilot"):
    if role not in ROLES or database not in DATABASES | {"postgres"}:
        raise ValueError("unapproved acceptance database or role")
    value = private_record()
    return URL.create(
        "postgresql+psycopg",
        username=ROLES[role],
        password=value["passwords"][role],
        host="127.0.0.1",
        port=PORT,
        database=database,
    )


def engine(role, database="datapilot", *, concurrency=2):
    return engine_for(
        url(role, database),
        pool_size=concurrency,
        max_overflow=0,
        connect_timeout=3,
        connection_attempts=1,
    )


def settings():
    # Explicit values override inherited .env and environment execution switches.
    return Settings(
        _env_file=None,
        data_dir=DATA,
        environment="test",
        deployment_mode="host",
        database_enabled=True,
        database_url=url("app").render_as_string(False),
        analytics_database_url=url("reader").render_as_string(False),
        postgres_port=PORT,
        model_enabled=False,
        queue_enabled=False,
        governance_enabled=False,
        query_cache_enabled=False,
        auth_mode="database",
        restore_quarantine=False,
        semantic_access_file=None,
    )


def prepare():
    stage("prepare_private_files")
    safe_path(DATA).mkdir(parents=True, exist_ok=True)
    for name in (
        "secrets",
        "postgres",
        "datasets",
        "verification",
        "reports",
        "charts",
        "logs",
        "performance",
    ):
        safe_path(DATA / name).mkdir(exist_ok=True)
    record_path = DATA / "secrets" / "db-local.json"
    if not record_path.exists():
        _write_private_new(
            record_path,
            canonical_json(
                {"port": PORT, "passwords": {role: secrets.token_urlsafe(36) for role in ROLES}}
            ),
        )
    value = private_record()
    outputs = {
        DATA / "secrets" / "postgres-admin.txt": value["passwords"]["admin"].encode("ascii"),
        DATA / "compose.env": f"DATAPILOT_ACCEPTANCE_DATA_DIR={DATA.as_posix()}\n".encode(),
        DATA / "runtime-settings.json": canonical_json(
            {
                "data_dir": str(DATA),
                "postgres_port": PORT,
                "credentials_file": str(record_path),
                "database": "datapilot",
                "model_enabled": False,
                "query_cache_enabled": False,
                "queue_enabled": False,
            }
        ),
    }
    for path, raw in outputs.items():
        if path.exists():
            _validate_private_file(path)
            if _read_private(path, limit=16384) != raw:
                raise ValueError("existing acceptance configuration differs; no rotation")
        else:
            _write_private_new(path, raw)
    return {
        "status": "prepared",
        "data_dir": str(DATA),
        "port": PORT,
        "services_started": False,
        "credentials_printed": False,
    }


def migration_config(expected_head):
    config = Config(str(ROOT / "alembic.ini"))
    if ScriptDirectory.from_config(config).get_heads() != [expected_head]:
        raise ValueError("expected explicit unique migration head does not match source")
    if expected_head not in SUPPORTED_HEADS:
        raise ValueError("lesson24 requires an explicitly frozen 0019/0020/0021 revision")
    if (
        expected_head == "0020_parent_tuple_sets"
        and hashlib.sha256(
            (ROOT / "migrations/versions/0020_parent_tuple_sets.py").read_bytes()
        ).hexdigest()
        != REVISION20_SHA
    ):
        raise PreparationError("acceptance_revision20_source_rejected")
    if (
        expected_head == "0021_fullscope_fk_fastpath"
        and hashlib.sha256(
            (ROOT / "migrations/versions/0021_fullscope_fk_fastpath.py").read_bytes()
        ).hexdigest()
        != REVISION21_SHA
    ):
        raise PreparationError("acceptance_revision21_source_rejected")
    return config


def archive_revision19(prepared_raw):
    # Retain this public helper name for existing offline callers. The archive
    # directory and manifest always identify the actual predecessor revision.
    revision = json.loads(prepared_raw).get("migration")
    label = {"0019_dimension_initplans": "schema19", "0020_parent_tuple_sets": "schema20"}.get(
        revision
    )
    if label is None:
        raise PreparationError("acceptance_history_revision_rejected")
    digest = hashlib.sha256(prepared_raw).hexdigest()
    archive = safe_path(DATA / "history" / (label + "-" + digest[:16]))
    if archive.exists():
        if (archive / "prepared24.json").read_bytes() != prepared_raw:
            raise PreparationError("acceptance_history_archive_rejected")
        return archive
    archive.mkdir(parents=True)
    (archive / "prepared24.json").write_bytes(prepared_raw)
    if (DATA / "performance").exists():
        shutil.copytree(safe_path(DATA / "performance"), archive / "performance")
    logs = archive / "logs"
    logs.mkdir()
    for path in (ROOT / "data/verification").glob("24-performance*.log"):
        shutil.copy2(path, logs / path.name)
    snapshot = archive / "upgrade-source-snapshot"
    files = [
        ROOT / "scripts/prepare_acceptance24.py",
        ROOT / "scripts/benchmark_acceptance24.py",
        *sorted((ROOT / "migrations/versions").glob("*.py")),
    ]
    source_sha = {}
    for path in files:
        relative = path.relative_to(ROOT)
        target = snapshot / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        raw = path.read_bytes()
        target.write_bytes(raw)
        source_sha[str(relative)] = hashlib.sha256(raw).hexdigest()
    entries = {
        str(path.relative_to(archive)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in archive.rglob("*")
        if path.is_file()
    }
    (archive / "archive-manifest.json").write_bytes(
        canonical_json(
            {
                "prepared_sha256": digest,
                label.replace("schema", "prepared") + "_sha256": digest,
                "files": entries,
                "upgrade_sources": source_sha,
                "historical_results_remain_0019": revision == "0019_dimension_initplans",
                "historical_revision": revision,
                "historical_results_are_current_acceptance": False,
                "created_at": datetime.now(UTC).isoformat(),
            }
        )
    )
    return archive


def readonly_upgrade_facts(connection):
    """Server-side row multiset hashes; return aggregate facts, never rehydrate/import rows."""
    tables = {}
    for table in RETAIL_TABLES:
        row = (
            connection.execute(
                sa.text(
                    "SELECT count(*) AS row_count, encode(sha256(convert_to(coalesce("
                    "string_agg(row_sha,'' ORDER BY row_sha),''),'UTF8')),'hex') AS rows_sha256 "
                    "FROM (SELECT encode(sha256(convert_to(to_jsonb(t)::text,'UTF8')),'hex') "
                    "AS row_sha "
                    f"FROM retail.{table} t) hashed"
                )
            )
            .mappings()
            .one()
        )
        tables[table] = dict(row)
    platform = {}
    for name in connection.scalars(
        sa.text(
            "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='platform' AND c.relkind='r' AND c.relname<>'alembic_version' "
            "ORDER BY c.relname"
        )
    ):
        if re.fullmatch(r"[a-z_][a-z0-9_]*", name) is None:
            raise PreparationError("acceptance_unexpected_platform_relation")
        platform[name] = connection.scalar(sa.text(f"SELECT count(*) FROM platform.{name}"))
    imports = [
        dict(row)
        for row in connection.execute(
            sa.text(
                "SELECT dataset_id,manifest_sha256,row_counts "
                "FROM platform.import_batches ORDER BY dataset_id"
            )
        ).mappings()
    ]
    return {"retail_tables": tables, "platform_row_counts": platform, "import_batches": imports}


def validate_upgrade_prepared(prepared, expected_head):
    if (
        expected_head not in UPGRADE_FROM
        or prepared.get("migration") != UPGRADE_FROM.get(expected_head)
        or set(prepared.get("scales", {})) != set(SCALES)
        or prepared.get("port") != PORT
    ):
        raise PreparationError("acceptance_upgrade_requires_exact_predecessor")
    for scale, (database, orders) in SCALES.items():
        item = prepared["scales"][scale]
        if item["database"] != database or item["background_orders"] != orders:
            raise PreparationError("acceptance_upgrade_dataset_identity_rejected")
        bundle = safe_path(item["bundle"])
        raw = (bundle / "manifest.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != item["manifest_sha256"]:
            raise PreparationError("acceptance_upgrade_manifest_rejected")
        manifest = json.loads(raw)
        if manifest != item["dataset"]:
            raise PreparationError("acceptance_upgrade_manifest_metadata_rejected")
        for filename, file in manifest["files"].items():
            path = safe_path(bundle / filename)
            if (
                path.parent != bundle
                or hashlib.sha256(path.read_bytes()).hexdigest() != file["sha256"]
            ):
                raise PreparationError("acceptance_upgrade_bundle_file_rejected")


def upgrade_existing(expected_head):
    stage("upgrade_validate_source_and_predecessor")
    config = migration_config(expected_head)
    prepared_path = safe_path(DATA / "prepared24.json")
    original = prepared_path.read_bytes()
    prepared = json.loads(original)
    validate_upgrade_prepared(prepared, expected_head)
    from_revision = prepared["migration"]
    upgrade_label = "upgrade" + expected_head.split("_", 1)[0].lstrip("0")
    marker = {"project": "datapilot-acceptance24", "port": PORT, "root": str(DATA)}
    if json.loads(safe_path(DATA / "cluster-ownership.json").read_bytes()) != marker:
        raise PreparationError("acceptance_upgrade_ownership_marker_rejected")
    stage("upgrade_verify_topology_and_cluster_ownership")
    topology = inspect_container_topology()
    admin = engine("admin", "postgres")
    try:
        with admin.connect() as connection:
            actual = connection.scalar(
                sa.text(
                    "SELECT shobj_description(oid,'pg_database') FROM pg_database "
                    "WHERE datname='postgres'"
                )
            )
            expected = (
                "datapilot-acceptance24:" + hashlib.sha256(canonical_json(marker)).hexdigest()
            )
            if actual != expected:
                raise PreparationError("acceptance_upgrade_database_ownership_rejected")
    finally:
        admin.dispose()
    stage("upgrade_archive_predecessor_evidence")
    archive = archive_revision19(original)
    before, after = {}, {}
    # Preflight every database before the first policy DDL. All facts are read-only.
    for scale, (database, _) in SCALES.items():
        stage("upgrade_" + scale + "_readonly_dataset_preflight")
        owned = engine("owner", database)
        try:
            with owned.begin() as connection:
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                revision = connection.scalar(
                    sa.text("SELECT version_num FROM platform.alembic_version")
                )
                if revision != from_revision:
                    raise PreparationError("acceptance_upgrade_live_revision_rejected")
                before[scale] = readonly_upgrade_facts(connection)
                counts = {
                    name: item["row_count"] for name, item in before[scale]["retail_tables"].items()
                }
                expected = prepared["scales"][scale]
                imports = before[scale]["import_batches"]
                if (
                    counts != expected["actual_table_counts"]
                    or len(imports) != 1
                    or imports[0]["manifest_sha256"] != expected["manifest_sha256"]
                    or imports[0]["row_counts"] != counts
                ):
                    raise PreparationError("acceptance_upgrade_live_dataset_rejected")
        finally:
            owned.dispose()
    write_record(
        DATA / (upgrade_label + "-before-facts.json"), {"archive": str(archive), "facts": before}
    )
    for scale, (database, _) in SCALES.items():
        stage("upgrade_" + scale + "_owner_alembic_" + expected_head)
        owned = engine("owner", database)
        try:
            with owned.begin() as connection:
                config.attributes["connection"] = connection
                command.upgrade(config, expected_head)
                after[scale] = readonly_upgrade_facts(connection)
                if before[scale] != after[scale]:
                    raise PreparationError("acceptance_upgrade_changed_logical_data")
            prepared["scales"][scale][upgrade_label] = {
                "from": from_revision,
                "to": expected_head,
                "data_facts_unchanged": True,
                "facts_sha256": hashlib.sha256(canonical_json(after[scale])).hexdigest(),
                "import_repeated": False,
                "vacuum_repeated": False,
            }
            write_record(
                DATA / (upgrade_label + "-progress.json"),
                {
                    "completed_scales": list(after),
                    "old_prepared_sha256": hashlib.sha256(original).hexdigest(),
                    "facts": after,
                },
            )
        finally:
            owned.dispose()
    prepared["migration"] = expected_head
    prepared["cluster_topology"] = topology
    prepared["upgraded_at"] = datetime.now(UTC).isoformat()
    prepared["lineage"] = {
        "from_revision": from_revision,
        "old_prepared_sha256": hashlib.sha256(original).hexdigest(),
        "archive": str(archive),
        "old_results_are_not_current_acceptance": True,
        "target_revision": expected_head,
        "target_revision_sha256": REVISION21_SHA
        if expected_head == "0021_fullscope_fk_fastpath"
        else REVISION20_SHA,
        "previous_lineage": prepared.get("lineage"),
    }
    temporary = safe_path(DATA / ("prepared24-" + upgrade_label + ".pending.json"))
    write_record(temporary, prepared)
    os.replace(temporary, prepared_path)
    write_record(
        DATA / (upgrade_label + "-after-facts.json"),
        {"facts": after, "equal_before": before == after},
    )
    return {
        "status": "upgraded",
        "migration": expected_head,
        "archive": str(archive),
        "evidence": str(prepared_path),
        "new_pilot_required": True,
    }


def maintain_import(admin_engine):
    """Only the fixed new cluster, after its atomic import transaction commits."""
    with admin_engine.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
        database = connection.scalar(sa.text("SELECT current_database()"))
        if database not in DATABASES:
            raise ValueError("post-import maintenance requires an acceptance database")
        for table in RETAIL_TABLES:
            connection.exec_driver_sql(f"VACUUM (ANALYZE) retail.{table}")
        heap = [
            dict(row)
            for row in connection.execute(
                sa.text(
                    "SELECT c.relname, c.relpages, c.relallvisible, c.reltuples "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='retail' AND c.relkind IN ('r','p') ORDER BY c.relname"
                )
            ).mappings()
        ]
        indexes = [
            dict(row)
            for row in connection.execute(
                sa.text(
                    "SELECT t.relname AS table_name, i.relname AS index_name, "
                    "x.indisvalid, x.indisready, x.indnkeyatts, x.indnatts "
                    "FROM pg_index x JOIN pg_class t ON t.oid=x.indrelid "
                    "JOIN pg_class i ON i.oid=x.indexrelid "
                    "JOIN pg_namespace n ON n.oid=t.relnamespace "
                    "WHERE n.nspname='retail' ORDER BY t.relname,i.relname"
                )
            ).mappings()
        ]
    return {
        "operation": "VACUUM (ANALYZE)",
        "transaction": "AUTOCOMMIT after import commit",
        "relations": list(RETAIL_TABLES),
        "heap_visibility": heap,
        "indexes": indexes,
        "data_condition": "static simulated import; vacuumed; not a continuous-write SLA",
    }


def initialize(expected_head):
    stage("validate_frozen_migration")
    config = migration_config(expected_head)
    marker_path = DATA / "cluster-ownership.json"
    marker = {"project": "datapilot-acceptance24", "port": PORT, "root": str(DATA)}
    stage("verify_container_topology")
    topology = inspect_container_topology()
    stage("bootstrap_preflight")
    admin = engine("admin", "postgres")
    try:
        with admin.begin() as connection:
            if connection.scalar(sa.text("SELECT current_user")) != "datapilot_admin":
                raise ValueError("acceptance bootstrap requires its fixed admin role")
            if connection.scalar(sa.text("SHOW server_version_num"))[:2] != "18":
                raise ValueError("acceptance PostgreSQL 18 required")
            if int(connection.scalar(sa.text("SHOW max_locks_per_transaction"))) != 512:
                raise ValueError("acceptance resource profile mismatch")
            comment = connection.scalar(
                sa.text(
                    "SELECT shobj_description(oid,'pg_database') FROM pg_database "
                    "WHERE datname='postgres'"
                )
            )
            tag = "datapilot-acceptance24:" + hashlib.sha256(canonical_json(marker)).hexdigest()
            existing = connection.scalars(
                sa.text("SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%'")
            ).all()
            stage("verify_cluster_ownership")
            if comment != tag:
                databases = connection.scalars(
                    sa.text("SELECT datname FROM pg_database WHERE NOT datistemplate")
                ).all()
                custom_relations = connection.scalar(
                    sa.text(
                        "SELECT EXISTS (SELECT 1 FROM pg_class c "
                        "JOIN pg_namespace n ON n.oid=c.relnamespace "
                        "WHERE n.nspname NOT IN ('pg_catalog','information_schema') "
                        "AND n.nspname NOT LIKE 'pg_toast%' AND n.nspname NOT LIKE 'pg_temp%')"
                    )
                )
                validate_fresh_cluster(
                    comment, existing, databases, custom_relations, topology_verified=bool(topology)
                )
            if marker_path.exists() and json.loads(marker_path.read_bytes()) != marker:
                raise PreparationError("acceptance_local_ownership_marker_rejected")
            stage("bootstrap_roles")
            connection.execute(sa.text("COMMENT ON DATABASE postgres IS '" + tag + "'"))
            value = private_record()
            for role, name in ROLES.items():
                if role == "admin" or name in existing:
                    continue
                connection.execute(
                    sa.text(
                        "SELECT set_config('datapilot.bootstrap_role',:role,true), "
                        "set_config('datapilot.bootstrap_password',:password,true)"
                    ),
                    {"role": name, "password": value["passwords"][role]},
                )
                connection.execute(
                    sa.text("""DO $$ BEGIN
                  EXECUTE format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE '
                    || 'NOREPLICATION NOBYPASSRLS PASSWORD %L',
                    current_setting('datapilot.bootstrap_role'),
                    current_setting('datapilot.bootstrap_password'));
                END $$""")
                )
            connection.execute(
                sa.text("ALTER ROLE datapilot_reader SET default_transaction_read_only=on")
            )
            connection.execute(sa.text("ALTER ROLE datapilot_reader SET statement_timeout='3s'"))
            connection.execute(sa.text("ALTER ROLE datapilot_reader SET lock_timeout='1s'"))
        if not marker_path.exists():
            write_record(marker_path, marker, exclusive=True)
        stage("create_acceptance_databases")
        with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            for database in sorted(DATABASES):
                if not connection.scalar(
                    sa.text("SELECT 1 FROM pg_database WHERE datname=:name"), {"name": database}
                ):
                    connection.exec_driver_sql(f"CREATE DATABASE {database} OWNER datapilot_owner")
    finally:
        admin.dispose()
    prepared = {
        "created_at": datetime.now(UTC).isoformat(),
        "migration": expected_head,
        "port": PORT,
        "seed": SEED,
        "scales": {},
        "cluster_topology": topology,
    }
    for scale, (database, orders) in SCALES.items():
        stage("initialize_" + scale + "_schema")
        engines = {role: engine(role, database) for role in ("admin", "owner", "ingest")}
        try:
            with engines["admin"].begin() as connection:
                connection.exec_driver_sql(f"REVOKE ALL ON DATABASE {database} FROM PUBLIC")
                connection.exec_driver_sql(
                    f"GRANT CONNECT ON DATABASE {database} TO "
                    "datapilot_owner,datapilot_ingest,datapilot_reader,datapilot_app"
                )
                connection.exec_driver_sql("REVOKE ALL ON SCHEMA public FROM PUBLIC")
                for schema in ("retail", "platform"):
                    connection.exec_driver_sql(
                        f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION datapilot_owner"
                    )
                prepare_rls_view_role(connection)
            try:
                with engines["owner"].begin() as connection:
                    config.attributes["connection"] = connection
                    command.upgrade(config, expected_head)
            finally:
                with engines["admin"].begin() as connection:
                    connection.exec_driver_sql(
                        "REVOKE CREATE ON SCHEMA retail FROM datapilot_rls_view"
                    )
            bundle, manifest = publish_bundle(DATA / "datasets" / scale, SEED, orders)
            stage("initialize_" + scale + "_atomic_import")
            imported = import_bundle(engines["ingest"], bundle)
            stage("initialize_" + scale + "_post_import_maintenance")
            maintenance = maintain_import(engines["admin"])
            with engines["owner"].begin() as connection:
                counts = {}
                for table in RETAIL_TABLES:
                    counts[table] = connection.scalar(
                        sa.text(f"SELECT count(*) FROM retail.{table}")
                    )
            if counts != imported["row_counts"]:
                raise ValueError("actual table counts differ from validated import")
            prepared["scales"][scale] = {
                "database": database,
                "bundle": str(bundle),
                "background_orders": orders,
                "manifest_sha256": hashlib.sha256(
                    (bundle / "manifest.json").read_bytes()
                ).hexdigest(),
                "dataset": manifest.model_dump(mode="json"),
                "actual_table_counts": counts,
                "total_rows": sum(counts.values()),
                "import": imported,
                "maintenance": maintenance,
            }
            write_record(DATA / "prepared24.json", prepared)
        finally:
            for item in engines.values():
                item.dispose()
    return {
        "status": "initialized",
        "evidence": str(DATA / "prepared24.json"),
        "databases": sorted(DATABASES),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--prepare", action="store_true")
    mode.add_argument("--initialize", action="store_true")
    mode.add_argument("--upgrade-existing", action="store_true")
    parser.add_argument("--expected-head")
    args = parser.parse_args()
    if (args.initialize or args.upgrade_existing) and not args.expected_head:
        parser.error(
            "initialization/upgrade requires --expected-head with an explicit frozen revision"
        )
    try:
        if args.prepare:
            result = prepare()
        elif args.upgrade_existing:
            result = upgrade_existing(args.expected_head)
        else:
            result = initialize(args.expected_head)
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_type": type(error).__name__,
                    "stage": ACTIVE_STAGE,
                    "code": getattr(error, "code", "acceptance_preparation_failed"),
                }
            )
        )
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
