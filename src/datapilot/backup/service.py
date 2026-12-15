"""The CLI's fixed operations; no shell, arbitrary SQL file or arbitrary exec."""

import ast
import copy
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import psycopg

from datapilot.backup.database import (
    CONSTRAINT_NORMALIZATION,
    capture_roles,
    constraint_rows,
    constraint_semantics,
    database_fingerprint,
    maintenance_state,
    query,
    restore_roles,
    validate_roles,
    verify_constraint_semantics,
    verify_recovery_payloads,
)
from datapilot.backup.files import (
    BackupError,
    checked_path,
    copy_tree,
    digest,
    file_proof,
    private_directory,
    require,
    tree_proof,
    write_json,
)

ID = re.compile(r"23-[a-f0-9]{32}\Z")
POSTGRES_IMAGE = (
    "postgres:18.6-alpine@sha256:898c60cb390d1085bc97bdd6a1ae968757421df394b071848b52b1c09c89d6a5"
)
SOURCE_CONTAINER = "datapilot-postgres-1"
SOURCE_PROJECT = "datapilot"
SOURCE_PORT = 55433
RESTORE_PORTS = tuple(range(55434, 55440))
FOLDERS = ("secrets", "reports", "charts", "redis", "redis-runtime", "datasets", "logs")
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
REVISION = re.compile(r"[0-9]{4}_[a-z0-9_]{1,100}\Z")
LEGACY_APP_IMAGE = "datapilot-app:lesson23"
BOOTSTRAP_PATH = "/opt/venv/lib/python3.13/site-packages/datapilot/deployment/bootstrap.py"


def now():
    return datetime.now(UTC).isoformat()


def validate_data_root(data):
    data = checked_path(data)
    require(data.is_absolute() and data != Path(data.anchor), "dedicated_data_root_required")
    require(os.name != "nt" or data.drive.upper() == "D:", "data_must_be_on_D")
    require(data.is_dir(), "data_root_missing")
    return data


def run(arguments, *, incoming=None, outgoing=None):
    """Every caller supplies a fixed executable/subcommand, never shell text."""
    try:
        result = subprocess.run(
            arguments,
            stdin=incoming,
            stdout=outgoing if outgoing is not None else subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=1800,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise BackupError("owned_docker_operation_failed") from None
    require(result.returncode == 0, "owned_docker_operation_failed")
    return result.stdout


def inspect(container):
    require(
        container == SOURCE_CONTAINER
        or re.fullmatch(r"datapilot-restore23-[a-f0-9]{32}-postgres-1", container),
        "container_name_forbidden",
    )
    rows = json.loads(run(["docker", "inspect", container]))
    require(isinstance(rows, list) and len(rows) == 1, "container_inspect_invalid")
    return rows[0]


def check_postgres(record, *, project, container, pg_root, port):
    require(record.get("Name", "").lstrip("/") == container, "container_name_mismatch")
    labels = record.get("Config", {}).get("Labels", {}) or {}
    require(
        labels.get("com.docker.compose.project") == project
        and labels.get("com.docker.compose.service") == "postgres",
        "container_not_owned_postgres",
    )
    require(record.get("Config", {}).get("Image") == POSTGRES_IMAGE, "postgres_image_mismatch")
    require(record.get("State", {}).get("Running") is True, "postgres_not_running")
    mounts = record.get("Mounts", [])
    candidates = [row for row in mounts if row.get("Destination") == "/var/lib/postgresql"]
    require(
        len(candidates) == 1 and candidates[0].get("Type") == "bind", "postgres_bind_mount_required"
    )
    actual = str(candidates[0].get("Source", "")).replace("\\", "/").lower().rstrip("/")
    expected = str(checked_path(pg_root)).replace("\\", "/").lower().rstrip("/")
    # Windows Docker Desktop versions report D:/... or /run/desktop/mnt/host/d/... .
    if os.name == "nt":
        alternate = "/run/desktop/mnt/host/" + expected[0] + expected[2:]
        require(actual in (expected, alternate), "postgres_bind_source_mismatch")
    else:
        require(actual == expected, "postgres_bind_source_mismatch")
    bindings = record.get("HostConfig", {}).get("PortBindings", {}).get("5432/tcp", [])
    require(
        bindings == [{"HostIp": "127.0.0.1", "HostPort": str(port)}],
        "postgres_loopback_port_mismatch",
    )


def load_json(path):
    return json.loads(checked_path(path, file=True).read_text("utf-8"))


def maintenance_proof(data, path):
    path = checked_path(path, root=data / "verification", file=True)
    record = load_json(path)
    require(
        record.get("version") == 1 and record.get("project") == SOURCE_PROJECT,
        "maintenance_proof_invalid",
    )
    require(
        all(
            record.get(key) is True
            for key in (
                "api_stopped",
                "worker_stopped",
                "host_writers_stopped",
                "external_writers_frozen",
            )
        ),
        "maintenance_stop_attestation_required",
    )
    try:
        elapsed = (
            datetime.now(UTC) - datetime.fromisoformat(record["captured_at"])
        ).total_seconds()
    except (ValueError, TypeError, KeyError):
        raise BackupError("maintenance_proof_time_invalid") from None
    require(0 <= elapsed <= 1800, "maintenance_proof_expired")
    return {"file": str(path), **file_proof(path)}


def cold_services():
    raw = run(["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=datapilot"])
    ids = raw.decode().splitlines()
    require(
        bool(ids) and all(re.fullmatch(r"[a-f0-9]{12,64}", value) for value in ids),
        "source_compose_inventory_missing",
    )
    records = json.loads(run(["docker", "inspect", *ids]))
    found, proof = set(), []
    for record in records:
        labels = record.get("Config", {}).get("Labels", {}) or {}
        require(labels.get("com.docker.compose.project") == SOURCE_PROJECT, "foreign_container")
        service = labels.get("com.docker.compose.service")
        if service in {"api", "worker", "redis", "redis-runtime"}:
            running = record.get("State", {}).get("Running")
            require(running is False, "maintenance_service_still_running")
            require(service not in found, "duplicate_source_service")
            found.add(service)
            item = {"service": service, "container_id": record["Id"], "running": False}
            if service in {"api", "worker"}:
                require(
                    record.get("Name") == f"/datapilot-{service}-1"
                    and isinstance(record.get("Image"), str)
                    and IMAGE_ID.fullmatch(record["Image"])
                    and re.fullmatch(r"[a-f0-9]{64}", record.get("Id", "")),
                    "source_application_identity_invalid",
                )
                require(
                    record.get("HostConfig", {}).get("ReadonlyRootfs") is True
                    and all(
                        not (
                            BOOTSTRAP_PATH == mount.get("Destination", "")
                            or BOOTSTRAP_PATH.startswith(
                                mount.get("Destination", "").rstrip("/") + "/"
                            )
                        )
                        for mount in record.get("Mounts", [])
                    ),
                    "source_bootstrap_must_be_image_file",
                )
                item["image_id"] = record["Image"]
            proof.append(item)
    require({"api", "worker", "redis", "redis-runtime"} <= found, "cold_source_containers_required")
    require(
        len({item["image_id"] for item in proof if "image_id" in item}) == 1,
        "source_application_images_differ",
    )
    return sorted(proof, key=lambda row: row["service"])


def schema_revision(connection):
    rows = query(connection, "SELECT version_num FROM platform.alembic_version")
    require(
        len(rows) == 1
        and isinstance(rows[0].get("version_num"), str)
        and REVISION.fullmatch(rows[0]["version_num"]),
        "source_schema_revision_invalid",
    )
    return rows[0]["version_num"]


def source_application(services, revision):
    """Read only fixed bootstrap code from a stopped owned API; never execute it."""
    apps = {item["service"]: item for item in services if item["service"] in {"api", "worker"}}
    require(
        set(apps) == {"api", "worker"}
        and apps["api"].get("image_id") == apps["worker"].get("image_id")
        and isinstance(apps["api"].get("image_id"), str)
        and IMAGE_ID.fullmatch(apps["api"]["image_id"]),
        "source_application_images_differ",
    )
    archive = run(["docker", "cp", "datapilot-api-1:" + BOOTSTRAP_PATH, "-"])
    require(
        isinstance(archive, bytes) and len(archive) <= 131072, "source_bootstrap_archive_invalid"
    )
    try:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as bundle:
            members = bundle.getmembers()
            require(
                len(members) == 1
                and members[0].name == "bootstrap.py"
                and members[0].isfile()
                and 0 < members[0].size <= 65536,
                "source_bootstrap_archive_invalid",
            )
            raw = bundle.extractfile(members[0]).read(65537)
        tree = ast.parse(raw)
        assignments = [
            node.value
            for node in tree.body
            if isinstance(node, ast.Assign)
            and any(
                isinstance(target, ast.Name) and target.id == "EXPECTED_SCHEMA_HEAD"
                for target in node.targets
            )
        ]
        require(
            len(assignments) == 1
            and isinstance(assignments[0], ast.Constant)
            and isinstance(assignments[0].value, str),
            "source_bootstrap_revision_invalid",
        )
        require(assignments[0].value == revision, "source_image_schema_mismatch")
    except (tarfile.TarError, SyntaxError, ValueError, UnicodeError, AttributeError):
        raise BackupError("source_bootstrap_archive_invalid") from None
    return {
        "version": 1,
        "image_id": apps["api"]["image_id"],
        "schema_revision": revision,
        "bootstrap_sha256": hashlib.sha256(raw).hexdigest(),
    }


def restore_app_image(manifest):
    """Old protocol packages use the retained lesson23 image; no arbitrary tags."""
    source = manifest.get("source", {})
    if "application" not in source:
        return LEGACY_APP_IMAGE
    application = source["application"]
    require(
        isinstance(application, dict)
        and application.get("version") == 1
        and isinstance(application.get("image_id"), str)
        and IMAGE_ID.fullmatch(application["image_id"])
        and isinstance(application.get("schema_revision"), str)
        and REVISION.fullmatch(application["schema_revision"])
        and isinstance(application.get("bootstrap_sha256"), str)
        and re.fullmatch(r"[a-f0-9]{64}", application["bootstrap_sha256"]),
        "backup_application_metadata_invalid",
    )
    return application["image_id"]


def connect(data, port, *, database="datapilot"):
    password = checked_path(data / "secrets/postgres-admin.txt", root=data, file=True)
    return psycopg.connect(
        host="127.0.0.1",
        port=port,
        dbname=database,
        user="datapilot_admin",
        password=password.read_text("utf-8").strip(),
        connect_timeout=10,
        application_name="datapilot-backup23",
        autocommit=True,
    )


def transaction(connection):
    connection.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
    connection.execute("SET LOCAL statement_timeout='120000ms'")
    connection.execute("SET LOCAL lock_timeout='2000ms'")


def run_directory(data, parent, identifier=None):
    directory = checked_path(data / parent, root=data)
    directory.mkdir(exist_ok=True, mode=0o700)
    identifier = identifier or "23-" + uuid4().hex
    require(bool(ID.fullmatch(identifier)), "run_id_invalid")
    return private_directory(directory / identifier)


def inventory(root):
    return {
        name: proof
        for name, proof in tree_proof(root).items()
        if name not in {"manifest.json", "restore.json", "verification.json"}
    }


def backup(data, proof_path):
    data = validate_data_root(data)
    proof = maintenance_proof(data, proof_path)
    check_postgres(
        inspect(SOURCE_CONTAINER),
        project=SOURCE_PROJECT,
        container=SOURCE_CONTAINER,
        pg_root=data / "postgres",
        port=SOURCE_PORT,
    )
    services = cold_services()
    # Recovery key must be valid before creating an otherwise misleading backup.
    from datapilot.recovery.crypto import Vault

    recovery_key_id = Vault(data).key_id
    root = run_directory(data, "backups")
    manifest = {
        "version": 1,
        "backup_id": root.name,
        "status": "creating",
        "created_at": now(),
        "source": {
            "project": SOURCE_PROJECT,
            "container": SOURCE_CONTAINER,
            "port": SOURCE_PORT,
            "data_root": str(data),
            "database": "datapilot",
            "postgres_image": POSTGRES_IMAGE,
        },
        "maintenance": proof,
        "services": services,
        "recovery_key_id": recovery_key_id,
        "restore_policy": "quarantine_no_worker_no_model",
        "redis_policy": "stopped_cold_copy_included;runtime_cache_must_invalidate_before_resume",
    }
    write_json(root / "manifest.json", manifest)
    try:
        with connect(data, SOURCE_PORT) as connection:
            transaction(connection)
            manifest["source"]["application"] = source_application(
                services, schema_revision(connection)
            )
            manifest["maintenance_database"] = maintenance_state(connection)
            exported = query(connection, "SELECT pg_export_snapshot() AS snapshot")[0]["snapshot"]
            require(bool(re.fullmatch(r"[a-fA-F0-9-]+", exported)), "snapshot_id_invalid")
            manifest["snapshot_id"] = exported
            roles = capture_roles(connection)
            write_json(root / "roles.json", roles)
            manifest["roles_sha256"] = digest(roles)
            manifest["database_fingerprint"] = database_fingerprint(connection)
            manifest["constraint_semantics"] = constraint_semantics(connection)
            require(
                manifest["constraint_semantics"]["source_original"]
                == manifest["database_fingerprint"]["catalog"]["constraints"],
                "constraint_snapshot_mismatch",
            )
            manifest["recovery_payloads"] = verify_recovery_payloads(connection, data)
            with (root / "database.dump").open("xb") as target:
                run(
                    [
                        "docker",
                        "exec",
                        SOURCE_CONTAINER,
                        "pg_dump",
                        "-U",
                        "datapilot_admin",
                        "--format=custom",
                        "--create",
                        "--snapshot=" + exported,
                        "--dbname=datapilot",
                    ],
                    outgoing=target,
                )
                target.flush()
                os.fsync(target.fileno())
            # Same exported snapshot: catalog verification and dump see one state.
            from datapilot.reports.files import ArtifactFiles

            artifacts = ArtifactFiles(data)
            ready = query(
                connection,
                "SELECT manifest,manifest_sha256,manifest_size "
                "FROM platform.report_artifacts WHERE status='ready'",
            )
            for row in ready:
                artifacts.verify(row["manifest"], row["manifest_sha256"], row["manifest_size"])
            manifest["ready_reports_verified"] = len(ready)
            for name in FOLDERS:
                copy_tree(data / name, root / name)
            require(capture_roles(connection) == roles, "source_roles_changed")
            connection.execute("ROLLBACK")
        # Check a fresh snapshot as well: writes during the window must fail the
        # backup, rather than hide behind the exported MVCC snapshot.
        with connect(data, SOURCE_PORT) as connection:
            transaction(connection)
            maintenance_state(connection)
            require(
                database_fingerprint(connection) == manifest["database_fingerprint"],
                "source_database_changed_during_backup",
            )
            require(capture_roles(connection) == roles, "source_roles_changed")
            require(
                schema_revision(connection) == manifest["source"]["application"]["schema_revision"],
                "source_schema_changed_during_backup",
            )
            connection.execute("ROLLBACK")
        require(cold_services() == services, "source_services_changed_during_backup")
        require(
            source_application(services, manifest["source"]["application"]["schema_revision"])
            == manifest["source"]["application"],
            "source_application_changed_during_backup",
        )
        for name in FOLDERS:
            require(
                tree_proof(data / name) == tree_proof(root / name),
                "source_files_changed_during_backup",
            )
        manifest.update(status="complete", finished_at=now(), files=inventory(root))
        write_json(root / "manifest.json", manifest, replace=True)
        return {
            "status": "complete",
            "backup_id": root.name,
            "files": len(manifest["files"]),
            "manifest_sha256": file_proof(root / "manifest.json")["sha256"],
        }
    except Exception as error:
        manifest.update(
            status="failed",
            finished_at=now(),
            code=str(error) if isinstance(error, BackupError) else "backup_failed",
        )
        write_json(root / "manifest.json", manifest, replace=True)
        raise BackupError(manifest["code"]) from None


def load_backup(data, identifier):
    require(isinstance(identifier, str) and bool(ID.fullmatch(identifier)), "backup_id_invalid")
    root = checked_path(data / "backups" / identifier, root=data / "backups")
    manifest = load_json(root / "manifest.json")
    require(
        manifest.get("version") == 1
        and manifest.get("backup_id") == identifier
        and manifest.get("status") == "complete",
        "complete_backup_required",
    )
    require(manifest.get("files") == inventory(root), "backup_integrity_mismatch")
    require(
        all((root / folder).is_dir() for folder in FOLDERS)
        and {"roles.json", "database.dump"} <= set(manifest["files"]),
        "backup_bundle_incomplete",
    )
    roles = validate_roles(load_json(root / "roles.json"))
    require(digest(roles) == manifest["roles_sha256"], "role_bundle_digest_mismatch")
    return root, manifest


def resume(data, identifier):
    data = validate_data_root(data)
    root, manifest = load_backup(data, identifier)
    return {
        "status": "verified_offline",
        "backup_id": root.name,
        "files": len(manifest["files"]),
        "restore_policy": manifest["restore_policy"],
    }


def prepare_restore(data, identifier, port):
    data = validate_data_root(data)
    source, manifest = load_backup(data, identifier)
    app_image = restore_app_image(manifest)
    require(port in RESTORE_PORTS, "isolated_restore_port_required")
    root = run_directory(data, "restores")
    suffix = root.name.removeprefix("23-")
    project = "datapilot-restore23-" + suffix
    record = {
        "version": 1,
        "restore_id": root.name,
        "backup_id": identifier,
        "backup_manifest_sha256": file_proof(source / "manifest.json")["sha256"],
        "created_at": now(),
        "status": "preparing",
        "project": project,
        "container": project + "-postgres-1",
        "data_root": str(root),
        "port": port,
        "database": "datapilot",
        "quarantine": True,
        "app_image": app_image,
    }
    write_json(root / "restore.json", record)
    try:
        for name in ("secrets", "reports", "charts", "datasets", "logs"):
            copy_tree(source / name, root / name)
        # Cold Redis data is preserved, never silently discarded. Recovery PG is
        # isolated and does not start Redis, a worker or model HTTP execution.
        for name in ("redis", "redis-runtime"):
            copy_tree(source / name, root / name)
        for name in ("postgres", "verification", "cache"):
            (root / name).mkdir(mode=0o700)
        # Derive only the two container-facing DB credentials; retain the frozen
        # source secrets byte-for-byte so the bundle can still be verified.
        credentials = load_json(root / "secrets/db-local.json")
        deployment = root / "deployment"
        deployment.mkdir(mode=0o700)
        exported = deployment / "secrets"
        exported.mkdir(mode=0o700)
        for role in ("app", "reader"):
            password = credentials["passwords"][role]
            require(
                isinstance(password, str) and re.fullmatch(r"[A-Za-z0-9_-]{32,128}", password),
                "invalid_designated_role_credential",
            )
            with (exported / ("postgres-" + role + ".txt")).open("xb") as target:
                target.write(password.encode("ascii"))
        env = {
            "DATAPILOT_RESTORE_PROJECT": project,
            "DATAPILOT_RESTORE_DATA_DIR": root.as_posix(),
            "DATAPILOT_RESTORE_POSTGRES_PORT": str(port),
            "DATAPILOT_RESTORE_APP_IMAGE": app_image,
            "DATAPILOT_DATA_DIR": root.as_posix(),
            "DATAPILOT_POSTGRES_PORT": str(port),
        }
        with (root / "compose.env").open("x", encoding="utf-8", newline="\n") as target:
            target.write("".join(f"{key}={value}\n" for key, value in env.items()))
        record.update(status="prepared", files=inventory(root))
        write_json(root / "restore.json", record, replace=True)
        return {
            "status": "prepared",
            "restore_id": root.name,
            "project": project,
            "port": port,
            "env_file": str(root / "compose.env"),
            "quarantine": True,
            "next": (
                "docker compose --env-file <env_file> "
                "-f deploy/compose.restore23.yaml up -d postgres"
            ),
        }
    except Exception:
        record.update(status="failed_prepare", finished_at=now())
        write_json(root / "restore.json", record, replace=True)
        raise BackupError("restore_prepare_failed") from None


def restore_record(data, identifier):
    require(isinstance(identifier, str) and bool(ID.fullmatch(identifier)), "restore_id_invalid")
    root = checked_path(data / "restores" / identifier, root=data / "restores")
    record = load_json(root / "restore.json")
    project = "datapilot-restore23-" + identifier.removeprefix("23-")
    require(
        record.get("version") == 1
        and record.get("restore_id") == identifier
        and record.get("project") == project
        and record.get("container") == project + "-postgres-1"
        and record.get("data_root") == str(root)
        and record.get("database") == "datapilot"
        and record.get("port") in RESTORE_PORTS
        and record.get("quarantine") is True,
        "restore_ownership_invalid",
    )
    require(
        root / "postgres" != data / "postgres" and record["port"] != SOURCE_PORT,
        "main_postgres_target_forbidden",
    )
    check_postgres(
        inspect(record["container"]),
        project=project,
        container=record["container"],
        pg_root=root / "postgres",
        port=record["port"],
    )
    source, manifest = load_backup(data, record["backup_id"])
    require(
        record["backup_manifest_sha256"] == file_proof(source / "manifest.json")["sha256"],
        "backup_manifest_changed",
    )
    return root, record, source, manifest


def restore(data, identifier):
    data = validate_data_root(data)
    root, record, source, manifest = restore_record(data, identifier)
    require(record["status"] == "prepared", "restore_not_fresh_prepared")
    with connect(root, record["port"], database="postgres") as connection:
        databases = query(connection, "SELECT datname FROM pg_database WHERE NOT datistemplate")
        require({row["datname"] for row in databases} == {"postgres"}, "restore_cluster_not_empty")
        roles = query(connection, "SELECT rolname FROM pg_roles WHERE rolname NOT LIKE 'pg_%'")
        require(
            {row["rolname"] for row in roles} == {"datapilot_admin"},
            "restore_cluster_roles_not_empty",
        )
        relations = query(
            connection,
            "SELECT n.nspname,c.relname FROM pg_class c "
            "JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname NOT LIKE 'pg_%' AND n.nspname<>'information_schema'",
        )
        require(not relations, "restore_cluster_not_empty")
        # Write before the first mutation. Any interruption requires a new unique
        # restore root; never replay pg_restore over a partially changed cluster.
        record.update(status="restoring", started_at=now())
        write_json(root / "restore.json", record, replace=True)
        try:
            restore_roles(connection, load_json(source / "roles.json"))
            with (source / "database.dump").open("rb") as incoming:
                run(
                    [
                        "docker",
                        "exec",
                        "-i",
                        record["container"],
                        "pg_restore",
                        "-U",
                        "datapilot_admin",
                        "--exit-on-error",
                        "--create",
                        "--dbname=postgres",
                    ],
                    incoming=incoming,
                )
            restore_roles(connection, load_json(source / "roles.json"), database_settings=True)
        except Exception:
            record.update(status="failed_restore", finished_at=now())
            write_json(root / "restore.json", record, replace=True)
            raise BackupError("isolated_restore_failed_new_target_required") from None
    record.update(status="restored_unverified", finished_at=now())
    write_json(root / "restore.json", record, replace=True)
    return verify(data, identifier)


def verify(data, identifier):
    data = validate_data_root(data)
    root, record, source, manifest = restore_record(data, identifier)
    require(
        record["status"] in {"restored_unverified", "verified_quarantine"},
        "restore_not_ready_to_verify",
    )
    with connect(root, record["port"]) as connection:
        transaction(connection)
        fingerprint = database_fingerprint(connection)
        actual_fingerprint = copy.deepcopy(fingerprint)
        expected_fingerprint = manifest["database_fingerprint"]
        adoption_path = root / "constraint-adoption.json"
        if not adoption_path.exists():
            adoption_path = (
                data / "backup-associations" / record["backup_id"] / "constraint-adoption.json"
            )
        constraint_algorithm = None
        constraint_evidence = None
        constraint_mode = "raw_exact"
        adoption_sha256 = None
        if "constraint_semantics" in manifest:
            constraint_evidence = manifest["constraint_semantics"]
            constraint_mode = "self_contained_semantics"
            constraint_algorithm = verify_constraint_semantics(
                connection,
                manifest["constraint_semantics"],
                expected_fingerprint["catalog"]["constraints"],
            )
            fingerprint["catalog"]["constraints"] = expected_fingerprint["catalog"]["constraints"]
        elif adoption_path.exists():
            constraint_adoption = load_json(adoption_path)
            adoption_sha256 = file_proof(adoption_path)["sha256"]
            constraint_evidence = constraint_adoption["constraint_semantics"]
            constraint_mode = "legacy_explicit_adoption"
            require(
                constraint_adoption.get("algorithm") == CONSTRAINT_NORMALIZATION
                and constraint_adoption.get("backup_id") == record["backup_id"]
                and constraint_adoption.get("backup_manifest_sha256")
                == record["backup_manifest_sha256"]
                and constraint_adoption.get("source_original")
                == expected_fingerprint["catalog"]["constraints"],
                "constraint_adoption_invalid",
            )
            constraint_algorithm = verify_constraint_semantics(
                connection,
                constraint_adoption["constraint_semantics"],
                expected_fingerprint["catalog"]["constraints"],
            )
            # Adopt only this catalog's proven equivalent text rendering; all
            # tables and every other catalog retain the original frozen hashes.
            fingerprint["catalog"]["constraints"] = constraint_adoption["source_original"]
        require(fingerprint == expected_fingerprint, "restored_database_mismatch")
        require(
            digest(capture_roles(connection)) == manifest["roles_sha256"], "restored_roles_mismatch"
        )
        recovered_payloads = verify_recovery_payloads(connection, root)
        require(
            recovered_payloads == manifest["recovery_payloads"],
            "restored_recovery_payloads_mismatch",
        )
        from datapilot.reports.files import ArtifactFiles

        files = ArtifactFiles(root)
        ready = query(
            connection,
            "SELECT manifest,manifest_sha256,manifest_size "
            "FROM platform.report_artifacts WHERE status='ready'",
        )
        for row in ready:
            files.verify(row["manifest"], row["manifest_sha256"], row["manifest_size"])
        connection.execute("ROLLBACK")
    for folder in FOLDERS:
        require(tree_proof(root / folder) == tree_proof(source / folder), "restored_files_mismatch")
    from datapilot.recovery.crypto import Vault

    require(Vault(root).key_id == manifest["recovery_key_id"], "restored_recovery_key_mismatch")
    verification = {
        "status": "verified_quarantine",
        "verified_at": now(),
        "backup_id": manifest["backup_id"],
        "restore_id": identifier,
        "database_sha256": digest(actual_fingerprint),
        "actual_database_sha256": digest(actual_fingerprint),
        "reference_database_sha256": digest(expected_fingerprint),
        "actual_database_fingerprint": actual_fingerprint,
        "roles_sha256": manifest["roles_sha256"],
        "ready_reports_verified": len(ready),
        "recovery_payloads": recovered_payloads,
        "constraint_normalization": constraint_algorithm,
        "constraint_verification": {
            "mode": constraint_mode,
            "algorithm": constraint_algorithm,
            "version": constraint_evidence["version"] if constraint_evidence else None,
            "rowcount": actual_fingerprint["catalog"]["constraints"]["rows"],
            "raw_source": expected_fingerprint["catalog"]["constraints"],
            "raw_target": actual_fingerprint["catalog"]["constraints"],
            "normalized_constraints": (
                constraint_evidence["normalized_constraints"] if constraint_evidence else None
            ),
            "structural_metadata": (
                constraint_evidence["structural_metadata"] if constraint_evidence else None
            ),
            "producer_source_sha256": (
                constraint_evidence.get("producer_source_sha256") if constraint_evidence else None
            ),
            "adoption_sha256": adoption_sha256,
        },
        "model_calls_sent": 0,
        "worker_started": False,
        "quarantine": True,
    }
    write_json(
        root / "verification.json", verification, replace=(root / "verification.json").exists()
    )
    record.update(status="verified_quarantine", verified_at=verification["verified_at"])
    write_json(root / "restore.json", record, replace=True)
    return verification


def adopt_constraints(data, identifier):
    """Explicit, additive evidence adoption for a PG deparse/reparse difference.

    Reads both clusters in snapshots. It never alters a constraint or the frozen
    backup, and never replays pg_restore. Source old hash must still match the
    original backup before a newly versioned normalized baseline is accepted.
    """
    data = validate_data_root(data)
    root, record, source, manifest = restore_record(data, identifier)
    require(record["status"] == "restored_unverified", "constraint_adoption_state_invalid")
    check_postgres(
        inspect(SOURCE_CONTAINER),
        project=SOURCE_PROJECT,
        container=SOURCE_CONTAINER,
        pg_root=data / "postgres",
        port=SOURCE_PORT,
    )
    with connect(data, SOURCE_PORT) as connection:
        transaction(connection)
        original_rows = constraint_rows(connection)
        original = {"rows": len(original_rows), "sha256": digest(original_rows)}
        require(
            original == manifest["database_fingerprint"]["catalog"]["constraints"],
            "source_constraint_frozen_baseline_mismatch",
        )
        normalized_rows = constraint_rows(connection, normalized=True)
        normalized = {"rows": len(normalized_rows), "sha256": digest(normalized_rows)}
        semantics = constraint_semantics(connection)
        require(semantics["source_original"] == original, "constraint_snapshot_mismatch")
        connection.execute("ROLLBACK")
    with connect(root, record["port"]) as connection:
        transaction(connection)
        target_original_rows = constraint_rows(connection)
        target_original = {
            "rows": len(target_original_rows),
            "sha256": digest(target_original_rows),
        }
        target_normalized = constraint_rows(connection, normalized=True)
        require(normalized_rows == target_normalized, "constraints_not_proven_equivalent")
        connection.execute("ROLLBACK")
    differences = []
    require(len(original_rows) == len(target_original_rows), "constraint_count_mismatch")
    for before, after in zip(original_rows, target_original_rows, strict=True):
        require(
            all(before[key] == after[key] for key in ("nspname", "relname", "conname")),
            "constraint_identity_mismatch",
        )
        if before != after:
            differences.append(
                {
                    "schema": before["nspname"],
                    "table": before["relname"],
                    "constraint": before["conname"],
                    "source_definition_sha256": digest(before["definition"]),
                    "restored_definition_sha256": digest(after["definition"]),
                }
            )
    adoption = {
        "version": 1,
        "algorithm": CONSTRAINT_NORMALIZATION,
        "adopted_at": now(),
        "backup_id": record["backup_id"],
        "restore_id": identifier,
        "backup_manifest_sha256": record["backup_manifest_sha256"],
        "source_original": original,
        "restored_original": target_original,
        "normalized_constraints": normalized,
        "constraint_semantics": semantics,
        "differences": differences,
        "source_backup_modified": False,
        "database_ddl_executed": False,
    }
    write_json(root / "constraint-adoption.json", adoption)
    return {
        "status": "constraint_normalization_adopted",
        "restore_id": identifier,
        "algorithm": CONSTRAINT_NORMALIZATION,
        "constraints": len(normalized_rows),
        "equivalent_deparse_differences": len(differences),
        "source_backup_modified": False,
    }
