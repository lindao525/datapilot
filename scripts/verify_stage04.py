"""Real PostgreSQL, mount, HTTP outage/recovery and backup-format verification."""

import hashlib
import json
import os
import subprocess
import sys
import time
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import urlopen

from sqlalchemy import text

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.persistence.importer import import_bundle, verify_rows
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.migrate import migrate
from datapilot.persistence.reference_sql import verify_references

ROOT = Path(__file__).resolve().parents[1]


def docker(*arguments):
    result = subprocess.run(
        ["docker", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
        check=True,
    )
    return result.stdout.strip()


def http_json(url):
    try:
        response = urlopen(url, timeout=12)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


def main():
    if Path.cwd().resolve() != ROOT:
        raise SystemExit("Run from the project root")
    settings = Settings()
    directory = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
    output_dir = settings.data_dir / "verification"
    dataset, manifest = load_bundle(directory)
    container = docker("compose", "-p", "datapilot", "ps", "-q", "postgres")
    project = docker(
        "inspect", container, "--format", '{{index .Config.Labels "com.docker.compose.project"}}'
    )
    if project != "datapilot":
        raise AssertionError("Refusing actions outside the DataPilot Compose project")
    unrelated_before = docker(
        "ps", "--filter", "label=com.docker.compose.project=docmind", "--format", "{{.ID}}"
    )
    mounts = json.loads(docker("inspect", container, "--format", "{{json .Mounts}}"))
    data_mount = next(item for item in mounts if item["Destination"] == "/var/lib/postgresql")
    if (
        data_mount["Type"] != "bind"
        or Path(data_mount["Source"]).resolve() != settings.data_dir / "postgres"
    ):
        raise AssertionError("PostgreSQL not directly bound to the configured D-drive directory")
    pg_version = settings.data_dir / "postgres/18/docker/PG_VERSION"
    if not pg_version.is_file() or pg_version.read_text().strip() != "18":
        raise AssertionError("PostgreSQL host files not found at expected location")
    migrate(settings)
    migrate(settings)
    ingest = engine_for(local_url(settings, "ingest"))
    reader = engine_for(local_url(settings, "reader"))
    admin = engine_for(local_url(settings, "admin"))
    try:
        reused = import_bundle(ingest, directory)
        sql_report = verify_references(reader, dataset)
        with admin.connect() as connection:
            data_directory = connection.scalar(text("SHOW data_directory"))
            server_version = connection.scalar(text("SHOW server_version"))
            revision = connection.scalar(text("SELECT version_num FROM platform.alembic_version"))
            role_flags = [
                dict(row)
                for row in connection.execute(
                    text(
                        "SELECT rolname,rolsuper,rolcreatedb,rolcreaterole,rolbypassrls "
                        "FROM pg_roles "
                        "WHERE rolname IN ('datapilot_owner','datapilot_ingest',"
                        "'datapilot_reader','datapilot_app') ORDER BY rolname"
                    )
                ).mappings()
            ]
    finally:
        for engine in (ingest, reader, admin):
            engine.dispose()
    if data_directory != "/var/lib/postgresql/18/docker":
        raise AssertionError("Server data_directory differs from bind layout")
    # A real API process exercises its own platform-role connection pool.
    import socket

    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    env = os.environ.copy()
    env.update(DATAPILOT_PORT=str(port), DATAPILOT_DATABASE_ENABLED="true", PYTHONUTF8="1")
    db_stopped = False
    with (output_dir / "04-api-process.log").open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            [sys.executable, "-m", "datapilot.cli"],
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        try:
            deadline = time.monotonic() + 40
            while True:
                if process.poll() is not None:
                    raise AssertionError("API failed to start")
                try:
                    status, before = http_json(base + "/health/ready")
                    if status == 200:
                        break
                except (URLError, TimeoutError):
                    pass
                if time.monotonic() > deadline:
                    raise AssertionError("API startup timed out")
                time.sleep(0.3)
            if before["checks"] != {"storage": "ok", "postgresql": "ok"}:
                raise AssertionError("API does not check the configured database")
            docker("compose", "-p", "datapilot", "stop", "-t", "10", "postgres")
            db_stopped = True
            down_status, down = http_json(base + "/health/ready")
            live_status, _ = http_json(base + "/health/live")
            if (
                down_status != 503
                or down["checks"]["postgresql"] != "unavailable"
                or live_status != 200
            ):
                raise AssertionError("Database outage health semantics failed")
            docker(
                "compose", "-p", "datapilot", "up", "-d", "--force-recreate", "--wait", "postgres"
            )
            db_stopped = False
            after_status, after = http_json(base + "/health/ready")
            if after_status != 200 or after["checks"]["postgresql"] != "ok":
                raise AssertionError("API connection pool did not recover")
        finally:
            if db_stopped:
                docker("compose", "-p", "datapilot", "up", "-d", "--wait", "postgres")
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
    new_container = docker("compose", "-p", "datapilot", "ps", "-q", "postgres")
    if new_container == container:
        raise AssertionError("Persistence test did not recreate the container")
    reader = engine_for(local_url(settings, "reader"))
    try:
        with reader.connect() as connection:
            persisted_counts = verify_rows(connection, dataset)
    finally:
        reader.dispose()
    backup = (
        settings.data_dir
        / "backups"
        / ("04-datapilot-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ") + ".dump")
    )
    with backup.open("xb") as output:
        subprocess.run(
            [
                "docker",
                "exec",
                new_container,
                "pg_dump",
                "-U",
                "datapilot_admin",
                "-d",
                "datapilot",
                "-Fc",
            ],
            cwd=ROOT,
            stdout=output,
            stderr=subprocess.PIPE,
            timeout=60,
            check=True,
        )
    with backup.open("rb") as source:
        listing = subprocess.run(
            ["docker", "exec", "-i", new_container, "pg_restore", "--list"],
            cwd=ROOT,
            stdin=source,
            capture_output=True,
            timeout=60,
            check=True,
        )
    (output_dir / "04-backup-list.txt").write_bytes(listing.stdout)
    unrelated_after = docker(
        "ps", "--filter", "label=com.docker.compose.project=docmind", "--format", "{{.ID}}"
    )
    if unrelated_before != unrelated_after:
        raise AssertionError("Observed docmind container identities changed during verification")
    record = {
        "checked_at_utc": datetime.now(UTC).isoformat(),
        "result": "passed",
        "server_version": server_version,
        "migration_revision": revision,
        "migration_repeat_verified": True,
        "packages": {name: version(name) for name in ("sqlalchemy", "psycopg", "alembic")},
        "dataset_id": manifest.dataset_id,
        "import_reuse_status": reused["status"],
        "persisted_row_counts": persisted_counts,
        "sql_references": sql_report,
        "role_flags": role_flags,
        "data_mount": data_mount,
        "server_data_directory": data_directory,
        "host_version_file": str(pg_version),
        "postgres_logs_directory": str(settings.data_dir / "postgres/18/docker/log"),
        "old_container": container,
        "new_container": new_container,
        "container_recreation_persistence_verified": True,
        "http_before": before,
        "http_during_outage": {"status_code": down_status, "body": down},
        "http_after_recovery": after,
        "liveness_during_outage": live_status,
        "verification_api_stopped": True,
        "backup": {
            "path": str(backup),
            "bytes": backup.stat().st_size,
            "sha256": hashlib.sha256(backup.read_bytes()).hexdigest(),
            "pg_restore_list_passed": True,
            "full_restore_verified": False,
        },
        "docmind_container_ids_unchanged": True,
        "passwords_or_dsn_recorded": False,
        "rls_or_model_sql_gateway_implemented": False,
    }
    path = output_dir / "04-postgresql-verification.json"
    path.write_text(json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"Stage 04 PostgreSQL verification passed: {path}")


if __name__ == "__main__":
    main()
