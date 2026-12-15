"""Stage only runtime-authorized read-only secrets into a private container tmpfs.

The source can be a Windows bind file whose POSIX mode is 0777. That exception is
limited to fixed /run/secrets inputs: runtime consumers still require UID-owned
0600 regular files. No administrator credential record is mounted or consumed.
"""

import os
import re
import stat
from pathlib import Path

from sqlalchemy.engine import URL

from datapilot.config import Settings
from datapilot.model.settings import ModelCredential
from datapilot.recovery.crypto import _key, _private_path, _read_private, _root
from datapilot.runtime_resources import _validate_private_file, _write_private_new

SOURCE_DIR = Path("/run/secrets")
DATA_DIR = Path("/app/data")
RUNTIME_SECRETS = (
    "postgres-app.txt",
    "postgres-reader.txt",
    "model-local.json",
    "recovery.key",
    "redis-password.txt",
    "redis-cache-password.txt",
    "redis-governance-password.txt",
    "query-cache.key",
)
EXPECTED_SCHEMA_HEAD = "0021_fullscope_fk_fastpath"


def verify_schema_head(settings):
    """One startup check using only the app role and a bounded read-only transaction."""
    from datapilot.persistence.local import engine_for

    engine = engine_for(
        settings.database_url.get_secret_value(),
        pool_size=1,
        max_overflow=0,
        connect_timeout=3,
        connection_attempts=1,
        deployment_mode=settings.deployment_mode,
    )
    try:
        with engine.connect() as connection:
            connection = connection.execution_options(isolation_level="READ COMMITTED")
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            connection.exec_driver_sql("SET LOCAL statement_timeout='3s'")
            heads = (
                connection.exec_driver_sql("SELECT version_num FROM platform.alembic_version")
                .scalars()
                .all()
            )
            if heads != [EXPECTED_SCHEMA_HEAD]:
                raise ValueError("deployment database schema revision does not match this image")
    finally:
        engine.dispose()


def _is_tmpfs(path):
    """Find the containing filesystem, including a nested tmpfs mount."""
    path = Path(path).resolve()
    matches = []
    for line in Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines():
        left, right = line.split(" - ", 1)
        mount = Path(left.split()[4].replace("\\040", " ").replace("\\134", "\\"))
        if path.is_relative_to(mount):
            matches.append((len(mount.parts), right.split()[0]))
    return bool(matches) and max(matches)[1] == "tmpfs"


def _validate_payload(name, raw):
    if name == "model-local.json":
        ModelCredential.model_validate_json(raw)
    elif name in {"recovery.key", "query-cache.key"}:
        _key(raw)
    else:
        minimum = 32 if name.startswith("postgres-") else 48
        if re.fullmatch(rb"[A-Za-z0-9_-]{%d,128}" % minimum, raw) is None:
            raise ValueError("invalid deployment credential")


def stage_credentials(data_dir=DATA_DIR, source_dir=SOURCE_DIR):
    """Copy exactly the fixed allowlist, without enumerating an operator directory."""
    root = _root(data_dir)
    if not _is_tmpfs(root / "secrets"):
        raise ValueError("deployment secrets require a private tmpfs")
    source = Path(source_dir)
    if not source.is_absolute() or source.resolve() != source or not source.is_dir():
        raise ValueError("invalid fixed deployment secret source")
    # Read and validate every required source before creating plaintext copies.
    payloads = {}
    for name in RUNTIME_SECRETS:
        path = source / name
        if path.resolve() != path or path.is_symlink() or path.is_junction():
            raise ValueError("invalid deployment secret file")
        raw = _read_private(path, limit=16384 if name == "model-local.json" else 128)
        _validate_payload(name, raw)
        payloads[name] = raw
    directory = root / "secrets"
    directory.mkdir(mode=0o700, exist_ok=True)
    metadata = directory.stat()
    if os.name != "nt" and (
        stat.S_IMODE(metadata.st_mode) != 0o700 or metadata.st_uid != os.getuid()
    ):
        raise ValueError("deployment secret directory must be private and UID-owned")
    for name, raw in payloads.items():
        path = _private_path(root, name)
        if path.exists():
            _validate_private_file(path)
            if _read_private(path, limit=16384) != raw:
                raise ValueError("deployment secret changed; recreate the container to rotate")
        else:
            _write_private_new(path, raw)
    return payloads


def configure_runtime():
    """Trusted entrypoint only; generated DSNs never appear in Compose config."""
    if os.name != "posix" or os.getuid() == 0:
        raise ValueError("Compose runtime must use a non-root Linux UID")
    if os.environ.get("DATAPILOT_DEPLOYMENT_MODE") != "compose":
        raise ValueError("deployment entrypoint requires explicit Compose mode")
    if Path(os.environ.get("DATAPILOT_DATA_DIR", "")) != DATA_DIR:
        raise ValueError("deployment entrypoint requires its fixed data root")
    payloads = stage_credentials()
    for field, role in (("DATABASE_URL", "app"), ("ANALYTICS_DATABASE_URL", "reader")):
        os.environ[f"DATAPILOT_{field}"] = URL.create(
            "postgresql+psycopg",
            username=f"datapilot_{role}",
            password=payloads[f"postgres-{role}.txt"].decode("ascii"),
            host="postgres",
            port=5432,
            database="datapilot",
        ).render_as_string(hide_password=False)
    settings = Settings(_env_file=None)
    if settings.environment != "production" or settings.auth_mode != "database":
        raise ValueError("deployment requires production database authentication")
    if not settings.database_enabled or (
        not settings.restore_quarantine and not (settings.queue_enabled and settings.model_enabled)
    ):
        raise ValueError("deployment requires database, queue and model capabilities")
    verify_schema_head(settings)
    return settings
