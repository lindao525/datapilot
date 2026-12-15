"""Local operator credentials, stored only in ignored D-drive project storage."""

import json
import secrets
import socket
import time
from pathlib import Path

from dotenv import dotenv_values, set_key
from psycopg.errors import ConnectionTimeout
from sqlalchemy import create_engine, event
from sqlalchemy.engine import URL, make_url

from datapilot.config import Settings
from datapilot.storage import initialize_storage

ROLES = {name: f"datapilot_{name}" for name in ("admin", "owner", "ingest", "reader", "app")}


def secrets_directory(settings: Settings) -> Path:
    root = settings.data_dir.resolve()
    directory = root / "secrets"
    if directory.resolve().parent != root:
        raise ValueError("secret directory escapes data root")
    directory.mkdir(exist_ok=True)
    return directory


def credentials(settings: Settings) -> dict:
    value = json.loads((secrets_directory(settings) / "db-local.json").read_text(encoding="utf-8"))
    if set(value["passwords"]) != set(ROLES) or not 1024 <= value["port"] <= 65535:
        raise ValueError("invalid local credential record")
    if any(
        not isinstance(password, str) or len(password) < 32
        for password in value["passwords"].values()
    ):
        raise ValueError("invalid local password record")
    return value


def local_url(settings: Settings, role: str, database: str = "datapilot") -> URL:
    if role not in ROLES or database not in ("datapilot", "datapilot_test", "postgres"):
        raise ValueError("unapproved role or database target")
    value = credentials(settings)
    return URL.create(
        "postgresql+psycopg",
        username=ROLES[role],
        password=value["passwords"][role],
        host="127.0.0.1",
        port=value["port"],
        database=database,
    )


def engine_for(
    url,
    *,
    pool_size: int = 2,
    max_overflow: int = 1,
    connect_timeout: int = 10,
    connection_attempts: int = 2,
    deployment_mode: str | None = None,
):
    # This lab's loopback-only PostgreSQL has no TLS listener. Avoid unnecessary
    # TLS/GSS negotiation; a non-loopback target instead requires verified TLS.
    from datapilot.deployment.network import mode, validate_compose_database

    if mode(deployment_mode) == "compose":
        validate_compose_database(url)
        local = True
    else:
        local = make_url(url).host in ("127.0.0.1", "localhost", "::1")
    engine = create_engine(
        url,
        pool_size=pool_size,
        max_overflow=max_overflow,
        pool_timeout=3,
        pool_pre_ping=True,
        hide_parameters=True,
        echo=False,
        connect_args={
            "connect_timeout": connect_timeout,
            "options": "-c timezone=UTC",
            "sslmode": "disable" if local else "verify-full",
            "gssencmode": "disable",
        },
    )

    @event.listens_for(engine, "do_connect")
    def bounded_connect(dialect, connection_record, arguments, parameters):
        for attempt in range(connection_attempts):
            try:
                return dialect.loaded_dbapi.connect(*arguments, **parameters)
            except ConnectionTimeout:
                if attempt + 1 == connection_attempts:
                    raise
                time.sleep(0.2)
        raise RuntimeError("No database connection attempts configured")

    return engine


def prepare_local(project_root: Path) -> dict:
    settings = Settings()
    initialize_storage(settings.data_dir)
    directory = secrets_directory(settings)
    record_path = directory / "db-local.json"
    if not record_path.exists():
        port = settings.postgres_port
        while port < 55533:
            try:
                with socket.socket() as probe:
                    probe.bind(("127.0.0.1", port))
                break
            except OSError:
                port += 1
        else:
            raise OSError("no free project database port")
        value = {"port": port, "passwords": {name: secrets.token_urlsafe(36) for name in ROLES}}
        with record_path.open("x", encoding="utf-8") as output:
            json.dump(value, output)
    value = credentials(settings)
    admin_file = directory / "postgres-admin.txt"
    if not admin_file.exists():
        with admin_file.open("x", encoding="utf-8") as output:
            output.write(value["passwords"]["admin"])
    elif admin_file.read_text(encoding="utf-8") != value["passwords"]["admin"]:
        raise ValueError("admin secret files disagree; refusing rotation")
    env_file = project_root / ".env"
    existing = dotenv_values(env_file, interpolate=False)
    additions = {
        "DATAPILOT_DATABASE_ENABLED": "true",
        "DATAPILOT_POSTGRES_PORT": str(value["port"]),
        "DATAPILOT_DATABASE_URL": local_url(settings, "app").render_as_string(hide_password=False),
        "DATAPILOT_ANALYTICS_DATABASE_URL": local_url(settings, "reader").render_as_string(
            hide_password=False
        ),
    }
    for key, target in additions.items():
        allowed_initial_toggle = (
            key == "DATAPILOT_DATABASE_ENABLED" and existing.get(key) == "false"
        )
        allowed_port_selection = key == "DATAPILOT_POSTGRES_PORT" and not existing.get(
            "DATAPILOT_DATABASE_URL"
        )
        if existing.get(key) not in (None, "", target) and not (
            allowed_initial_toggle or allowed_port_selection
        ):
            raise ValueError("existing database configuration differs; refusing replacement")
    for key, target in additions.items():
        if existing.get(key) != target:
            set_key(env_file, key, target, quote_mode="never", encoding="utf-8")
    return {"port": value["port"], "credentials_created_locally": True, "secrets_printed": False}
