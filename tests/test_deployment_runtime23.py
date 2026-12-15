"""Offline Compose boundary, private credential staging and recovery isolation checks."""

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import pytest
from cryptography.fernet import Fernet
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from datapilot.config import Settings
from datapilot.deployment.bootstrap import (
    EXPECTED_SCHEMA_HEAD,
    RUNTIME_SECRETS,
    stage_credentials,
    verify_schema_head,
)
from datapilot.deployment.health import worker_healthy, write_heartbeat
from datapilot.deployment.network import redis_endpoint
from datapilot.deployment.quarantine import install_deployment_status
from datapilot.deployment.worker import DeploymentWorker
from datapilot.mcp_server.settings import MCPSettings
from datapilot.persistence.local import engine_for
from datapilot.semantic.errors import SemanticError


def compose_settings(tmp_path, **overrides):
    values = {
        "data_dir": tmp_path,
        "deployment_mode": "compose",
        "environment": "production",
        "auth_mode": "database",
        "database_enabled": True,
        "database_url": "postgresql+psycopg://datapilot_app:synthetic@postgres:5432/datapilot",
        "analytics_database_url": "postgresql+psycopg://datapilot_reader:synthetic@postgres:5432/datapilot",
        "redis_port": 6379,
        "runtime_redis_port": 6379,
    }
    return Settings(_env_file=None, **(values | overrides))


def test_explicit_compose_uses_only_fixed_redis_endpoints_and_host_stays_loopback(tmp_path):
    settings = compose_settings(tmp_path)
    assert redis_endpoint(settings) == ("redis", 6379)
    assert redis_endpoint(settings, runtime=True) == ("redis-runtime", 6379)
    host = Settings(data_dir=tmp_path, _env_file=None)
    assert redis_endpoint(host) == ("127.0.0.1", 56380)
    assert redis_endpoint(host, runtime=True) == ("127.0.0.1", 56381)
    for field in ("redis_port", "runtime_redis_port"):
        with pytest.raises(ValidationError):
            compose_settings(tmp_path, **{field: 56381})


@pytest.mark.parametrize(
    "url",
    [
        "postgresql+psycopg://datapilot_app:p@arbitrary:5432/datapilot",
        "postgresql+psycopg://datapilot_app:p@postgres:55433/datapilot",
        "postgresql+psycopg://datapilot_app:p@postgres/datapilot",
        "postgresql+psycopg://datapilot_admin:p@postgres:5432/datapilot",
        "postgresql+psycopg://datapilot_owner:p@postgres:5432/datapilot",
        "postgresql+psycopg://datapilot_ingest:p@postgres:5432/datapilot",
        "postgresql+psycopg://datapilot_app:p@postgres:5432/postgres",
        "postgresql+psycopg://datapilot_app:p@postgres:5432/datapilot_test",
        "postgresql+psycopg://datapilot_app:p@postgres:5432/datapilot?host=arbitrary",
        "postgresql+psycopg://datapilot_app:p@postgres:5432/datapilot?sslmode=disable",
    ],
)
def test_compose_rejects_other_hosts_ports_roles_databases_and_query_overrides(tmp_path, url):
    with pytest.raises(ValidationError):
        compose_settings(tmp_path, database_url=url)
    with pytest.raises(ValueError):
        engine_for(url, deployment_mode="compose")


@pytest.mark.parametrize(
    "mode,url,sslmode",
    [
        ("host", "postgresql+psycopg://datapilot_app:p@127.0.0.1/datapilot", "disable"),
        ("host", "postgresql+psycopg://datapilot_app:p@postgres:5432/datapilot", "verify-full"),
        ("host", "postgresql+psycopg://datapilot_app:p@remote:5432/datapilot", "verify-full"),
        ("compose", "postgresql+psycopg://datapilot_app:p@postgres:5432/datapilot", "disable"),
        ("compose", "postgresql+psycopg://datapilot_reader:p@postgres:5432/datapilot", "disable"),
    ],
)
def test_tls_exception_requires_explicit_compose_and_fixed_target(monkeypatch, mode, url, sslmode):
    factory = Mock()
    monkeypatch.setattr("datapilot.persistence.local.create_engine", factory)
    monkeypatch.setattr("datapilot.persistence.local.event.listens_for", lambda *_: lambda f: f)
    engine_for(url, deployment_mode=mode)
    assert factory.call_args.kwargs["connect_args"]["sslmode"] == sslmode
    assert factory.call_args.kwargs["hide_parameters"] is True


def test_runtime_and_mcp_forward_validated_mode_not_global_environment(
    tmp_path, monkeypatch, gateway_scope
):
    from datapilot.mcp_client.factory import create_gateway
    from datapilot.persistence.runtime import create_runtime_engine

    settings = compose_settings(tmp_path)
    engine_factory = Mock()
    monkeypatch.setattr("datapilot.persistence.runtime.engine_for", engine_factory)
    create_runtime_engine(settings)
    assert engine_factory.call_args.kwargs["deployment_mode"] == "compose"
    monkeypatch.setattr("datapilot.identity.store.IdentityStore.delegate", lambda *_: "d" * 64)
    monkeypatch.setenv("DATAPILOT_DATABASE_URL", "must-not-inherit-app-credential")
    monkeypatch.setenv("MODEL_API_KEY", "must-not-inherit-provider-credential")
    client = create_gateway(settings, gateway_scope, object())
    parameters = client._parameters
    assert parameters.command
    assert parameters.args == ["-m", "datapilot.mcp_server"]
    assert parameters.cwd == Path.cwd()
    assert parameters.env["DATAPILOT_MCP_DEPLOYMENT_MODE"] == "compose"
    assert parameters.env["DATAPILOT_RUNTIME_ROLE"] == "cache"
    assert "MODEL_API_KEY" not in parameters.env
    assert "DATAPILOT_DATABASE_URL" not in parameters.env
    child = MCPSettings(
        _env_file=None,
        **{
            key.removeprefix("DATAPILOT_MCP_").lower(): value
            for key, value in parameters.env.items()
            if key.startswith("DATAPILOT_MCP_")
        },
    )
    assert child.deployment_mode == "compose"
    assert redis_endpoint(child, runtime=True) == ("redis-runtime", 6379)
    monkeypatch.setenv("DATAPILOT_DEPLOYMENT_MODE", "compose")
    # The child settings never infer their mode from the unrelated global prefix.
    host_child = MCPSettings(
        data_dir=tmp_path,
        database_url="postgresql+psycopg://datapilot_reader:p@127.0.0.1/datapilot_test",
        auth_mode="database",
        delegation="d" * 64,
    )
    assert host_child.deployment_mode == "host"


def test_actual_redis_client_factories_preserve_accounts_and_fixed_destinations(
    tmp_path, monkeypatch
):
    from datapilot.runtime_resources import new_client
    from datapilot.tasks.broker import StreamBroker

    settings = compose_settings(tmp_path, queue_enabled=True)
    runtime_factory, queue_factory = Mock(), Mock()
    monkeypatch.setattr("datapilot.runtime_resources.redis.Redis", runtime_factory)
    monkeypatch.setattr("datapilot.runtime_resources.load_password", lambda *_, **__: "s" * 48)
    monkeypatch.setattr("datapilot.tasks.broker.Redis", queue_factory)
    monkeypatch.setattr("datapilot.tasks.broker.load_password", lambda *_: "s" * 48)
    new_client(settings, role="cache")
    StreamBroker(settings)
    assert runtime_factory.call_args.kwargs["host"] == "redis-runtime"
    assert runtime_factory.call_args.kwargs["port"] == 6379
    assert runtime_factory.call_args.kwargs["username"] == "datapilot_cache"
    assert queue_factory.call_args.kwargs["host"] == "redis"
    assert queue_factory.call_args.kwargs["username"] == "datapilot_queue"
    monkeypatch.setenv("DATAPILOT_RUNTIME_ROLE", "cache")
    with pytest.raises(SemanticError):
        new_client(settings, role="governance")
    assert runtime_factory.call_count == 1


def secret_inputs(tmp_path):
    source, root = tmp_path / "inputs", tmp_path / "runtime"
    source.mkdir()
    root.mkdir()
    payloads = {name: b"s" * 48 for name in RUNTIME_SECRETS}
    payloads["model-local.json"] = json.dumps(
        {"host": "https://dashscope.aliyuncs.com", "api_key": "synthetic-offline-only"}
    ).encode()
    payloads["recovery.key"] = Fernet.generate_key()
    payloads["query-cache.key"] = Fernet.generate_key()
    for name, content in payloads.items():
        (source / name).write_bytes(content)
    # These forbidden operator inputs must never be opened or copied.
    (source / "db-local.json").write_bytes(b"not-a-runtime-authorized-file")
    (source / "redis-ops-password.txt").write_bytes(b"not-a-runtime-authorized-file")
    return source, root, payloads


def test_stage_fixed_authorized_files_as_private_uid_files_without_operator_record(
    tmp_path, monkeypatch
):
    from datapilot.runtime_resources import _validate_private_file

    source, root, payloads = secret_inputs(tmp_path)
    monkeypatch.setattr("datapilot.deployment.bootstrap._is_tmpfs", lambda _: True)
    result = stage_credentials(root, source)
    assert result == payloads
    assert {p.name for p in (root / "secrets").iterdir()} == set(RUNTIME_SECRETS)
    for name, raw in payloads.items():
        path = root / "secrets" / name
        _validate_private_file(path)
        assert path.read_bytes() == raw
        if os.name == "posix":
            assert path.stat().st_uid == os.getuid()
            assert path.stat().st_mode & 0o777 == 0o600
    assert stage_credentials(root, source) == payloads  # Safe same-container restart.
    (source / "redis-password.txt").write_bytes(b"different" * 7)
    with pytest.raises(ValueError):
        stage_credentials(root, source)  # Rotation requires a new container.


def test_staging_requires_tmpfs_and_validates_all_inputs_before_copying(tmp_path, monkeypatch):
    source, root, _ = secret_inputs(tmp_path)
    monkeypatch.setattr("datapilot.deployment.bootstrap._is_tmpfs", lambda _: False)
    with pytest.raises(ValueError):
        stage_credentials(root, source)
    assert not (root / "secrets").exists()
    monkeypatch.setattr("datapilot.deployment.bootstrap._is_tmpfs", lambda _: True)
    (source / "query-cache.key").write_bytes(b"invalid-key")
    with pytest.raises(ValueError):
        stage_credentials(root, source)
    assert not (root / "secrets").exists()


@pytest.mark.parametrize(
    "field", ["model_enabled", "queue_enabled", "governance_enabled", "query_cache_enabled"]
)
def test_restore_quarantine_rejects_misconfigured_execution_capabilities(tmp_path, field):
    with pytest.raises(ValidationError):
        compose_settings(tmp_path, restore_quarantine=True, **{field: True})
    with pytest.raises(ValidationError):
        Settings(data_dir=tmp_path, restore_quarantine=True, _env_file=None)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/tasks",
        "/api/v1/tasks/",
        "/api/v1/tasks/id/resume",
        "/api/v1/tasks/id/cancel",
        "/api/v1/analysis-jobs",
        "/api/v1/analysis-jobs/id/resume",
        "/api/v1/model/proposals",
        "/api/v1/analyses",
        "/api/v1/queries",
        "/api/v1/tasks/id/reports",
        "/future-write-route",
    ],
)
def test_restore_quarantine_blocks_mutations_before_any_endpoint_dependency(tmp_path, path):
    app = FastAPI()
    settings = compose_settings(tmp_path, restore_quarantine=True)
    install_deployment_status(app, settings)
    with TestClient(app) as client:
        response = client.post(path, json={"question": "must-not-reach-model-or-store"})
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "restore_quarantine"
        status = client.get("/health/deployment").json()
        assert status["restore_quarantine"] is True
        assert status["model_enabled"] is status["queue_enabled"] is False


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/organization",
        "/api/v1/tool-calls",
    ],
)
def test_restore_allows_only_explicit_session_and_read_tool_post_exceptions(tmp_path, path):
    app = FastAPI()
    app.post(path)(lambda: {"reached": True})
    install_deployment_status(app, compose_settings(tmp_path, restore_quarantine=True))
    with TestClient(app) as client:
        assert client.post(path).json() == {"reached": True}
        assert client.patch(path).status_code == 503


def test_host_does_not_add_quarantine_middleware_or_deployment_route(tmp_path):
    app = FastAPI()
    app.post("/api/v1/tasks")(lambda: {"normal": True})
    install_deployment_status(app, Settings(data_dir=tmp_path, _env_file=None))
    assert not app.user_middleware
    with TestClient(app) as client:
        assert client.post("/api/v1/tasks").json() == {"normal": True}
        assert client.get("/health/deployment").status_code == 404


def test_worker_heartbeat_follows_successful_real_outbox_step_and_expires(tmp_path):
    path = tmp_path / "logs" / "worker-heartbeat.json"
    path.parent.mkdir()
    broker, store = SimpleNamespace(ensure=AsyncMock()), Mock()
    store.ready.return_value = []
    worker = DeploymentWorker(SimpleNamespace(data_dir=tmp_path), store, broker, object())
    asyncio.run(worker.publish_once())
    broker.ensure.assert_awaited_once()
    store.ready.assert_called_once_with(limit=20)
    record = json.loads(path.read_bytes())
    assert worker_healthy(path, now=record["published_at"] + 29)
    assert not worker_healthy(path, now=record["published_at"] + 31)
    assert not worker_healthy(path, now=record["published_at"] - 1)
    broker.ensure.side_effect = OSError("synthetic-unavailable")
    previous = path.read_bytes()
    with pytest.raises(OSError):
        asyncio.run(worker.publish_once())
    assert path.read_bytes() == previous


def test_worker_heartbeat_refuses_missing_large_and_malformed_data(tmp_path):
    path = tmp_path / "heartbeat.json"
    assert not worker_healthy(path)
    path.write_bytes(b"x" * 1025)
    assert not worker_healthy(path)
    path.write_text('{"published_at":NaN}', encoding="utf-8")
    assert not worker_healthy(path)
    path.write_text(json.dumps({"pid": 123, "worker_id": 456, "published_at": 0}), encoding="utf-8")
    assert not worker_healthy(path)
    write_heartbeat(path, str(uuid4()))
    assert worker_healthy(path)


@pytest.mark.parametrize("command", ["health-api", "health-worker"])
def test_health_commands_do_not_load_business_or_third_party_dependencies(command):
    script = r"""
import json
import sys
from time import perf_counter

started = perf_counter()
from datapilot.deployment.__main__ import main
from datapilot.deployment import health

health.api_healthy = lambda: True
health.deployed_worker_healthy = lambda: True
try:
    main([sys.argv[1]])
except SystemExit as result:
    status = result.code
forbidden = (
    "sqlalchemy", "fastapi", "redis", "langgraph", "datapilot.tasks",
    "datapilot.deployment.bootstrap", "datapilot.deployment.worker",
)
print(json.dumps({
    "command": sys.argv[1], "exit_code": status,
    "cold_import_ms": round((perf_counter() - started) * 1000, 3),
    "unexpected_modules": sorted(name for name in sys.modules
        if any(name == prefix or name.startswith(prefix + ".") for prefix in forbidden)),
}))
"""
    result = subprocess.run(
        [sys.executable, "-c", script, command], capture_output=True, text=True, timeout=15
    )
    assert result.returncode == 0, result.stderr
    evidence = json.loads(result.stdout)
    assert evidence["exit_code"] == 0
    assert evidence["unexpected_modules"] == []


@pytest.mark.parametrize("head", ["0021_fullscope_fk_fastpath", "0020_parent_tuple_sets"])
def test_startup_schema_gate_checks_exact_head_in_read_only_app_transaction(
    tmp_path, monkeypatch, head
):
    settings = compose_settings(tmp_path)
    engine = Mock()
    connection = Mock()
    engine.connect.return_value.__enter__ = Mock(return_value=connection)
    engine.connect.return_value.__exit__ = Mock(return_value=None)
    connection.execution_options.return_value = connection
    connection.exec_driver_sql.return_value.scalars.return_value.all.return_value = [head]
    factory = Mock(return_value=engine)
    monkeypatch.setattr("datapilot.persistence.local.engine_for", factory)
    if head == EXPECTED_SCHEMA_HEAD:
        verify_schema_head(settings)
    else:
        with pytest.raises(ValueError, match="schema revision"):
            verify_schema_head(settings)
    factory.assert_called_once_with(
        settings.database_url.get_secret_value(),
        pool_size=1,
        max_overflow=0,
        connect_timeout=3,
        connection_attempts=1,
        deployment_mode="compose",
    )
    assert [call.args[0] for call in connection.exec_driver_sql.call_args_list] == [
        "SET TRANSACTION READ ONLY",
        "SET LOCAL statement_timeout='3s'",
        "SELECT version_num FROM platform.alembic_version",
    ]
    connection.commit.assert_not_called()
    engine.dispose.assert_called_once()
