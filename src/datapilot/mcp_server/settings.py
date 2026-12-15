"""Explicit stdio bootstrap environment; the child never reads the project's .env."""

from hmac import compare_digest
from pathlib import Path
from typing import Literal

import sqlalchemy as sa
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

from datapilot.config import Settings
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest, load_catalog, validate_scope
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope


class MCPSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="DATAPILOT_MCP_",
        extra="forbid",
        hide_input_in_errors=True,
        env_file=None,
    )
    data_dir: Path
    database_url: SecretStr
    deployment_mode: Literal["host", "compose"] = "host"
    auth_mode: Literal["database", "local_tokens"] = "local_tokens"
    access_file: Path | None = None
    access_token: SecretStr | None = None
    delegation: SecretStr | None = None
    query_cache_enabled: bool = False
    query_cache_ttl_seconds: int = Field(default=60, ge=1, le=60)
    runtime_redis_port: int = Field(default=56381, ge=1024, le=65535)

    @field_validator("data_dir")
    @classmethod
    def approved_data_dir(cls, value):
        return Settings.validate_data_dir(value)

    @model_validator(mode="after")
    def approved_connection_and_access(self):
        # Validate this service's inputs directly. Constructing application Settings
        # here would also read unrelated DATAPILOT_* environment variables.
        try:
            url = make_url(self.database_url.get_secret_value())
            valid = (
                url.drivername == "postgresql+psycopg"
                and url.username == "datapilot_reader"
                and bool(url.password)
                and bool(url.database)
            )
        except Exception:
            valid = False
        if not valid:
            raise ValueError("MCP requires the designated psycopg reader role")
        if self.deployment_mode == "compose":
            from datapilot.deployment.network import redis_endpoint, validate_compose_database

            validate_compose_database(self.database_url.get_secret_value())
            redis_endpoint(self, runtime=True)
        if self.auth_mode == "local_tokens":
            if (
                self.access_file is None
                or not self.access_file.is_absolute()
                or (not self.access_file.resolve().is_relative_to(self.data_dir / "secrets"))
            ):
                raise ValueError("MCP access file must stay inside the project secrets directory")
            credential = self.access_token
        else:
            credential = self.delegation
            if self.access_file is not None or self.access_token is not None:
                raise ValueError("database MCP bootstrap accepts only internal delegation")
        if credential is None or not 32 <= len(credential.get_secret_value()) <= 512:
            raise ValueError("invalid MCP bootstrap credential")
        return self


def resolve_delegation(engine, token):
    """Use the reader's sole identity privilege; never SELECT identity tables."""
    with engine.connect() as connection:
        connection = connection.execution_options(isolation_level="READ COMMITTED")
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout='3s'")
        value = connection.scalar(
            sa.text("SELECT platform.resolve_identity_delegation(:token)"), {"token": token}
        )
    if not isinstance(value, dict):
        raise SemanticError("access_revoked", "工具身份委派已失效", status=403)
    try:
        scope = TrustedScope.model_validate(value["scope"])
        validate_scope(scope, load_catalog())
        if value["scope_sha256"] != digest(scope) or value["role"] not in {
            "viewer",
            "analyst",
            "org_admin",
        }:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise SemanticError("access_revoked", "工具身份委派已失效", status=403) from None
    return scope, value["role"]


def bind_scope(settings, engine=None):
    if settings.auth_mode == "database":
        if engine is None:
            raise ValueError("database MCP bootstrap requires a reader engine")
        token = settings.delegation.get_secret_value()
        scope, _ = resolve_delegation(engine, token)
        engine._datapilot_delegation = token
        engine._datapilot_auth_mode = "database"
        return scope
    supplied = settings.access_token.get_secret_value().encode("utf-8")
    matched = None
    for record in load_access(settings.access_file):
        if compare_digest(supplied, record.token.get_secret_value().encode("utf-8")):
            matched = record.scope
    if matched is None:
        raise ValueError("MCP bootstrap authentication failed")
    return matched
