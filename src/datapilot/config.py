"""Validated application configuration; no external connections at import time."""

import os
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="DATAPILOT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="forbid",
        hide_input_in_errors=True,
    )

    data_dir: Path
    environment: Literal["development", "test", "production"] = "development"
    deployment_mode: Literal["host", "compose"] = "host"
    restore_quarantine: bool = False
    auth_mode: Literal["local_tokens", "database"] = "local_tokens"
    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8000, ge=1, le=65535)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    database_enabled: bool = False
    database_url: SecretStr | None = None
    analytics_database_url: SecretStr | None = None
    postgres_port: int = Field(default=55433, ge=1024, le=65535)
    db_pool_size: int = Field(default=2, ge=1, le=10)
    db_max_overflow: int = Field(default=1, ge=0, le=10)
    semantic_access_file: Path | None = None
    model_enabled: bool = False
    queue_enabled: bool = False
    redis_port: int = Field(default=56380, ge=1024, le=65535)
    runtime_redis_port: int = Field(default=56381, ge=1024, le=65535)
    governance_enabled: bool = False
    query_cache_enabled: bool = False
    query_cache_ttl_seconds: int = Field(default=60, ge=1, le=60)

    @model_validator(mode="after")
    def validate_identity_mode(self) -> "Settings":
        if self.restore_quarantine and (
            self.deployment_mode != "compose"
            or self.model_enabled
            or self.queue_enabled
            or self.governance_enabled
            or self.query_cache_enabled
        ):
            raise ValueError(
                "restore quarantine requires Compose with execution capabilities disabled"
            )
        if self.environment == "production" and self.auth_mode != "database":
            raise ValueError("production requires database user authentication")
        if self.auth_mode == "database" and not self.database_enabled:
            raise ValueError("database authentication requires the platform database")
        return self

    @model_validator(mode="after")
    def validate_semantic_access_path(self) -> "Settings":
        if self.semantic_access_file is not None:
            path = self.semantic_access_file
            if not path.is_absolute() or not path.resolve().is_relative_to(
                self.data_dir / "secrets"
            ):
                raise ValueError(
                    "semantic access file must be inside the project secrets directory"
                )
        return self

    @model_validator(mode="after")
    def validate_database(self) -> "Settings":
        from sqlalchemy.engine import make_url

        for field, expected_user in (
            ("database_url", "datapilot_app"),
            ("analytics_database_url", "datapilot_reader"),
        ):
            value = getattr(self, field)
            if self.database_enabled and value is None:
                raise ValueError("database_enabled requires platform and analytics URLs")
            if value is not None:
                try:
                    url = make_url(value.get_secret_value())
                    valid = (
                        url.drivername == "postgresql+psycopg"
                        and url.username == expected_user
                        and bool(url.password)
                        and bool(url.database)
                    )
                except Exception:
                    valid = False
                if not valid:
                    raise ValueError(
                        "database URL must use psycopg and its designated least-privilege role"
                    )
                if self.deployment_mode == "compose":
                    from datapilot.deployment.network import validate_compose_database

                    validate_compose_database(value.get_secret_value())
        if self.deployment_mode == "compose":
            from datapilot.deployment.network import redis_endpoint

            redis_endpoint(self)
            redis_endpoint(self, runtime=True)
        return self

    @field_validator("data_dir")
    @classmethod
    def validate_data_dir(cls, value: Path) -> Path:
        if not value.is_absolute():
            raise ValueError("data_dir must be an absolute path")
        resolved = value.resolve()
        if os.name == "nt" and resolved.drive.upper() != "D:":
            raise ValueError("Windows local data_dir must resolve to drive D")
        if resolved == Path(resolved.anchor):
            raise ValueError("data_dir must be a dedicated directory, not a drive root")
        return resolved
