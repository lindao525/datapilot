"""API-owned connection pool with platform-only write privileges."""

from sqlalchemy import insert, text

from datapilot import __version__
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_v1 import runtime_events


def create_runtime_engine(settings):
    engine = engine_for(
        settings.database_url.get_secret_value(),
        pool_size=settings.db_pool_size,
        max_overflow=settings.db_max_overflow,
        connect_timeout=3,
        connection_attempts=1,
        deployment_mode=getattr(settings, "deployment_mode", "host"),
    )
    engine._datapilot_auth_mode = settings.auth_mode
    engine._datapilot_governance_enabled = settings.governance_enabled
    return engine


def record_lifecycle(engine, kind):
    with engine.begin() as connection:
        if connection.scalar(text("SELECT current_user")) != "datapilot_app":
            raise ValueError("runtime connection is not the platform role")
        connection.execute(
            insert(runtime_events).values(kind=kind, details={"version": __version__})
        )


def probe_database(engine):
    with engine.connect() as connection:
        connection.execute(text("SELECT 1 FROM platform.runtime_events LIMIT 1"))
