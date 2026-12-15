from alembic import context

from datapilot.config import Settings
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_identity import metadata as identity_metadata
from datapilot.persistence.schema_interactions import metadata as interactions_metadata
from datapilot.persistence.schema_model import metadata as model_metadata
from datapilot.persistence.schema_observability import metadata as observability_metadata
from datapilot.persistence.schema_queries import metadata as queries_metadata
from datapilot.persistence.schema_recovery import metadata as recovery_metadata
from datapilot.persistence.schema_reports import metadata as reports_metadata
from datapilot.persistence.schema_tasks import metadata as tasks_metadata
from datapilot.persistence.schema_tools import metadata as tools_metadata
from datapilot.persistence.schema_v1 import metadata


def migrate(connection):
    context.configure(
        connection=connection,
        target_metadata=[
            metadata,
            tools_metadata,
            model_metadata,
            queries_metadata,
            recovery_metadata,
            tasks_metadata,
            interactions_metadata,
            identity_metadata,
            observability_metadata,
            reports_metadata,
        ],
        include_schemas=True,
        version_table_schema="platform",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


if context.is_offline_mode():
    raise RuntimeError("Use the verified online PostgreSQL migration path")
elif context.config.attributes.get("connection") is not None:
    migrate(context.config.attributes["connection"])
else:
    engine = engine_for(local_url(Settings(), "owner"))
    try:
        with engine.begin() as connection:
            migrate(connection)
    finally:
        engine.dispose()
