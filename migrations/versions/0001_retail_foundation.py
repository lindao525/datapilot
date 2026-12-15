"""Frozen retail facts, platform records, deferred invariants and least privileges."""

from pathlib import Path

from alembic import op
from sqlalchemy import text

from datapilot.persistence import schema_v1

revision = "0001_retail"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    schema_v1.metadata.create_all(connection, checkfirst=False)
    sql_path = Path(schema_v1.__file__).with_name("integrity_v1.sql")
    connection.exec_driver_sql(
        sql_path.read_text(encoding="utf-8"), execution_options={"no_parameters": True}
    )
    op.execute("GRANT USAGE ON SCHEMA retail TO datapilot_reader, datapilot_ingest")
    for name in schema_v1.RETAIL_TABLES:
        op.execute(f"GRANT SELECT ON retail.{name} TO datapilot_reader, datapilot_ingest")
        op.execute(f"GRANT INSERT ON retail.{name} TO datapilot_ingest")
    op.execute("GRANT SELECT ON retail.metric_events TO datapilot_reader")
    op.execute("GRANT USAGE ON SCHEMA platform TO datapilot_ingest, datapilot_app")
    op.execute("GRANT SELECT, INSERT ON platform.import_batches TO datapilot_ingest")
    op.execute("GRANT SELECT, INSERT ON platform.runtime_events TO datapilot_app")


def downgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_database()")) != "datapilot_test":
        raise RuntimeError("Destructive initial downgrade is restricted to datapilot_test")
    op.execute("DROP VIEW retail.metric_events")
    op.execute("DROP FUNCTION retail._queue_order_v1() CASCADE")
    op.execute("DROP FUNCTION retail._validate_pending_v1() CASCADE")
    op.execute("DROP FUNCTION retail._check_order_v1(text,text)")
    schema_v1.metadata.drop_all(connection, checkfirst=False)
