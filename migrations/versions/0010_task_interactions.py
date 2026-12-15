"""Durable cancellation intent and append-only follow-up links."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_interactions import metadata

revision = "0010_task_interactions"
down_revision = "0009_pending_write_order"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Task interactions migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    for table in ("task_cancellations", "task_followups"):
        op.execute(
            f"REVOKE ALL ON platform.{table} FROM PUBLIC, datapilot_reader, datapilot_ingest"
        )
        op.execute(f"GRANT SELECT, INSERT ON platform.{table} TO datapilot_app")
    op.execute("GRANT UPDATE (acknowledged_at) ON platform.task_cancellations TO datapilot_app")
    # UPDATE is needed for row locks but only a one-way acknowledgment is writable.
    op.execute("""
        CREATE FUNCTION platform.protect_task_cancellation() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog
        AS $$ BEGIN
          IF OLD.acknowledged_at IS NOT NULL OR NEW.acknowledged_at IS NULL THEN
            RAISE EXCEPTION 'Cancellation acknowledgment is immutable' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.protect_task_cancellation() FROM PUBLIC")
    op.execute("""
        CREATE TRIGGER protect_task_cancellation BEFORE UPDATE ON platform.task_cancellations
        FOR EACH ROW EXECUTE FUNCTION platform.protect_task_cancellation()
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of task interaction history")
