"""Transactional dispatch outbox and fenced queue delivery history."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_tasks import metadata

revision = "0008_task_dispatches"
down_revision = "0007_recovery_epoch_lock"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Task dispatch migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    op.execute("REVOKE ALL ON platform.task_dispatches FROM PUBLIC")
    op.execute("REVOKE ALL ON platform.task_dispatches FROM datapilot_reader, datapilot_ingest")
    op.execute("GRANT SELECT, INSERT ON platform.task_dispatches TO datapilot_app")
    op.execute(
        "GRANT UPDATE (status,available_at,publish_after,publish_count,delivery_count,worker_id,"
        "lease_until,claim_version,last_code,redis_id,updated_at,finished_at) "
        "ON platform.task_dispatches TO datapilot_app"
    )
    op.execute("""
        CREATE FUNCTION platform.protect_finished_task_dispatch() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog
        AS $$ BEGIN
          IF OLD.status IN ('done','blocked','dead') THEN
            RAISE EXCEPTION 'Task dispatch is already terminal' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.protect_finished_task_dispatch() FROM PUBLIC")
    op.execute("""
        CREATE TRIGGER protect_finished_task_dispatch BEFORE UPDATE
        ON platform.task_dispatches FOR EACH ROW
        EXECUTE FUNCTION platform.protect_finished_task_dispatch()
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of task dispatch history")
