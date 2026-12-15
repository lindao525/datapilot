"""Fenced, immutable report publication index."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_reports import metadata

revision = "0011_report_artifacts"
down_revision = "0010_task_interactions"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Report artifacts migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    op.execute(
        "REVOKE ALL ON platform.report_artifacts "
        "FROM PUBLIC, datapilot_reader, datapilot_ingest, datapilot_app"
    )
    op.execute("GRANT SELECT, INSERT ON platform.report_artifacts TO datapilot_app")
    op.execute(
        "GRANT UPDATE (status,attempt_id,fence,lease_until,attempt_count,code,finished_at,"
        "manifest,manifest_sha256,manifest_size) ON platform.report_artifacts TO datapilot_app"
    )
    op.execute("""
        CREATE FUNCTION platform.protect_ready_report() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog
        AS $$ BEGIN
          IF OLD.status='ready' THEN
            RAISE EXCEPTION 'Published report is immutable' USING ERRCODE='23514';
          END IF;
          IF ROW(NEW.report_id,NEW.query_id,NEW.principal_id,NEW.org_id,NEW.scope_sha256,
                 NEW.result_sha256,NEW.chart_sha256,NEW.report_version,NEW.chart_version,
                 NEW.idem_sha256,NEW.request_sha256,NEW.created_at)
             IS DISTINCT FROM
             ROW(OLD.report_id,OLD.query_id,OLD.principal_id,OLD.org_id,OLD.scope_sha256,
                 OLD.result_sha256,OLD.chart_sha256,OLD.report_version,OLD.chart_version,
                 OLD.idem_sha256,OLD.request_sha256,OLD.created_at) THEN
            RAISE EXCEPTION 'Report identity is immutable' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.protect_ready_report() FROM PUBLIC")
    op.execute("""
        CREATE TRIGGER protect_ready_report BEFORE UPDATE ON platform.report_artifacts
        FOR EACH ROW EXECUTE FUNCTION platform.protect_ready_report()
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of report publication history")
