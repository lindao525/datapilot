"""Durable fenced execution, encrypted checkpoints and retail mutation epoch."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_recovery import metadata
from datapilot.persistence.schema_v1 import RETAIL_TABLES

revision = "0006_analysis_recovery"
down_revision = "0005_query_runs"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Recovery schema migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    for table in metadata.sorted_tables:
        op.execute(f"REVOKE ALL ON platform.{table.name} FROM PUBLIC")
        op.execute(f"REVOKE ALL ON platform.{table.name} FROM datapilot_reader")
        rights = "SELECT" if table.name == "data_epoch" else "SELECT, INSERT"
        op.execute(f"GRANT {rights} ON platform.{table.name} TO datapilot_app")
    # Identity, request bindings and immutable historical payloads are never rewritten.
    mutable_columns = {
        "analysis_jobs": (
            "status,code,fence,attempt_id,lease_until,model_count,tool_count,"
            "reserved_micro,cost_micro,result_sha256"
        ),
        "analysis_attempts": "status,finished_at",
        "analysis_operations": (
            "status,attempt_id,fence,cost_micro,encrypted_result,model_call_id,"
            "client_call_id,server_call_id,finished_at"
        ),
        "analysis_pending_writes": "writes_bundle",
    }
    for name, columns in mutable_columns.items():
        op.execute(f"GRANT UPDATE ({columns}) ON platform.{name} TO datapilot_app")
    op.execute("""
        CREATE FUNCTION platform.protect_finished_analysis_attempt() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog
        AS $$ BEGIN
          IF OLD.status <> 'running' THEN
            RAISE EXCEPTION 'Analysis attempt is already terminal' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.protect_finished_analysis_attempt() FROM PUBLIC")
    op.execute("""
        CREATE TRIGGER protect_finished_analysis_attempt BEFORE UPDATE
        ON platform.analysis_attempts FOR EACH ROW
        EXECUTE FUNCTION platform.protect_finished_analysis_attempt()
    """)
    op.execute("INSERT INTO platform.data_epoch(singleton,version) VALUES (1,0)")
    op.execute("""
        CREATE FUNCTION platform.advance_data_epoch() RETURNS trigger
        LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog
        AS $$ BEGIN
          UPDATE platform.data_epoch SET version=version+1 WHERE singleton=1;
          RETURN NULL;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.advance_data_epoch() FROM PUBLIC")
    for name in RETAIL_TABLES:
        op.execute(
            f"CREATE TRIGGER analysis_data_epoch AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE "
            f"ON retail.{name} FOR EACH STATEMENT EXECUTE FUNCTION platform.advance_data_epoch()"
        )
    # Provenance changes also invalidate recovery even when retail rows are unchanged.
    op.execute(
        "CREATE TRIGGER analysis_data_epoch AFTER INSERT OR UPDATE OR DELETE OR TRUNCATE "
        "ON platform.import_batches FOR EACH STATEMENT "
        "EXECUTE FUNCTION platform.advance_data_epoch()"
    )


def downgrade():
    raise RuntimeError("Refusing destructive removal of durable analysis recovery history")
