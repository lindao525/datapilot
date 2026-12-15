"""Add durable, scoped single-query runs and metadata-only events."""

from alembic import op

from datapilot.persistence.schema_queries import metadata

revision = "0005_query_runs"
down_revision = "0004_model_calls"
branch_labels = None
depends_on = None


def upgrade():
    metadata.create_all(op.get_bind(), checkfirst=False)
    op.execute("REVOKE ALL ON platform.query_runs, platform.query_events FROM PUBLIC")
    op.execute(
        "GRANT SELECT, INSERT ON platform.query_runs, platform.query_events TO datapilot_app"
    )
    op.execute("GRANT UPDATE (status,finished_at,result) ON platform.query_runs TO datapilot_app")
    op.execute(
        "GRANT SELECT (dataset_id,manifest_sha256,imported_at) "
        "ON platform.import_batches TO datapilot_app"
    )
    # A second connection must not rewrite a completed snapshot through the allowed columns.
    op.execute("""
        CREATE FUNCTION platform.protect_finished_query() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
          IF OLD.status <> 'running' THEN
            RAISE EXCEPTION 'Query run is already terminal' USING ERRCODE='23514';
          END IF;
          RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER protect_finished_query BEFORE UPDATE ON platform.query_runs
        FOR EACH ROW EXECUTE FUNCTION platform.protect_finished_query()
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of natural-language query history")
