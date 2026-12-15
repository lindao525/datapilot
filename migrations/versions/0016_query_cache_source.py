"""Narrow read-only cache source fence; reuse the existing retail mutation epoch."""

from alembic import op
from sqlalchemy import text

revision = "0016_query_cache_source"
down_revision = "0015_execution_audit"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Query cache migration requires datapilot_owner")
    op.execute("""
        CREATE FUNCTION platform.query_cache_source_fence(token text) RETURNS jsonb
        LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
        DECLARE identity jsonb; batch record; epoch bigint; db_oid oid;
        BEGIN
          identity := platform.resolve_identity_delegation(token);
          IF identity IS NULL OR identity->>'role' NOT IN ('analyst','org_admin') THEN
            RETURN NULL;
          END IF;
          IF (SELECT count(*) FROM platform.import_batches) <> 1 THEN RETURN NULL; END IF;
          SELECT dataset_id,manifest_sha256,imported_at INTO batch
            FROM platform.import_batches;
          SELECT version INTO epoch FROM platform.data_epoch WHERE singleton=1;
          SELECT oid INTO db_oid FROM pg_catalog.pg_database WHERE datname=current_database();
          IF epoch IS NULL THEN RETURN NULL; END IF;
          RETURN jsonb_build_object(
            'data_epoch',epoch,'dataset_id',batch.dataset_id,
            'manifest_sha256',batch.manifest_sha256,'imported_at',batch.imported_at::text,
            'database_name',current_database(),'database_oid',db_oid::bigint,
            'postmaster_started_at',pg_postmaster_start_time()::text,
            'scope_sha256',identity->>'scope_sha256');
        END; $$;
        REVOKE ALL ON FUNCTION platform.query_cache_source_fence(text)
          FROM PUBLIC,datapilot_app,datapilot_ingest;
        GRANT EXECUTE ON FUNCTION platform.query_cache_source_fence(text) TO datapilot_reader;
    """)


def downgrade():
    op.execute("DROP FUNCTION platform.query_cache_source_fence(text)")
