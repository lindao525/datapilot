"""Payload-free sidecar spans with owner binding and immutable completion."""

from alembic import op
from sqlalchemy import text

from datapilot.persistence.schema_observability import metadata

revision = "0015_execution_audit"
down_revision = "0014_identity_reader_access"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Execution audit migration requires datapilot_owner")
    metadata.create_all(connection, checkfirst=False)
    # Query FK is explicit because this frozen sidecar owns separate metadata.
    op.execute("""
        ALTER TABLE platform.execution_spans ADD CONSTRAINT fk_execution_span_query
        FOREIGN KEY (query_id) REFERENCES platform.query_runs(query_id);
        REVOKE ALL ON platform.execution_spans
        FROM PUBLIC, datapilot_reader, datapilot_ingest, datapilot_app;
        GRANT SELECT, INSERT ON platform.execution_spans TO datapilot_app;
        GRANT UPDATE (status,code,ended_at,duration_ms,request_id,attempt_id,dispatch_id,
            report_id,model_call_id,client_call_id,server_call_id,fence,claim_version,
            op_key_sha256) ON platform.execution_spans TO datapilot_app;
        CREATE FUNCTION platform.protect_execution_span() RETURNS trigger
        LANGUAGE plpgsql SET search_path=pg_catalog AS $$
        DECLARE source platform.query_runs%ROWTYPE;
        BEGIN
          IF TG_OP='DELETE' THEN
            RAISE EXCEPTION 'Execution spans cannot be removed' USING ERRCODE='23514';
          END IF;
          IF TG_OP='INSERT' THEN
            SELECT * INTO source FROM platform.query_runs WHERE query_id=NEW.query_id
              FOR UPDATE;
            IF NOT FOUND OR ROW(source.principal_id,source.org_id,source.scope_sha256)
               IS DISTINCT FROM ROW(NEW.principal_id,NEW.org_id,NEW.scope_sha256) THEN
              RAISE EXCEPTION 'Execution span owner mismatch' USING ERRCODE='23514';
            END IF;
            IF NEW.status<>'open' OR NEW.ended_at IS NOT NULL
               OR NEW.duration_ms IS NOT NULL THEN
              RAISE EXCEPTION 'Span must begin open' USING ERRCODE='23514';
            END IF;
            IF (SELECT count(*) FROM platform.execution_spans
                WHERE query_id=NEW.query_id)>=512 THEN
              RAISE EXCEPTION 'Execution span limit' USING ERRCODE='23514';
            END IF;
          ELSE
            IF OLD.status<>'open' OR NEW.status='open' THEN
              RAISE EXCEPTION 'Execution span completion is final' USING ERRCODE='23514';
            END IF;
            IF ROW(NEW.span_id,NEW.query_id,NEW.trace_id,NEW.parent_span_id,
                   NEW.principal_id,NEW.org_id,NEW.scope_sha256,NEW.kind,NEW.name,NEW.started_at)
               IS DISTINCT FROM
               ROW(OLD.span_id,OLD.query_id,OLD.trace_id,OLD.parent_span_id,
                   OLD.principal_id,OLD.org_id,OLD.scope_sha256,OLD.kind,OLD.name,OLD.started_at)
            THEN
              RAISE EXCEPTION 'Execution span identity is immutable' USING ERRCODE='23514';
            END IF;
            IF (OLD.request_id IS NOT NULL AND NEW.request_id IS DISTINCT FROM OLD.request_id)
              OR (OLD.attempt_id IS NOT NULL AND NEW.attempt_id IS DISTINCT FROM OLD.attempt_id)
              OR (OLD.dispatch_id IS NOT NULL AND NEW.dispatch_id IS DISTINCT FROM OLD.dispatch_id)
              OR (OLD.report_id IS NOT NULL AND NEW.report_id IS DISTINCT FROM OLD.report_id)
              OR (OLD.model_call_id IS NOT NULL
                  AND NEW.model_call_id IS DISTINCT FROM OLD.model_call_id)
              OR (OLD.client_call_id IS NOT NULL
                  AND NEW.client_call_id IS DISTINCT FROM OLD.client_call_id)
              OR (OLD.server_call_id IS NOT NULL
                  AND NEW.server_call_id IS DISTINCT FROM OLD.server_call_id)
              OR (OLD.fence IS NOT NULL AND NEW.fence IS DISTINCT FROM OLD.fence)
              OR (OLD.claim_version IS NOT NULL
                  AND NEW.claim_version IS DISTINCT FROM OLD.claim_version)
              OR (OLD.op_key_sha256 IS NOT NULL
                  AND NEW.op_key_sha256 IS DISTINCT FROM OLD.op_key_sha256) THEN
              RAISE EXCEPTION 'Execution span references are immutable' USING ERRCODE='23514';
            END IF;
          END IF;
          RETURN NEW;
        END $$;
        CREATE TRIGGER protect_execution_span BEFORE INSERT OR UPDATE OR DELETE
        ON platform.execution_spans FOR EACH ROW EXECUTE FUNCTION platform.protect_execution_span();
        REVOKE ALL ON FUNCTION platform.protect_execution_span() FROM PUBLIC;
    """)


def downgrade():
    raise RuntimeError("Refusing destructive removal of execution observation evidence")
