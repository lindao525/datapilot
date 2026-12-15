"""Frozen single-query history schema, introduced by migration 0005."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

metadata = sa.MetaData()
query_runs = sa.Table(
    "query_runs",
    metadata,
    sa.Column("query_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("request_sha256", sa.String(64), nullable=False),
    sa.Column("mode", sa.String(8), nullable=False),
    sa.Column("reference_date", sa.Date, nullable=False),
    sa.Column("status", sa.String(32), nullable=False, server_default="running"),
    sa.Column(
        "started_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    sa.Column("finished_at", sa.DateTime(timezone=True)),
    sa.Column("result", JSONB(none_as_null=True)),
    sa.CheckConstraint("mode IN ('intent','sql')", name="ck_query_run_mode"),
    sa.CheckConstraint(
        "status IN ('running','completed','clarification_required','unsupported','failed',"
        "'cancelled')",
        name="ck_query_run_status",
    ),
    sa.CheckConstraint(
        "(status='running' AND finished_at IS NULL AND result IS NULL) OR "
        "(status<>'running' AND finished_at IS NOT NULL AND result IS NOT NULL "
        "AND jsonb_typeof(result)='object' AND result ? 'query_id' AND result ? 'status' "
        "AND result->'query_id'=to_jsonb(query_id::text) AND result->'status'=to_jsonb(status))",
        name="ck_query_run_completion",
    ),
    sa.CheckConstraint(
        "result IS NULL OR octet_length(result::text)<=524288", name="ck_query_result_bound"
    ),
    sa.CheckConstraint("finished_at IS NULL OR finished_at>=started_at", name="ck_query_run_clock"),
    schema="platform",
)
sa.Index(
    "ix_query_runs_owner", query_runs.c.principal_id, query_runs.c.org_id, query_runs.c.started_at
)

query_events = sa.Table(
    "query_events",
    metadata,
    sa.Column(
        "query_id",
        UUID(as_uuid=True),
        sa.ForeignKey("platform.query_runs.query_id"),
        primary_key=True,
    ),
    sa.Column("sequence", sa.Integer, primary_key=True),
    sa.Column("stage", sa.String(32), nullable=False),
    sa.Column("code", sa.String(64), nullable=False),
    sa.Column("model_call_id", UUID(as_uuid=True)),
    sa.Column("client_call_id", UUID(as_uuid=True)),
    sa.Column("server_call_id", UUID(as_uuid=True)),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    sa.CheckConstraint("sequence>0", name="ck_query_event_sequence"),
    sa.CheckConstraint(
        "stage IN ('started','model_intent','semantic_plan','model_sql','query_metrics',"
        "'query_sql','answer','finished','failure','cancelled')",
        name="ck_query_event_stage",
    ),
    sa.CheckConstraint("code ~ '^[a-z][a-z0-9_]{0,63}$'", name="ck_query_event_code"),
    schema="platform",
)
