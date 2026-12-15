"""Independent sidecar spans; existing execution records remain authoritative."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from datapilot.observability.models import CODES, KINDS, NAMES, STATUSES

metadata = sa.MetaData()


def _values(values):
    return ",".join("'" + value + "'" for value in sorted(values))


execution_spans = sa.Table(
    "execution_spans",
    metadata,
    sa.Column("span_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("query_id", UUID(as_uuid=True), nullable=False),
    sa.Column("trace_id", sa.String(32), nullable=False),
    sa.Column("parent_span_id", UUID(as_uuid=True)),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("kind", sa.String(16), nullable=False),
    sa.Column("name", sa.String(64), nullable=False),
    sa.Column("status", sa.String(16), nullable=False, server_default="open"),
    sa.Column("code", sa.String(64)),
    sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("ended_at", sa.DateTime(timezone=True)),
    sa.Column("duration_ms", sa.Float),
    *(
        sa.Column(name, UUID(as_uuid=True))
        for name in (
            "request_id",
            "attempt_id",
            "dispatch_id",
            "report_id",
            "model_call_id",
            "client_call_id",
            "server_call_id",
        )
    ),
    sa.Column("fence", sa.BigInteger),
    sa.Column("claim_version", sa.BigInteger),
    sa.Column("op_key_sha256", sa.String(64)),
    sa.UniqueConstraint("span_id", "query_id", "trace_id", name="uq_execution_span_parent"),
    sa.ForeignKeyConstraint(
        ["parent_span_id", "query_id", "trace_id"],
        [
            "platform.execution_spans.span_id",
            "platform.execution_spans.query_id",
            "platform.execution_spans.trace_id",
        ],
        name="fk_execution_span_parent",
    ),
    sa.CheckConstraint("trace_id=replace(query_id::text,'-','')", name="ck_span_trace"),
    sa.CheckConstraint(f"kind IN ({_values(KINDS)})", name="ck_span_kind"),
    sa.CheckConstraint(f"name IN ({_values(NAMES)})", name="ck_span_name"),
    sa.CheckConstraint(f"status IN ('open',{_values(STATUSES)})", name="ck_span_status"),
    sa.CheckConstraint(f"code IS NULL OR code IN ({_values(CODES)})", name="ck_span_code"),
    sa.CheckConstraint("scope_sha256 ~ '^[0-9a-f]{64}$'", name="ck_span_scope"),
    sa.CheckConstraint(
        "op_key_sha256 IS NULL OR op_key_sha256 ~ '^[0-9a-f]{64}$'",
        name="ck_span_op_key",
    ),
    sa.CheckConstraint("fence IS NULL OR fence>0", name="ck_span_fence"),
    sa.CheckConstraint("claim_version IS NULL OR claim_version>0", name="ck_span_claim"),
    sa.CheckConstraint("parent_span_id IS NULL OR parent_span_id<>span_id", name="ck_span_self"),
    sa.CheckConstraint(
        "(status='open' AND ended_at IS NULL AND duration_ms IS NULL AND code IS NULL) OR "
        "(status<>'open' AND ended_at IS NOT NULL AND duration_ms IS NOT NULL "
        "AND duration_ms>=0 AND duration_ms<'Infinity'::float8)",
        name="ck_span_completion",
    ),
    schema="platform",
)
sa.Index("ix_execution_spans_query", execution_spans.c.query_id, execution_spans.c.started_at)
