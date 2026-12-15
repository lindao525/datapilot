"""Report publication ledger introduced by migration 0011.

Identity/source columns are insert-only. Publication is an independent fenced
lease; it does not reopen the completed analysis job or its execution budget.
"""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from datapilot.persistence.schema_recovery import analysis_jobs

metadata = sa.MetaData()
report_artifacts = sa.Table(
    "report_artifacts",
    metadata,
    sa.Column("report_id", UUID(as_uuid=True), primary_key=True),
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), nullable=False
    ),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("result_sha256", sa.String(64), nullable=False),
    sa.Column("chart_sha256", sa.String(64), nullable=False),
    sa.Column("report_version", sa.String(80), nullable=False),
    sa.Column("chart_version", sa.String(64), nullable=False),
    sa.Column("idem_sha256", sa.String(64), nullable=False),
    sa.Column("request_sha256", sa.String(64), nullable=False),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("attempt_id", UUID(as_uuid=True), nullable=False),
    sa.Column("fence", sa.BigInteger, nullable=False),
    sa.Column("lease_until", sa.DateTime(timezone=True)),
    sa.Column("attempt_count", sa.Integer, nullable=False),
    sa.Column("code", sa.String(64), nullable=False, server_default="ok"),
    sa.Column("finished_at", sa.DateTime(timezone=True)),
    sa.Column("manifest", JSONB(none_as_null=True)),
    sa.Column("manifest_sha256", sa.String(64)),
    sa.Column("manifest_size", sa.Integer),
    sa.UniqueConstraint("principal_id", "org_id", "idem_sha256", name="uq_report_owner_idem"),
    sa.CheckConstraint("status IN ('building','ready','failed')", name="ck_report_status"),
    sa.CheckConstraint("fence>0 AND attempt_count BETWEEN 1 AND 3", name="ck_report_counters"),
    sa.CheckConstraint("code ~ '^[a-z][a-z0-9_]{0,63}$'", name="ck_report_code"),
    sa.CheckConstraint(
        "(status='building' AND lease_until IS NOT NULL AND finished_at IS NULL) OR "
        "(status IN ('ready','failed') AND lease_until IS NULL AND finished_at IS NOT NULL)",
        name="ck_report_completion",
    ),
    sa.CheckConstraint(
        "(status='ready' AND manifest IS NOT NULL AND jsonb_typeof(manifest)='object' "
        "AND manifest_sha256 IS NOT NULL AND manifest_sha256 ~ '^[0-9a-f]{64}$' "
        "AND manifest_size IS NOT NULL AND manifest_size BETWEEN 1 AND 2097152) OR "
        "(status<>'ready' AND manifest IS NULL "
        "AND manifest_sha256 IS NULL AND manifest_size IS NULL)",
        name="ck_report_manifest",
    ),
    *(
        sa.CheckConstraint(f"{name} ~ '^[0-9a-f]{{64}}$'", name=f"ck_report_{name}")
        for name in (
            "scope_sha256",
            "result_sha256",
            "chart_sha256",
            "idem_sha256",
            "request_sha256",
        )
    ),
    schema="platform",
)
sa.Index(
    "ix_report_owner_query_created",
    report_artifacts.c.principal_id,
    report_artifacts.c.org_id,
    report_artifacts.c.query_id,
    report_artifacts.c.created_at,
    report_artifacts.c.report_id,
)
