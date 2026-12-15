"""PostgreSQL outbox and fenced delivery history introduced in migration 0008."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from datapilot.persistence.schema_recovery import analysis_jobs

metadata = sa.MetaData()

task_dispatches = sa.Table(
    "task_dispatches",
    metadata,
    sa.Column("dispatch_id", UUID(as_uuid=True), primary_key=True),
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), nullable=False
    ),
    sa.Column("generation", sa.Integer, nullable=False),
    sa.Column("status", sa.String(16), nullable=False, server_default="pending"),
    sa.Column("available_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("publish_after", sa.DateTime(timezone=True), nullable=False),
    sa.Column("publish_count", sa.Integer, nullable=False, server_default="0"),
    sa.Column("delivery_count", sa.Integer, nullable=False, server_default="0"),
    sa.Column("worker_id", UUID(as_uuid=True)),
    sa.Column("lease_until", sa.DateTime(timezone=True)),
    sa.Column("claim_version", sa.BigInteger, nullable=False, server_default="0"),
    sa.Column("last_code", sa.String(64), nullable=False, server_default="ok"),
    sa.Column("redis_id", sa.String(128)),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.Column(
        "updated_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.Column("finished_at", sa.DateTime(timezone=True)),
    sa.UniqueConstraint("query_id", "generation", name="uq_task_dispatch_generation"),
    sa.CheckConstraint(
        "status IN ('pending','published','processing','done','blocked','dead')",
        name="ck_task_dispatch_status",
    ),
    sa.CheckConstraint(
        "generation>0 AND publish_count>=0 AND delivery_count>=0 AND claim_version>=0",
        name="ck_task_dispatch_counters",
    ),
    sa.CheckConstraint(
        "status<>'processing' OR (worker_id IS NOT NULL AND lease_until IS NOT NULL)",
        name="ck_task_dispatch_lease",
    ),
    sa.CheckConstraint(
        "(status IN ('done','blocked','dead') AND finished_at IS NOT NULL) OR "
        "(status IN ('pending','published','processing') AND finished_at IS NULL)",
        name="ck_task_dispatch_completion",
    ),
    sa.CheckConstraint("last_code ~ '^[a-z][a-z0-9_]{0,63}$'", name="ck_task_dispatch_code"),
    schema="platform",
)

sa.Index(
    "uq_task_dispatch_active",
    task_dispatches.c.query_id,
    unique=True,
    postgresql_where=task_dispatches.c.status.in_(("pending", "published", "processing")),
)
sa.Index("ix_task_dispatch_ready", task_dispatches.c.publish_after, task_dispatches.c.available_at)
