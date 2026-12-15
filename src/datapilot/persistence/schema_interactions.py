"""Frozen interaction history introduced by migration 0010."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

from datapilot.persistence.schema_recovery import analysis_jobs

metadata = sa.MetaData()

task_cancellations = sa.Table(
    "task_cancellations",
    metadata,
    sa.Column(
        "query_id", UUID(as_uuid=True), sa.ForeignKey(analysis_jobs.c.query_id), primary_key=True
    ),
    sa.Column("requested_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("acknowledged_at", sa.DateTime(timezone=True)),
    sa.CheckConstraint(
        "acknowledged_at IS NULL OR acknowledged_at >= requested_at",
        name="ck_task_cancellation_order",
    ),
    schema="platform",
)

task_followups = sa.Table(
    "task_followups",
    metadata,
    sa.Column(
        "child_query_id",
        UUID(as_uuid=True),
        sa.ForeignKey(analysis_jobs.c.query_id),
        primary_key=True,
    ),
    sa.Column(
        "parent_query_id",
        UUID(as_uuid=True),
        sa.ForeignKey(analysis_jobs.c.query_id),
        nullable=False,
    ),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.CheckConstraint("child_query_id <> parent_query_id", name="ck_task_followup_distinct"),
    schema="platform",
)
sa.Index("ix_task_followup_parent", task_followups.c.parent_query_id)
