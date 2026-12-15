"""Frozen platform budget schema for migration 0004; stores no model payloads."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

metadata = sa.MetaData()
model_calls = sa.Table(
    "model_calls",
    metadata,
    sa.Column("call_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("request_sha256", sa.String(64), nullable=False),
    sa.Column("profile_sha256", sa.String(64), nullable=False),
    sa.Column("estimated_micro", sa.BigInteger, nullable=False),
    sa.Column("actual_micro", sa.BigInteger),
    sa.Column("input_tokens", sa.BigInteger),
    sa.Column("output_tokens", sa.BigInteger),
    sa.Column("state", sa.String(16), nullable=False, server_default="reserved"),
    sa.Column("code", sa.String(64), nullable=False, server_default="reserved"),
    sa.Column("provider_request_id", sa.String(200)),
    sa.Column("overrun", sa.Boolean, nullable=False, server_default=sa.false()),
    sa.Column("business_day", sa.Date, nullable=False),
    sa.Column("settled_day", sa.Date),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    sa.Column("settled_at", sa.DateTime(timezone=True)),
    sa.CheckConstraint("estimated_micro>0", name="ck_model_positive_reservation"),
    sa.CheckConstraint("actual_micro IS NULL OR actual_micro>=0", name="ck_model_cost"),
    sa.CheckConstraint("input_tokens IS NULL OR input_tokens>=0", name="ck_model_input"),
    sa.CheckConstraint("output_tokens IS NULL OR output_tokens>=0", name="ck_model_output"),
    sa.CheckConstraint("state IN ('reserved','uncertain','settled')", name="ck_model_state"),
    sa.CheckConstraint(
        "(state='settled' AND actual_micro IS NOT NULL AND settled_at IS NOT NULL "
        "AND settled_day IS NOT NULL) OR (state<>'settled' AND actual_micro IS NULL "
        "AND settled_at IS NULL AND settled_day IS NULL)",
        name="ck_model_settlement",
    ),
    schema="platform",
)
sa.Index("ix_model_budget_day", model_calls.c.state, model_calls.c.settled_day)
