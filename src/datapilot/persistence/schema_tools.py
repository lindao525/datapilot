"""Append-only client call events, introduced by migration 0003."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID

metadata = sa.MetaData()
call_events = sa.Table(
    "mcp_call_events",
    metadata,
    sa.Column("client_call_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("phase", sa.String(8), primary_key=True),
    sa.Column("connection_id", UUID(as_uuid=True), nullable=False),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("tool", sa.String(64), nullable=False),
    sa.Column("input_sha256", sa.String(64), nullable=False),
    sa.Column("category", sa.String(32), nullable=False),
    sa.Column("code", sa.String(64), nullable=False),
    sa.Column("server_call_id", UUID(as_uuid=True)),
    sa.Column("dispatched", sa.Boolean, nullable=False, server_default=sa.false()),
    sa.Column("uncertain", sa.Boolean, nullable=False, server_default=sa.false()),
    sa.Column("elapsed_ms", sa.Numeric(14, 3)),
    sa.Column("result_id", sa.String(64)),
    sa.Column("attempt", sa.Integer, nullable=False, server_default="1"),
    sa.Column("start_phase", sa.String(8), nullable=False, server_default="started"),
    sa.Column(
        "recorded_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    sa.CheckConstraint(
        "phase IN ('started','finished') AND start_phase='started'", name="ck_mcp_phase"
    ),
    sa.CheckConstraint("attempt=1", name="ck_mcp_no_implicit_replay"),
    sa.CheckConstraint("elapsed_ms IS NULL OR elapsed_ms>=0", name="ck_mcp_elapsed"),
    sa.CheckConstraint(
        "(phase='started' AND code='started' AND elapsed_ms IS NULL) OR "
        "(phase='finished' AND elapsed_ms IS NOT NULL)",
        name="ck_mcp_terminal",
    ),
    sa.UniqueConstraint(
        "client_call_id",
        "connection_id",
        "principal_id",
        "org_id",
        "scope_sha256",
        "phase",
        name="uq_mcp_event_identity",
    ),
    sa.ForeignKeyConstraint(
        [
            "client_call_id",
            "connection_id",
            "principal_id",
            "org_id",
            "scope_sha256",
            "start_phase",
        ],
        [
            "platform.mcp_call_events." + column
            for column in (
                "client_call_id",
                "connection_id",
                "principal_id",
                "org_id",
                "scope_sha256",
                "phase",
            )
        ],
        name="fk_mcp_finish_started_identity",
    ),
    schema="platform",
)
sa.Index(
    "ix_mcp_call_owner", call_events.c.principal_id, call_events.c.org_id, call_events.c.recorded_at
)
