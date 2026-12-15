"""Private platform identity records; only hashed opaque credentials are persisted."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

metadata = sa.MetaData()

users = sa.Table(
    "identity_users",
    metadata,
    sa.Column("user_id", UUID(as_uuid=True), primary_key=True),
    sa.Column("username", sa.String(64), nullable=False, unique=True),
    sa.Column("password_hash", sa.String(200), nullable=False),
    sa.Column("active", sa.Boolean, nullable=False, server_default=sa.true()),
    sa.Column("auth_epoch", sa.BigInteger, nullable=False, server_default="1"),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.CheckConstraint("auth_epoch > 0", name="ck_identity_user_epoch"),
    schema="platform",
)
organizations = sa.Table(
    "identity_organizations",
    metadata,
    sa.Column("org_id", sa.String(64), primary_key=True),
    sa.Column("name", sa.String(200), nullable=False),
    sa.Column("active", sa.Boolean, nullable=False, server_default=sa.true()),
    schema="platform",
)
memberships = sa.Table(
    "identity_memberships",
    metadata,
    sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey(users.c.user_id), primary_key=True),
    sa.Column("org_id", sa.String(64), sa.ForeignKey(organizations.c.org_id), primary_key=True),
    sa.Column("principal_id", sa.String(64), nullable=False),
    sa.Column("role", sa.String(16), nullable=False),
    sa.Column("scope", JSONB, nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column("active", sa.Boolean, nullable=False, server_default=sa.true()),
    sa.Column("revision", sa.BigInteger, nullable=False, server_default="1"),
    sa.UniqueConstraint("principal_id", "org_id", name="uq_identity_principal_org"),
    sa.CheckConstraint("role IN ('viewer','analyst','org_admin')", name="ck_identity_role"),
    sa.CheckConstraint("revision > 0", name="ck_identity_member_revision"),
    sa.CheckConstraint(
        "jsonb_typeof(scope)='object' AND scope->>'org_id'=org_id "
        "AND scope->>'principal_id'=principal_id",
        name="ck_identity_scope_owner",
    ),
    schema="platform",
)
sessions = sa.Table(
    "identity_sessions",
    metadata,
    sa.Column("token_sha256", sa.String(64), primary_key=True),
    sa.Column("user_id", UUID(as_uuid=True), sa.ForeignKey(users.c.user_id), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("user_epoch", sa.BigInteger, nullable=False),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("revoked_at", sa.DateTime(timezone=True)),
    sa.ForeignKeyConstraint(["user_id", "org_id"], [memberships.c.user_id, memberships.c.org_id]),
    sa.CheckConstraint(
        "expires_at > created_at AND expires_at <= created_at + interval '1 hour'",
        name="ck_identity_session_ttl",
    ),
    schema="platform",
)
delegations = sa.Table(
    "identity_delegations",
    metadata,
    sa.Column("token_sha256", sa.String(64), primary_key=True),
    sa.Column("user_id", UUID(as_uuid=True), nullable=False),
    sa.Column("org_id", sa.String(64), nullable=False),
    sa.Column("user_epoch", sa.BigInteger, nullable=False),
    sa.Column("member_revision", sa.BigInteger, nullable=False),
    sa.Column("scope_sha256", sa.String(64), nullable=False),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.func.clock_timestamp(),
    ),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("revoked_at", sa.DateTime(timezone=True)),
    sa.ForeignKeyConstraint(["user_id", "org_id"], [memberships.c.user_id, memberships.c.org_id]),
    sa.CheckConstraint(
        "expires_at > created_at AND expires_at <= created_at + interval '5 minutes'",
        name="ck_identity_delegation_ttl",
    ),
    schema="platform",
)
login_attempts = sa.Table(
    "identity_login_attempts",
    metadata,
    sa.Column("account_sha256", sa.String(64), primary_key=True),
    sa.Column("window_start", sa.DateTime(timezone=True), nullable=False),
    sa.Column("failures", sa.Integer, nullable=False, server_default="0"),
    sa.Column("blocked_until", sa.DateTime(timezone=True)),
    sa.CheckConstraint("failures >= 0", name="ck_identity_login_failures"),
    schema="platform",
)
for table in (sessions, delegations):
    sa.Index(f"ix_{table.name}_user", table.c.user_id)
