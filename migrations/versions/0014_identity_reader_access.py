"""Complete reader schema access without exposing platform records or private functions."""

from alembic import op

revision = "0014_identity_reader_access"
down_revision = "0013_retail_row_security"
branch_labels = None
depends_on = None


def upgrade():
    # Schema USAGE permits naming the three explicitly granted authorization
    # functions. It does not grant access to any platform table or other function.
    op.execute("GRANT USAGE ON SCHEMA platform TO datapilot_reader")
    # Migration 0005 created this trigger function before default PUBLIC EXECUTE
    # was consistently revoked. A trigger does not need caller EXECUTE privilege.
    op.execute("REVOKE ALL ON FUNCTION platform.protect_finished_query() FROM PUBLIC")


def downgrade():
    raise RuntimeError("Refusing removal of the reader authorization function boundary")
