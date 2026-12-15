"""Add platform-only append-only MCP call events without business data changes."""

from alembic import op

from datapilot.persistence.schema_tools import metadata

revision = "0003_mcp_call_events"
down_revision = "0002_trigger_timing"
branch_labels = None
depends_on = None


def upgrade():
    metadata.create_all(op.get_bind(), checkfirst=False)
    op.execute("REVOKE ALL ON platform.mcp_call_events FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT ON platform.mcp_call_events TO datapilot_app")


def downgrade():
    raise RuntimeError("Refusing destructive removal of client call history")
