"""Add platform model reservations and settlements, with no business-data changes."""

from alembic import op

from datapilot.persistence.schema_model import metadata

revision = "0004_model_calls"
down_revision = "0003_mcp_call_events"
branch_labels = None
depends_on = None


def upgrade():
    metadata.create_all(op.get_bind(), checkfirst=False)
    op.execute("REVOKE ALL ON platform.model_calls FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT ON platform.model_calls TO datapilot_app")
    # App may finish a reservation, but cannot rewrite its identity or reserved amount.
    op.execute(
        "GRANT UPDATE (actual_micro,input_tokens,output_tokens,state,code,provider_request_id,"
        "overrun,settled_day,settled_at) ON platform.model_calls TO datapilot_app"
    )


def downgrade():
    raise RuntimeError("Refusing destructive removal of model billing history")
