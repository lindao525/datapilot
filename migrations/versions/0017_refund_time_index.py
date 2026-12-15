"""Index the proven successful-refund event access path without changing RLS."""

from alembic import op
from sqlalchemy import text

revision = "0017_refund_time_index"
down_revision = "0016_query_cache_source"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Refund index migration requires datapilot_owner")
    op.create_index(
        "ix_refunds_org_success_time",
        "refunds",
        ["org_id", "succeeded_at"],
        schema="retail",
        postgresql_where=text("status='succeeded'"),
    )


def downgrade():
    op.drop_index("ix_refunds_org_success_time", table_name="refunds", schema="retail")
