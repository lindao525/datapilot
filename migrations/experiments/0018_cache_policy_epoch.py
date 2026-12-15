"""Invalidate previously cached results after the controlled RLS policy upgrade."""

from alembic import op
from sqlalchemy import text

revision = "0018_cache_policy_epoch"
down_revision = "0017_rls_scope_sets"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Cache source invalidation requires datapilot_owner")
    # The data rows are unchanged. Advancing the source generation prevents
    # entries created before an authorization-policy migration being reused.
    # Future migrations that change authorized source semantics must do likewise.
    updated = connection.execute(
        text("UPDATE platform.data_epoch SET version=version+1 WHERE singleton=1")
    )
    if updated.rowcount != 1:
        raise RuntimeError("The cache source generation is unavailable")


def downgrade():
    # Rolling back the policy must invalidate entries as well. Never restore
    # an earlier source generation, which could make old ciphertext usable.
    upgrade()
