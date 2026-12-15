"""Allow the application role to read only the deployment schema revision."""

from alembic import op
from sqlalchemy import text

revision = "0018_deployment_gate"
down_revision = "0017_refund_time_index"
branch_labels = None
depends_on = None


def _owner_only():
    if op.get_bind().scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Deployment schema gate migration requires datapilot_owner")


def upgrade():
    _owner_only()
    op.execute("GRANT SELECT ON TABLE platform.alembic_version TO datapilot_app")


def downgrade():
    _owner_only()
    op.execute("REVOKE SELECT ON TABLE platform.alembic_version FROM datapilot_app")
