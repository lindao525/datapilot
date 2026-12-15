"""Expose a narrowly scoped epoch lock without granting app epoch UPDATE."""

from alembic import op
from sqlalchemy import text

revision = "0007_recovery_epoch_lock"
down_revision = "0006_analysis_recovery"
branch_labels = None
depends_on = None


def upgrade():
    if op.get_bind().scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Recovery epoch lock migration requires datapilot_owner")
    op.execute("""
        CREATE FUNCTION platform.lock_data_epoch() RETURNS bigint
        LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog
        AS $$
        DECLARE current_version bigint;
        BEGIN
          SELECT epoch.version INTO STRICT current_version
          FROM platform.data_epoch AS epoch WHERE epoch.singleton=1 FOR SHARE;
          RETURN current_version;
        END; $$
    """)
    op.execute("REVOKE ALL ON FUNCTION platform.lock_data_epoch() FROM PUBLIC")
    op.execute(
        "REVOKE ALL ON FUNCTION platform.lock_data_epoch() FROM datapilot_reader, datapilot_ingest"
    )
    op.execute("GRANT EXECUTE ON FUNCTION platform.lock_data_epoch() TO datapilot_app")


def downgrade():
    raise RuntimeError("Refusing removal of the recovery epoch fencing lock")
