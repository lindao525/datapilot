"""Allow LangGraph pending writes to commit before their checkpoint snapshot.

Migration 0006 remains frozen. Pending writes belong to an existing analysis job,
but background snapshot persistence is not an ordering prerequisite for writes.
"""

from alembic import op
from sqlalchemy import inspect, text

revision = "0009_pending_write_order"
down_revision = "0008_task_dispatches"
branch_labels = None
depends_on = None


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Pending write migration requires datapilot_owner")
    # 0006 did not name this FK. PostgreSQL truncates its generated name, so
    # identify the one known constraint by its complete source/target identity.
    foreign_keys = inspect(connection).get_foreign_keys(
        "analysis_pending_writes", schema="platform"
    )
    checkpoint_keys = [
        key
        for key in foreign_keys
        if key["constrained_columns"] == ["query_id", "checkpoint_ns", "checkpoint_id"]
        and key["referred_schema"] == "platform"
        and key["referred_table"] == "analysis_checkpoints"
        and key["referred_columns"] == ["query_id", "checkpoint_ns", "checkpoint_id"]
    ]
    if len(checkpoint_keys) != 1 or not checkpoint_keys[0]["name"]:
        raise RuntimeError("Expected exactly the original pending-write checkpoint foreign key")
    # Add and validate the replacement before removing the old constraint.
    # Existing job identity, ciphertext, namespaces and checkpoint ids stay intact.
    op.create_foreign_key(
        "fk_analysis_pending_writes_job",
        "analysis_pending_writes",
        "analysis_jobs",
        ["query_id"],
        ["query_id"],
        source_schema="platform",
        referent_schema="platform",
    )
    op.drop_constraint(
        checkpoint_keys[0]["name"],
        "analysis_pending_writes",
        schema="platform",
        type_="foreignkey",
    )


def downgrade():
    raise RuntimeError("Refusing loss of pending writes that precede their checkpoint snapshot")
