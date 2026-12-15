"""Preserve capability-backed RLS while allowing parent-key set membership plans.

The parent SELECTs still run under their existing RLS policies. Composite keys,
the organization guard, historical category guard and maintenance branch are
unchanged. All compared columns are NOT NULL in the frozen retail schema.
"""

from alembic import op
from sqlalchemy import text

revision = "0017_rls_scope_sets"
down_revision = "0016_query_cache_source"
branch_labels = None
depends_on = None

TABLES = ("order_items", "payments", "payment_allocations", "refunds")
KEY_COLUMNS = {
    "orders": ("org_id", "id"),
    "order_items": ("org_id", "id", "order_id"),
    "payments": ("org_id", "order_id"),
    "payment_allocations": ("org_id", "order_item_id", "order_id"),
    "refunds": ("org_id", "order_item_id", "order_id"),
}


def policy_using(*, optimized=True):
    """Return only the four reviewed expressions; shared by isolated verification."""
    policies = {}
    for table in TABLES:
        predicate = "org_id=(SELECT platform.reader_scope()->>'org_id')"
        if table == "order_items":
            predicate += (
                " AND platform.reader_dimension_allowed((SELECT platform.reader_scope()),"
                "'category',category_snapshot)"
            )
        if table in ("order_items", "payments"):
            parent = (
                "(org_id,order_id) IN (SELECT o.org_id,o.id FROM retail.orders o)"
                if optimized
                else "EXISTS (SELECT 1 FROM retail.orders o"
                f" WHERE o.org_id={table}.org_id AND o.id={table}.order_id)"
            )
        else:
            parent = (
                "(org_id,order_item_id,order_id) IN"
                " (SELECT i.org_id,i.id,i.order_id FROM retail.order_items i)"
                if optimized
                else "EXISTS (SELECT 1 FROM retail.order_items i"
                f" WHERE i.org_id={table}.org_id AND i.id={table}.order_item_id"
                f" AND i.order_id={table}.order_id)"
            )
        policies[table] = (
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            + predicate
            + " AND "
            + parent
            + ")"
        )
    return policies


def assert_not_null(connection):
    for table, columns in KEY_COLUMNS.items():
        actual = dict(
            connection.execute(
                text(
                    "SELECT a.attname,a.attnotnull FROM pg_catalog.pg_attribute a "
                    "JOIN pg_catalog.pg_class c ON c.oid=a.attrelid "
                    "JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='retail' AND c.relname=:table "
                    "AND a.attnum>0 AND NOT a.attisdropped"
                ),
                {"table": table},
            ).all()
        )
        if any(actual.get(column) is not True for column in columns):
            raise RuntimeError("RLS set membership requires all composite keys to be NOT NULL")


def alter_policies(connection, *, optimized=True):
    """Fixed table names and fixed SQL only; no caller-supplied policy expressions."""
    assert_not_null(connection)
    for table, expression in policy_using(optimized=optimized).items():
        connection.exec_driver_sql(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ({expression})"
        )


def upgrade():
    connection = op.get_bind()
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("RLS membership migration requires datapilot_owner")
    alter_policies(connection)


def downgrade():
    # Reverting the plan shape retains the complete original isolation boundary.
    alter_policies(op.get_bind(), optimized=False)
