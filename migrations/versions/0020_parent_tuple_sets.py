"""Use complete nonnull visible-parent tuples on the optimized 0019 scope path.

The four parent SELECTs retain their own RLS. No privilege, role, helper, index,
result domain, statement deadline, or historical-category boundary changes.
"""

import hashlib

from alembic import op
from sqlalchemy import text

revision = "0020_parent_tuple_sets"
down_revision = "0019_dimension_initplans"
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
# pg_get_expr(..., false), under search_path=pg_catalog, from the exact 0019
# native-trial restoration snapshot. Refuse overwriting a manually changed policy.
EXPECTED_0019 = {
    "order_items": "ad54b172ae45fc46acdd9f5a2315b8072d0e57db02744f9570d83e0e8127f20d",
    "payment_allocations": "3243823b29689def1412328616c2b1c57ccbada6647870f0301a2f2be8767f96",
    "payments": "e7ac271fd5a36a39bacf247c8a9261f200c4dc6de1a03235a4f0fa96637651cf",
    "refunds": "eaa25a8c5845fa0fe0b9ce717f7ee82d2945b8fccc97f9a5f81fb26bc48f05f6",
}


def _owner_only(connection):
    if connection.scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Parent tuple policy migration requires datapilot_owner")


def assert_not_null(connection):
    for table, columns in KEY_COLUMNS.items():
        actual = dict(connection.execute(text(
            "SELECT a.attname,a.attnotnull FROM pg_attribute a JOIN pg_class c "
            "ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='retail' AND c.relname=:table AND a.attnum>0 AND NOT a.attisdropped"
        ), {"table": table}).all())
        if any(actual.get(column) is not True for column in columns):
            raise RuntimeError("Parent tuple IN requires every compared key to be NOT NULL")


def assert_original_0019(connection):
    connection.exec_driver_sql("SET LOCAL search_path=pg_catalog")
    rows = connection.execute(text(
        "SELECT c.relname,p.polcmd,p.polpermissive,p.polwithcheck IS NULL AS no_check,"
        "c.relowner::regrole::text AS owner,pg_get_expr(p.polqual,p.polrelid,false) AS expression,"
        "p.polroles=ARRAY['datapilot_rls_view'::regrole::oid] AS roles_match "
        "FROM pg_policy p JOIN pg_class c ON c.oid=p.polrelid "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='retail' "
        "AND c.relname IN ('order_items','payments','payment_allocations','refunds') "
        "AND p.polname='reader_delegation'"
    )).mappings().all()
    if len(rows) != len(TABLES) or {r["relname"] for r in rows} != set(TABLES):
        raise RuntimeError("All four original 0019 reader policies are required")
    for row in rows:
        if (row["owner"] != "datapilot_owner" or row["polcmd"] != "r"
                or row["polpermissive"] is not True or row["no_check"] is not True
                or row["roles_match"] is not True or not isinstance(row["expression"], str)
                or hashlib.sha256(row["expression"].encode()).hexdigest()
                != EXPECTED_0019[row["relname"]]):
            raise RuntimeError("Original 0019 policy/owner/roles changed; refusing overwrite")


def policy_using(*, sets):
    result = {}
    for table in TABLES:
        predicate = f"{table}.org_id=(SELECT platform.reader_scope()->>'org_id')"
        if table == "order_items":
            values = "(SELECT platform.reader_dimension_values(platform.reader_scope(),'category'))"
            predicate += f" AND ({values} IS NULL OR {values} ? category_snapshot)"
        if table in {"order_items", "payments"}:
            parent = (
                f"({table}.org_id,{table}.order_id) IN "
                "(SELECT o.org_id,o.id FROM retail.orders o)"
                if sets else "EXISTS (SELECT 1 FROM retail.orders o"
                f" WHERE o.org_id={table}.org_id AND o.id={table}.order_id)"
            )
        else:
            parent = (
                f"({table}.org_id,{table}.order_item_id,{table}.order_id) IN "
                "(SELECT i.org_id,i.id,i.order_id FROM retail.order_items i)"
                if sets else "EXISTS (SELECT 1 FROM retail.order_items i"
                f" WHERE i.org_id={table}.org_id AND i.id={table}.order_item_id"
                f" AND i.order_id={table}.order_id)"
            )
        result[table] = (
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            f"{predicate} AND {parent})"
        )
    return result


def _alter(connection, *, sets):
    for table, expression in policy_using(sets=sets).items():
        connection.exec_driver_sql(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ({expression})"
        )


def upgrade():
    connection = op.get_bind()
    _owner_only(connection)
    assert_not_null(connection)
    assert_original_0019(connection)
    _alter(connection, sets=True)


def downgrade():
    connection = op.get_bind()
    _owner_only(connection)
    _alter(connection, sets=False)
