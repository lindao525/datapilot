"""Precompute scope intersections and cover unchanged parent RLS lookups.

Candidate for lesson-24 isolated acceptance. Promotion to the main database is
performed by the operator only after the new-cluster execute_plan verification.
"""

from alembic import op
from sqlalchemy import text

revision = "0019_dimension_initplans"
down_revision = "0018_deployment_gate"
branch_labels = None
depends_on = None

FUNCTION_SQL = """
CREATE FUNCTION platform.reader_dimension_values(scope jsonb, dimension text)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog
AS $$
DECLARE
  item jsonb;
  allowed jsonb := NULL;
BEGIN
  -- NULL: legitimate unconstrained dimension; JSON []: fail closed.
  IF scope IS NULL OR jsonb_typeof(scope) <> 'object'
     OR jsonb_typeof(scope->'org_id') IS DISTINCT FROM 'string'
     OR scope->>'org_id' = ''
     OR jsonb_typeof(scope->'mandatory_filters') IS DISTINCT FROM 'array'
     OR dimension IS NULL OR dimension NOT IN ('region','channel','category') THEN
    RETURN '[]'::jsonb;
  END IF;
  FOR item IN SELECT jsonb_array_elements(scope->'mandatory_filters') LOOP
    IF jsonb_typeof(item) <> 'object'
       OR jsonb_typeof(item->'dimension') IS DISTINCT FROM 'string'
       OR item->>'dimension' NOT IN ('region','channel','category')
       OR jsonb_typeof(item->'values') IS DISTINCT FROM 'array' THEN
      RETURN '[]'::jsonb;
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(item->'values') AS v(value)
               WHERE jsonb_typeof(value) <> 'string') THEN
      RETURN '[]'::jsonb;
    END IF;
    IF item->>'dimension' = dimension THEN
      IF allowed IS NULL THEN
        allowed := item->'values';
      ELSE
        SELECT coalesce(jsonb_agg(value ORDER BY value), '[]'::jsonb) INTO allowed
        FROM (SELECT DISTINCT value FROM jsonb_array_elements(allowed) AS v(value)
              WHERE item->'values' ? (value #>> '{}')) AS intersection_values;
      END IF;
    END IF;
  END LOOP;
  RETURN allowed;
END $$
"""


def _owner_only():
    if op.get_bind().scalar(text("SELECT current_user")) != "datapilot_owner":
        raise RuntimeError("Dimension initplan migration requires datapilot_owner")


def _policies(*, intersections):
    def allowed(dimension, column):
        if not intersections:
            return (
                "platform.reader_dimension_allowed((SELECT platform.reader_scope()),"
                f"'{dimension}',{column})"
            )
        values = (
            "(SELECT platform.reader_dimension_values("
            f"platform.reader_scope(),'{dimension}'))"
        )
        return f"({values} IS NULL OR {values} ? {column})"

    org = "org_id=(SELECT platform.reader_scope()->>'org_id')"
    return {
        "channels": org + " AND " + allowed("channel", "id"),
        "regions": org + " AND " + allowed("region", "id"),
        "orders": org + " AND " + allowed("region", "region_id")
        + " AND " + allowed("channel", "channel_id"),
        "order_items": org + " AND " + allowed("category", "category_snapshot")
        + " AND EXISTS (SELECT 1 FROM retail.orders o"
        " WHERE o.org_id=order_items.org_id AND o.id=order_items.order_id)",
    }


def _alter_policies(*, intersections):
    for table, expression in _policies(intersections=intersections).items():
        op.execute(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ("
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            f"{expression}))"
        )


def upgrade():
    _owner_only()
    op.execute(FUNCTION_SQL)
    op.execute("REVOKE ALL ON FUNCTION platform.reader_dimension_values(jsonb,text) FROM PUBLIC")
    op.execute(
        "GRANT EXECUTE ON FUNCTION platform.reader_dimension_values(jsonb,text) "
        "TO datapilot_reader, datapilot_rls_view"
    )
    _alter_policies(intersections=True)
    op.create_index(
        "ix_orders_rls_parent_cover", "orders", ["org_id", "id"], schema="retail",
        postgresql_include=["region_id", "channel_id"],
    )
    op.create_index(
        "ix_order_items_rls_parent_cover", "order_items", ["org_id", "order_id", "id"],
        schema="retail", postgresql_include=["category_snapshot"],
    )


def downgrade():
    _owner_only()
    _alter_policies(intersections=False)
    op.drop_index("ix_order_items_rls_parent_cover", table_name="order_items", schema="retail")
    op.drop_index("ix_orders_rls_parent_cover", table_name="orders", schema="retail")
    op.execute("DROP FUNCTION platform.reader_dimension_values(jsonb,text)")
