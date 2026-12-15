"""Protect the fixed analysis view with capability-backed row security."""

from alembic import op

revision = "0013_retail_row_security"
down_revision = "0012_identity_access"
branch_labels = None
depends_on = None

TABLES = (
    "organizations",
    "channels",
    "regions",
    "products",
    "customers",
    "orders",
    "order_items",
    "payments",
    "payment_allocations",
    "refunds",
)


def upgrade():
    # The resolver owns all identity lookups. Neither role can read identity tables.
    op.execute("GRANT USAGE ON SCHEMA platform, retail TO datapilot_rls_view")
    op.execute(
        "GRANT EXECUTE ON FUNCTION platform.resolve_identity_delegation(text) TO datapilot_rls_view"
    )
    op.execute("""
        CREATE FUNCTION platform.reader_scope() RETURNS jsonb
        LANGUAGE sql STABLE SECURITY INVOKER SET search_path=pg_catalog
        AS $$ SELECT resolved->'scope' FROM (
          SELECT platform.resolve_identity_delegation(
            current_setting('datapilot.identity_delegation', true)) AS resolved
        ) delegation WHERE resolved->>'role' IN ('analyst','org_admin') $$
    """)
    op.execute("""
        CREATE FUNCTION platform.reader_dimension_allowed(scope jsonb, dimension text, value text)
        RETURNS boolean LANGUAGE sql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog
        AS $$ SELECT $1 IS NOT NULL AND NOT EXISTS (
          SELECT 1 FROM jsonb_array_elements($1->'mandatory_filters') AS filters(item)
          WHERE item->>'dimension'=$2 AND NOT (item->'values' ? $3)
        ) $$
    """)
    for signature in ("reader_scope()", "reader_dimension_allowed(jsonb,text,text)"):
        op.execute(f"REVOKE ALL ON FUNCTION platform.{signature} FROM PUBLIC")
        op.execute(
            f"GRANT EXECUTE ON FUNCTION platform.{signature} "
            "TO datapilot_reader, datapilot_rls_view"
        )

    org = "org_id=(SELECT platform.reader_scope()->>'org_id')"

    def allowed(dimension, column):
        # An uncorrelated scalar subquery resolves the credential once per scan,
        # rather than issuing private-identity joins for every retail fact row.
        return (
            "platform.reader_dimension_allowed((SELECT platform.reader_scope()),"
            f"'{dimension}',{column})"
        )

    policies = {
        "organizations": org,
        "channels": org + " AND " + allowed("channel", "id"),
        "regions": org + " AND " + allowed("region", "id"),
        "orders": org
        + " AND "
        + allowed("region", "region_id")
        + " AND "
        + allowed("channel", "channel_id"),
        "order_items": org
        + " AND "
        + allowed("category", "category_snapshot")
        + " AND EXISTS (SELECT 1 FROM retail.orders o"
        " WHERE o.org_id=order_items.org_id AND o.id=order_items.order_id)",
        "payments": org + " AND EXISTS (SELECT 1 FROM retail.orders o"
        " WHERE o.org_id=payments.org_id AND o.id=payments.order_id)",
        "payment_allocations": org + " AND EXISTS (SELECT 1 FROM retail.order_items i"
        " WHERE i.org_id=payment_allocations.org_id AND i.id=payment_allocations.order_item_id"
        " AND i.order_id=payment_allocations.order_id)",
        "refunds": org + " AND EXISTS (SELECT 1 FROM retail.order_items i"
        " WHERE i.org_id=refunds.org_id AND i.id=refunds.order_item_id"
        " AND i.order_id=refunds.order_id)",
        "customers": org + " AND EXISTS (SELECT 1 FROM retail.orders o"
        " WHERE o.org_id=customers.org_id AND o.customer_id=customers.id)",
        # Category belongs to the historical item snapshot, not current product category.
        "products": org + " AND EXISTS (SELECT 1 FROM retail.order_items i"
        " WHERE i.org_id=products.org_id AND i.product_id=products.id)",
    }
    for table in TABLES:
        op.execute(f"REVOKE ALL ON retail.{table} FROM datapilot_reader, datapilot_rls_view")
        op.execute(f"GRANT SELECT ON retail.{table} TO datapilot_rls_view")
        op.execute(f"ALTER TABLE retail.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY reader_delegation ON retail.{table} FOR SELECT "
            "TO datapilot_rls_view USING ("
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            f"{policies[table]}))"
        )
        # Ingest and owner are trusted maintenance identities, never user identities.
        op.execute(
            f"CREATE POLICY trusted_ingest ON retail.{table} FOR ALL "
            "TO datapilot_ingest USING (true) WITH CHECK (true)"
        )
    op.execute("ALTER VIEW retail.metric_events SET (security_barrier=true,security_invoker=false)")
    op.execute("ALTER VIEW retail.metric_events OWNER TO datapilot_rls_view")
    op.execute("GRANT SELECT ON retail.metric_events TO datapilot_reader")


def downgrade():
    raise RuntimeError("Refusing removal of the database tenant isolation boundary")
