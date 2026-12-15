"""Frozen schema for migration 0001. Future changes require a new revision."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

metadata = sa.MetaData(
    naming_convention={
        "pk": "pk_%(table_name)s",
        "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
        "uq": "uq_%(table_name)s_%(column_0_name)s",
        "ix": "ix_%(table_name)s_%(column_0_name)s",
    }
)


def label(name):
    return sa.Column(name, sa.String(100), nullable=False)


def cents(name, positive=True):
    return sa.Column(
        name,
        sa.BigInteger,
        sa.CheckConstraint(f"{name} {'>' if positive else '>='} 0"),
        nullable=False,
    )


def tenant_table(name, *columns, constraints=()):
    return sa.Table(
        name,
        metadata,
        sa.Column(
            "org_id", sa.String(100), sa.ForeignKey("retail.organizations.org_id"), primary_key=True
        ),
        sa.Column("id", sa.String(100), primary_key=True),
        *columns,
        *constraints,
        schema="retail",
    )


organizations = sa.Table(
    "organizations",
    metadata,
    sa.Column("org_id", sa.String(100), primary_key=True),
    label("name"),
    sa.Column("is_simulated", sa.Boolean, nullable=False),
    label("currency"),
    label("business_timezone"),
    sa.CheckConstraint(
        "is_simulated AND currency='CNY' AND business_timezone='Asia/Shanghai'",
        name="ck_simulated_org",
    ),
    schema="retail",
)
channels = tenant_table("channels", label("name"))
regions = tenant_table("regions", label("name"))
products = tenant_table("products", label("name"), label("current_category"))
customers = tenant_table("customers", label("alias"))
orders = tenant_table(
    "orders",
    label("customer_id"),
    label("channel_id"),
    label("region_id"),
    label("channel_name_snapshot"),
    label("region_name_snapshot"),
    sa.Column("placed_at", sa.DateTime(timezone=True), nullable=False),
    label("status"),
    cents("item_total_cents"),
    label("currency"),
    constraints=(
        sa.ForeignKeyConstraint(
            ["org_id", "customer_id"], ["retail.customers.org_id", "retail.customers.id"]
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "channel_id"], ["retail.channels.org_id", "retail.channels.id"]
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "region_id"], ["retail.regions.org_id", "retail.regions.id"]
        ),
        sa.CheckConstraint(
            "status IN ('paid','pending_payment','cancelled','partially_paid') AND currency='CNY'",
            name="ck_order_state",
        ),
    ),
)
order_items = tenant_table(
    "order_items",
    label("order_id"),
    label("product_id"),
    label("product_name_snapshot"),
    label("category_snapshot"),
    sa.Column("quantity", sa.Integer, sa.CheckConstraint("quantity > 0"), nullable=False),
    cents("unit_price_cents"),
    cents("discount_cents", False),
    cents("payable_cents"),
    constraints=(
        sa.ForeignKeyConstraint(
            ["org_id", "order_id"], ["retail.orders.org_id", "retail.orders.id"]
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "product_id"], ["retail.products.org_id", "retail.products.id"]
        ),
        sa.UniqueConstraint("org_id", "id", "order_id", name="uq_item_order"),
        sa.CheckConstraint(
            "payable_cents=quantity::bigint*unit_price_cents-discount_cents", name="ck_item_amount"
        ),
    ),
)
payments = tenant_table(
    "payments",
    label("order_id"),
    label("status"),
    cents("amount_cents"),
    sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("succeeded_at", sa.DateTime(timezone=True)),
    constraints=(
        sa.ForeignKeyConstraint(
            ["org_id", "order_id"], ["retail.orders.org_id", "retail.orders.id"]
        ),
        sa.UniqueConstraint("org_id", "id", "order_id", name="uq_payment_order"),
        sa.CheckConstraint(
            "status IN ('succeeded','failed','pending') "
            "AND ((status='succeeded')=(succeeded_at IS NOT NULL)) "
            "AND (succeeded_at IS NULL OR succeeded_at >= attempted_at)",
            name="ck_payment_state_time",
        ),
    ),
)
payment_allocations = tenant_table(
    "payment_allocations",
    label("order_id"),
    label("payment_id"),
    label("order_item_id"),
    cents("amount_cents"),
    constraints=(
        sa.ForeignKeyConstraint(
            ["org_id", "payment_id", "order_id"],
            ["retail.payments.org_id", "retail.payments.id", "retail.payments.order_id"],
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "order_item_id", "order_id"],
            ["retail.order_items.org_id", "retail.order_items.id", "retail.order_items.order_id"],
        ),
        sa.UniqueConstraint("org_id", "payment_id", "order_item_id", name="uq_allocation_pair"),
    ),
)
refunds = tenant_table(
    "refunds",
    label("order_id"),
    label("payment_id"),
    label("order_item_id"),
    label("status"),
    cents("amount_cents"),
    sa.Column("attempted_at", sa.DateTime(timezone=True), nullable=False),
    sa.Column("succeeded_at", sa.DateTime(timezone=True)),
    label("reason"),
    constraints=(
        sa.ForeignKeyConstraint(
            ["org_id", "payment_id", "order_id"],
            ["retail.payments.org_id", "retail.payments.id", "retail.payments.order_id"],
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "order_item_id", "order_id"],
            ["retail.order_items.org_id", "retail.order_items.id", "retail.order_items.order_id"],
        ),
        sa.ForeignKeyConstraint(
            ["org_id", "payment_id", "order_item_id"],
            [
                "retail.payment_allocations.org_id",
                "retail.payment_allocations.payment_id",
                "retail.payment_allocations.order_item_id",
            ],
        ),
        sa.CheckConstraint(
            "status IN ('succeeded','failed','pending') "
            "AND ((status='succeeded')=(succeeded_at IS NOT NULL)) "
            "AND (succeeded_at IS NULL OR succeeded_at >= attempted_at)",
            name="ck_refund_state_time",
        ),
        sa.CheckConstraint("reason IN ('return','price_adjustment')", name="ck_refund_reason"),
    ),
)
for table in (order_items, payments, payment_allocations, refunds):
    sa.Index(f"ix_{table.name}_order", table.c.org_id, table.c.order_id)
pending_checks = sa.Table(
    "_pending_checks",
    metadata,
    sa.Column("transaction_id", sa.BigInteger, primary_key=True),
    sa.Column("org_id", sa.String(100), primary_key=True),
    sa.Column("order_id", sa.String(100), primary_key=True),
    schema="retail",
)
import_batches = sa.Table(
    "import_batches",
    metadata,
    sa.Column("dataset_id", sa.String(100), primary_key=True),
    sa.Column("manifest_sha256", sa.String(64), nullable=False),
    sa.Column("row_counts", JSONB, nullable=False),
    sa.Column(
        "imported_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    schema="platform",
)
runtime_events = sa.Table(
    "runtime_events",
    metadata,
    sa.Column(
        "id", UUID(as_uuid=True), primary_key=True, server_default=sa.text("gen_random_uuid()")
    ),
    sa.Column("kind", sa.String(64), nullable=False),
    sa.Column("details", JSONB, nullable=False, server_default=sa.text("'{}'::jsonb")),
    sa.Column(
        "created_at",
        sa.DateTime(timezone=True),
        nullable=False,
        server_default=sa.text("CURRENT_TIMESTAMP"),
    ),
    schema="platform",
)

RETAIL_TABLES = {
    table.name: table
    for table in (
        organizations,
        channels,
        regions,
        products,
        customers,
        orders,
        order_items,
        payments,
        payment_allocations,
        refunds,
    )
}

for table in RETAIL_TABLES.values():
    for column in table.columns:
        if isinstance(column.type, sa.String):
            table.append_constraint(
                sa.CheckConstraint(
                    sa.func.length(column) > 0, name=f"ck_{table.name}_{column.name}_nonempty"
                )
            )
            if column.name == "id" or column.name.endswith("_id"):
                table.append_constraint(
                    sa.CheckConstraint(
                        column.op("~")("^[a-z0-9_-]+$"),
                        name=f"ck_{table.name}_{column.name}_identifier",
                    )
                )
