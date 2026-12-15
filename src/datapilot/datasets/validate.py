"""Cross-table invariants, scoped by organization; independent of generation."""

from collections import defaultdict

from datapilot.datasets.models import TABLE_MODELS, Dataset


class DatasetInvariantError(ValueError):
    pass


def require(condition: bool, message: str) -> None:
    if not condition:
        raise DatasetInvariantError(message)


def validate_dataset(dataset: Dataset) -> dict[str, int]:
    require(set(dataset.tables) == set(TABLE_MODELS), "unexpected or missing tables")
    for table, model in TABLE_MODELS.items():
        for row in dataset.tables[table]:
            # Revalidate copied/mutated model objects as well as fresh rows.
            model.model_validate_json(row.model_dump_json())
    organizations = {row.org_id for row in dataset.tables["organizations"]}
    require(len(organizations) == len(dataset.tables["organizations"]), "duplicate organization")
    indices = {}
    for table in TABLE_MODELS:
        if table == "organizations":
            continue
        indices[table] = dataset.index(table)
        require(len(indices[table]) == len(dataset.tables[table]), f"duplicate key in {table}")
        for row in dataset.tables[table]:
            require(row.org_id in organizations, f"unknown organization in {table}")

    def related(table, org_id, identifier):
        key = (org_id, identifier)
        require(key in indices[table], f"missing or cross-organization reference: {table}")
        return indices[table][key]

    orders = indices["orders"]
    payments = indices["payments"]
    item_totals = defaultdict(int)
    for item in dataset.tables["order_items"]:
        related("orders", item.org_id, item.order_id)
        related("products", item.org_id, item.product_id)
        item_totals[(item.org_id, item.order_id)] += item.payable_cents
    for order in dataset.tables["orders"]:
        for table, identifier in (
            ("customers", order.customer_id),
            ("channels", order.channel_id),
            ("regions", order.region_id),
        ):
            related(table, order.org_id, identifier)
        require(
            item_totals[(order.org_id, order.id)] == order.item_total_cents,
            "order/item total mismatch",
        )
    for payment in dataset.tables["payments"]:
        order = related("orders", payment.org_id, payment.order_id)
        require(payment.attempted_at >= order.placed_at, "payment precedes order")

    by_payment, by_item, by_order, allocation_pairs = (
        defaultdict(int),
        defaultdict(int),
        defaultdict(int),
        {},
    )
    for allocation in dataset.tables["payment_allocations"]:
        payment = related("payments", allocation.org_id, allocation.payment_id)
        item = related("order_items", allocation.org_id, allocation.order_item_id)
        require(payment.status == "succeeded", "allocation points to unsuccessful payment")
        require(payment.order_id == item.order_id, "allocation crosses orders")
        pair = (allocation.org_id, allocation.payment_id, allocation.order_item_id)
        require(pair not in allocation_pairs, "duplicate payment/item allocation")
        allocation_pairs[pair] = allocation.amount_cents
        by_payment[(allocation.org_id, payment.id)] += allocation.amount_cents
        by_item[(allocation.org_id, item.id)] += allocation.amount_cents
        by_order[(allocation.org_id, item.order_id)] += allocation.amount_cents
    for key, payment in payments.items():
        expected = payment.amount_cents if payment.status == "succeeded" else 0
        require(by_payment[key] == expected, "payment/allocation total mismatch")
    for key, item in indices["order_items"].items():
        require(by_item[key] <= item.payable_cents, "allocated amount exceeds item payable")
    for key, order in orders.items():
        captured = by_order[key]
        if order.status == "paid":
            require(captured == order.item_total_cents, "paid order not fully captured")
        elif order.status == "partially_paid":
            require(
                0 < captured < order.item_total_cents, "partially paid order has invalid capture"
            )
        else:
            require(captured == 0, "unpaid or cancelled order has captured payment")

    refunded = defaultdict(int)
    for refund in dataset.tables["refunds"]:
        payment = related("payments", refund.org_id, refund.payment_id)
        item = related("order_items", refund.org_id, refund.order_item_id)
        related("orders", refund.org_id, refund.order_id)
        require(payment.order_id == item.order_id == refund.order_id, "refund crosses orders")
        require(payment.status == "succeeded", "refund points to unsuccessful payment")
        require(refund.attempted_at >= payment.succeeded_at, "refund precedes capture")
        pair = (refund.org_id, refund.payment_id, refund.order_item_id)
        require(pair in allocation_pairs, "refund has no corresponding payment allocation")
        if refund.status == "succeeded":
            refunded[pair] += refund.amount_cents
            require(refunded[pair] <= allocation_pairs[pair], "refund exceeds captured allocation")
    return {table: len(rows) for table, rows in dataset.tables.items()}
