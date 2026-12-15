"""Deterministic reference fixtures plus a separately scoped synthetic organization."""

from datetime import UTC, datetime, timedelta
from random import Random
from zoneinfo import ZoneInfo

from datapilot.datasets.models import Dataset

SCHEMA_VERSION = "retail-v1"
GENERATOR_VERSION = "1"
REFERENCE_ORG = "org_reference"
BACKGROUND_ORG = "org_background"
BUSINESS_ZONE = ZoneInfo("Asia/Shanghai")


def local_time(value: str) -> datetime:
    return datetime.fromisoformat(value).replace(tzinfo=BUSINESS_ZONE).astimezone(UTC)


class Builder:
    def __init__(self, dataset: Dataset, org_id: str) -> None:
        self.dataset = dataset
        self.org_id = org_id

    def add(self, table: str, **values):
        return self.dataset.add(table, org_id=self.org_id, **values)

    def order(
        self,
        identifier: str,
        when: datetime,
        lines: list[tuple[str, str, int, int, int]],
        channel: str = "online",
        region: str = "east",
        status: str = "paid",
        customer: str = "customer-001",
    ) -> list:
        items = []
        for number, (product, category, quantity, unit_price, discount) in enumerate(lines, 1):
            items.append(
                self.add(
                    "order_items",
                    id=f"{identifier}-item-{number}",
                    order_id=identifier,
                    product_id=product,
                    product_name_snapshot=f"模拟商品{product[-1]}",
                    category_snapshot=category,
                    quantity=quantity,
                    unit_price_cents=unit_price,
                    discount_cents=discount,
                    payable_cents=quantity * unit_price - discount,
                )
            )
        self.add(
            "orders",
            id=identifier,
            customer_id=customer,
            channel_id=channel,
            region_id=region,
            channel_name_snapshot={"online": "线上商城", "store": "门店", "mall": "平台店铺"}[
                channel
            ],
            region_name_snapshot={"east": "华东", "north": "华北", "west": "西部"}[region],
            placed_at=when,
            status=status,
            item_total_cents=sum(item.payable_cents for item in items),
        )
        return items

    def payment(
        self,
        identifier: str,
        order_id: str,
        when: datetime,
        allocations: list[tuple[str, int]],
        status: str = "succeeded",
        requested_cents: int | None = None,
    ) -> None:
        self.add(
            "payments",
            id=identifier,
            order_id=order_id,
            status=status,
            amount_cents=requested_cents or sum(amount for _, amount in allocations),
            attempted_at=when,
            succeeded_at=when if status == "succeeded" else None,
        )
        if status == "succeeded":
            for number, (item_id, amount) in enumerate(allocations, 1):
                self.add(
                    "payment_allocations",
                    id=f"{identifier}-allocation-{number}",
                    payment_id=identifier,
                    order_item_id=item_id,
                    amount_cents=amount,
                )

    def refund(
        self,
        identifier: str,
        order_id: str,
        payment_id: str,
        item_id: str,
        cents: int,
        when: datetime,
        status: str = "succeeded",
    ) -> None:
        self.add(
            "refunds",
            id=identifier,
            order_id=order_id,
            payment_id=payment_id,
            order_item_id=item_id,
            amount_cents=cents,
            status=status,
            attempted_at=when,
            succeeded_at=when if status == "succeeded" else None,
        )


def add_dimensions(dataset: Dataset) -> None:
    for org_id, name in ((REFERENCE_ORG, "手算核对零售企业"), (BACKGROUND_ORG, "规模样本零售企业")):
        dataset.add("organizations", org_id=org_id, name=name)
        builder = Builder(dataset, org_id)
        for identifier, label in (("online", "线上商城"), ("store", "门店"), ("mall", "平台店铺")):
            builder.add("channels", id=identifier, name=label)
        for identifier, label in (("east", "华东"), ("north", "华北"), ("west", "西部")):
            builder.add("regions", id=identifier, name=label)
        for number, category in enumerate(("家居", "家居", "美妆", "食品"), 1):
            builder.add(
                "products",
                id=f"product-{number}",
                name=f"模拟商品{number}",
                current_category=category,
            )
        for number in range(1, 101):
            builder.add("customers", id=f"customer-{number:03}", alias=f"模拟客户{number:03}")


def add_reference_fixtures(dataset: Dataset) -> None:
    b = Builder(dataset, REFERENCE_ORG)
    items = b.order(
        "ref-a",
        local_time("2026-08-31T10:00:00"),
        [
            ("product-1", "数码", 1, 10000, 0),
            ("product-2", "家居", 1, 20000, 0),
        ],
    )
    b.payment("ref-a-failed", "ref-a", local_time("2026-08-31T10:05:00"), [], "failed", 30000)
    b.payment(
        "ref-a-pay-1",
        "ref-a",
        local_time("2026-08-31T11:00:00"),
        [
            (items[0].id, 4000),
            (items[1].id, 8000),
        ],
    )
    b.payment(
        "ref-a-pay-2",
        "ref-a",
        local_time("2026-09-01T00:00:00"),
        [
            (items[0].id, 6000),
            (items[1].id, 12000),
        ],
    )
    b.refund(
        "ref-a-refund-1",
        "ref-a",
        "ref-a-pay-1",
        items[0].id,
        1000,
        local_time("2026-09-10T10:00:00"),
    )
    b.refund(
        "ref-a-refund-2",
        "ref-a",
        "ref-a-pay-2",
        items[1].id,
        2000,
        local_time("2026-09-15T10:00:00"),
    )
    b.refund(
        "ref-a-refund-failed",
        "ref-a",
        "ref-a-pay-2",
        items[1].id,
        1000,
        local_time("2026-09-19T10:00:00"),
        "failed",
    )
    b.refund(
        "ref-a-refund-pending",
        "ref-a",
        "ref-a-pay-2",
        items[1].id,
        1000,
        local_time("2026-09-20T10:00:00"),
        "pending",
    )

    specs = [
        ("ref-b", "2026-08-15T12:00:00", "online", "east", "product-1", "数码", 2, 10000, 0),
        ("ref-c", "2026-09-15T12:00:00", "online", "east", "product-1", "数码", 1, 10000, 0),
        ("ref-d", "2026-08-20T12:00:00", "store", "east", "product-2", "家居", 1, 15000, 0),
        ("ref-e", "2026-09-10T12:00:00", "mall", "north", "product-3", "美妆", 1, 10000, 2000),
        ("ref-h", "2026-09-30T23:59:59", "store", "east", "product-1", "数码", 1, 7000, 0),
        ("ref-i", "2026-10-01T00:00:00", "store", "east", "product-2", "家居", 1, 9000, 0),
    ]
    for identifier, when, channel, region, product, category, quantity, price, discount in specs:
        stamp = local_time(when)
        item = b.order(
            identifier, stamp, [(product, category, quantity, price, discount)], channel, region
        )[0]
        b.payment(f"{identifier}-pay", identifier, stamp, [(item.id, item.payable_cents)])
        if identifier == "ref-d":
            b.refund(
                "ref-d-refund",
                identifier,
                f"{identifier}-pay",
                item.id,
                15000,
                local_time("2026-09-05T12:00:00"),
            )
    item = b.order(
        "ref-f",
        local_time("2026-08-10T12:00:00"),
        [("product-1", "数码", 1, 5000, 0)],
        status="cancelled",
    )[0]
    b.payment(
        "ref-f-failed", "ref-f", local_time("2026-08-10T12:01:00"), [], "failed", item.payable_cents
    )
    item = b.order(
        "ref-g",
        local_time("2026-09-12T12:00:00"),
        [("product-2", "家居", 1, 6000, 0)],
        status="pending_payment",
    )[0]
    b.payment(
        "ref-g-pending",
        "ref-g",
        local_time("2026-09-12T12:01:00"),
        [],
        "pending",
        item.payable_cents,
    )


def generate_dataset(seed: int = 20261023, background_orders: int = 1000) -> Dataset:
    if type(seed) is not int or seed < 0:
        raise ValueError("seed must be a non-negative integer")
    if type(background_orders) is not int or not 0 <= background_orders <= 100000:
        raise ValueError("background_orders must be between 0 and 100000")
    dataset = Dataset()
    add_dimensions(dataset)
    add_reference_fixtures(dataset)
    rng = Random(seed)
    b = Builder(dataset, BACKGROUND_ORG)
    for number in range(1, background_orders + 1):
        identifier = f"order-{number:07}"
        when = local_time("2026-08-01T00:00:00") + timedelta(
            days=rng.randrange(61), hours=rng.randrange(23), minutes=rng.randrange(60)
        )
        status = rng.choices(
            ["paid", "cancelled", "pending_payment", "partially_paid"], [82, 8, 5, 5]
        )[0]
        lines = []
        for _ in range(rng.randint(1, 4)):
            product = rng.randint(1, 4)
            category = ("数码", "家居", "美妆", "食品")[product - 1]
            quantity, price = rng.randint(1, 3), rng.randint(100, 50000)
            discount = rng.randint(0, min(price // 4, 2000))
            lines.append((f"product-{product}", category, quantity, price, discount))
        items = b.order(
            identifier,
            when,
            lines,
            rng.choice(["online", "store", "mall"]),
            rng.choice(["east", "north", "west"]),
            status,
            f"customer-{rng.randint(1, 100):03}",
        )
        total = sum(item.payable_cents for item in items)
        if number % 5 == 0 or status != "paid":
            b.payment(
                f"{identifier}-attempt",
                identifier,
                when,
                [],
                "failed" if status != "pending_payment" else "pending",
                total,
            )
        if status in ("cancelled", "pending_payment"):
            continue
        portions = [(item.id, item.payable_cents // 2) for item in items]
        parts = [portions]
        if status == "paid":
            parts.append(
                [
                    (item.id, item.payable_cents - first[1])
                    for item, first in zip(items, portions, strict=True)
                ]
            )
        for index, allocations in enumerate(parts, 1):
            payment_id = f"{identifier}-pay-{index}"
            stamp = when + timedelta(minutes=index * 5)
            b.payment(payment_id, identifier, stamp, allocations)
            if number % 7 == 0:
                item_id, allocated = allocations[0]
                b.refund(
                    f"{payment_id}-refund",
                    identifier,
                    payment_id,
                    item_id,
                    max(1, allocated // 3),
                    stamp + timedelta(days=rng.randint(1, 35)),
                )
    return dataset
