"""Row-level contracts. Cross-row business invariants live in validate.py."""

from dataclasses import dataclass, field
from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

Identifier = Annotated[str, Field(min_length=1, max_length=100, pattern=r"^[a-z0-9_-]+$")]
Label = Annotated[str, Field(min_length=1, max_length=100)]
Money = Annotated[int, Field(ge=0)]
PositiveMoney = Annotated[int, Field(gt=0)]


class Row(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)


class Organization(Row):
    org_id: Identifier
    name: Label
    is_simulated: Literal[True] = True
    currency: Literal["CNY"] = "CNY"
    business_timezone: Literal["Asia/Shanghai"] = "Asia/Shanghai"


class TenantRow(Row):
    org_id: Identifier
    id: Identifier


class Channel(TenantRow):
    name: Label


class Region(TenantRow):
    name: Label


class Product(TenantRow):
    name: Label
    current_category: Label


class Customer(TenantRow):
    alias: Label


class Order(TenantRow):
    customer_id: Identifier
    channel_id: Identifier
    region_id: Identifier
    channel_name_snapshot: Label
    region_name_snapshot: Label
    placed_at: AwareDatetime
    status: Literal["paid", "pending_payment", "cancelled", "partially_paid"]
    item_total_cents: PositiveMoney
    currency: Literal["CNY"] = "CNY"


class OrderItem(TenantRow):
    order_id: Identifier
    product_id: Identifier
    product_name_snapshot: Label
    category_snapshot: Label
    quantity: Annotated[int, Field(gt=0)]
    unit_price_cents: PositiveMoney
    discount_cents: Money
    payable_cents: PositiveMoney

    @model_validator(mode="after")
    def check_line_amount(self) -> "OrderItem":
        if self.quantity * self.unit_price_cents - self.discount_cents != self.payable_cents:
            raise ValueError("item payable must equal quantity * unit price - discount")
        return self


class Payment(TenantRow):
    order_id: Identifier
    status: Literal["succeeded", "failed", "pending"]
    amount_cents: PositiveMoney
    attempted_at: AwareDatetime
    succeeded_at: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_success_time(self) -> "Payment":
        if (self.status == "succeeded") != (self.succeeded_at is not None):
            raise ValueError("only a successful payment must have succeeded_at")
        if self.succeeded_at is not None and self.succeeded_at < self.attempted_at:
            raise ValueError("payment success precedes attempt")
        return self


class PaymentAllocation(TenantRow):
    payment_id: Identifier
    order_item_id: Identifier
    amount_cents: PositiveMoney


class Refund(TenantRow):
    order_id: Identifier
    payment_id: Identifier
    order_item_id: Identifier
    status: Literal["succeeded", "failed", "pending"]
    amount_cents: PositiveMoney
    attempted_at: AwareDatetime
    succeeded_at: AwareDatetime | None = None
    reason: Literal["return", "price_adjustment"] = "return"

    @model_validator(mode="after")
    def check_success_time(self) -> "Refund":
        if (self.status == "succeeded") != (self.succeeded_at is not None):
            raise ValueError("only a successful refund must have succeeded_at")
        if self.succeeded_at is not None and self.succeeded_at < self.attempted_at:
            raise ValueError("refund success precedes attempt")
        return self


TABLE_MODELS: dict[str, type[Row]] = {
    "organizations": Organization,
    "channels": Channel,
    "regions": Region,
    "products": Product,
    "customers": Customer,
    "orders": Order,
    "order_items": OrderItem,
    "payments": Payment,
    "payment_allocations": PaymentAllocation,
    "refunds": Refund,
}


@dataclass
class Dataset:
    tables: dict[str, list] = field(default_factory=lambda: {name: [] for name in TABLE_MODELS})

    def add(self, table: str, **values) -> Row:
        row = TABLE_MODELS[table](**values)
        self.tables[table].append(row)
        return row

    def index(self, table: str) -> dict[tuple[str, str], Row]:
        return {(row.org_id, row.id): row for row in self.tables[table]}
