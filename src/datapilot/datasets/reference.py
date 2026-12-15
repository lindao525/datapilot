"""Exact reference calculations over validated facts, not LLM-generated answers."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from decimal import ROUND_HALF_UP, Decimal

from datapilot.datasets.generate import REFERENCE_ORG, local_time
from datapilot.datasets.models import Dataset
from datapilot.datasets.validate import validate_dataset


@dataclass(frozen=True)
class Period:
    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        if self.start.tzinfo is None or self.end.tzinfo is None or self.start >= self.end:
            raise ValueError("period requires aware datetimes and start < end")

    def contains(self, stamp: datetime) -> bool:
        return self.start <= stamp < self.end


@dataclass(frozen=True)
class Event:
    org_id: str
    order_id: str
    channel_id: str
    region_id: str
    category: str
    occurred_at: datetime
    kind: str
    cents: int


def build_events(dataset: Dataset) -> list[Event]:
    orders, items, payments = (
        dataset.index(name) for name in ("orders", "order_items", "payments")
    )
    events = []
    for table, kind in (("payment_allocations", "payment"), ("refunds", "refund")):
        for row in dataset.tables[table]:
            if kind == "refund" and row.status != "succeeded":
                continue
            item = items[(row.org_id, row.order_item_id)]
            payment = payments[(row.org_id, row.payment_id)]
            order = orders[(row.org_id, item.order_id)]
            stamp = payment.succeeded_at if kind == "payment" else row.succeeded_at
            events.append(
                Event(
                    row.org_id,
                    order.id,
                    order.channel_id,
                    order.region_id,
                    item.category_snapshot,
                    stamp,
                    kind,
                    row.amount_cents,
                )
            )
    return events


def selected(events: list[Event], period: Period, org_id: str, **filters) -> list[Event]:
    allowed = {"channel_id", "region_id", "category", "order_id"}
    if set(filters) - allowed:
        raise ValueError("unsupported reference filter")
    return [
        event
        for event in events
        if event.org_id == org_id
        and period.contains(event.occurred_at)
        and all(getattr(event, field) == value for field, value in filters.items())
    ]


def money(cents: int) -> str:
    return f"{Decimal(cents) / 100:.2f}"


def summarize(events: list[Event]) -> dict:
    paid = sum(event.cents for event in events if event.kind == "payment")
    refunded = sum(event.cents for event in events if event.kind == "refund")
    orders = {(event.org_id, event.order_id) for event in events if event.kind == "payment"}
    average = (
        (Decimal(paid) / 100 / len(orders)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        if orders
        else None
    )
    return {
        "paid_cents": paid,
        "refund_cents": refunded,
        "net_cents": paid - refunded,
        "paid_order_count": len(orders),
        "paid_cny": money(paid),
        "refund_cny": money(refunded),
        "net_cny": money(paid - refunded),
        "paid_aov_cny": str(average) if average is not None else None,
    }


def grouped(events: list[Event], dimension: str) -> dict:
    if dimension not in ("channel_id", "region_id", "category"):
        raise ValueError("unsupported reference dimension")
    groups = defaultdict(list)
    for event in events:
        groups[getattr(event, dimension)].append(event)
    return {key: summarize(groups[key]) for key in sorted(groups)}


def ratio(numerator: int, denominator: int) -> str | None:
    if denominator == 0:
        return None
    return str(
        (Decimal(numerator) / denominator).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    )


def compare(previous: dict, current: dict) -> dict:
    delta = current["net_cents"] - previous["net_cents"]
    base = previous["net_cents"]
    return {
        "previous_net_cents": base,
        "current_net_cents": current["net_cents"],
        "delta_cents": delta,
        "change_rate": ratio(delta, base) if base > 0 else None,
        "change_rate_unavailable_reason": "non_positive_baseline" if base <= 0 else None,
    }


# These constants are handwritten business answers, not computed from generated totals.
GOLDEN_CASES = [
    {
        "id": "aug_total",
        "start": "2026-08-01",
        "end": "2026-09-01",
        "filters": {},
        "expected": {
            "paid_cents": 47000,
            "refund_cents": 0,
            "net_cents": 47000,
            "paid_order_count": 3,
            "paid_aov_cny": "156.67",
        },
    },
    {
        "id": "sep_total",
        "start": "2026-09-01",
        "end": "2026-10-01",
        "filters": {},
        "expected": {
            "paid_cents": 43000,
            "refund_cents": 18000,
            "net_cents": 25000,
            "paid_order_count": 4,
            "paid_aov_cny": "107.50",
        },
    },
    {
        "id": "sep_east",
        "start": "2026-09-01",
        "end": "2026-10-01",
        "filters": {"region_id": "east"},
        "expected": {
            "paid_cents": 35000,
            "refund_cents": 18000,
            "net_cents": 17000,
            "paid_order_count": 3,
        },
    },
    {
        "id": "aug_mall_zero",
        "start": "2026-08-01",
        "end": "2026-09-01",
        "filters": {"channel_id": "mall"},
        "expected": {
            "paid_cents": 0,
            "refund_cents": 0,
            "net_cents": 0,
            "paid_order_count": 0,
            "paid_aov_cny": None,
        },
    },
    {
        "id": "sep_mall",
        "start": "2026-09-01",
        "end": "2026-10-01",
        "filters": {"channel_id": "mall"},
        "expected": {
            "paid_cents": 8000,
            "refund_cents": 0,
            "net_cents": 8000,
            "paid_order_count": 1,
        },
    },
    {
        "id": "empty_july",
        "start": "2026-07-01",
        "end": "2026-08-01",
        "filters": {},
        "expected": {
            "paid_cents": 0,
            "refund_cents": 0,
            "net_cents": 0,
            "paid_order_count": 0,
            "paid_aov_cny": None,
        },
    },
    {
        "id": "refund_only",
        "start": "2026-09-01",
        "end": "2026-10-01",
        "filters": {"order_id": "ref-d"},
        "expected": {
            "paid_cents": 0,
            "refund_cents": 15000,
            "net_cents": -15000,
            "paid_order_count": 0,
        },
    },
    {
        "id": "fanout_order",
        "start": "2026-08-01",
        "end": "2026-10-01",
        "filters": {"order_id": "ref-a"},
        "expected": {
            "paid_cents": 30000,
            "refund_cents": 3000,
            "net_cents": 27000,
            "paid_order_count": 1,
        },
    },
    {
        "id": "oct_boundary",
        "start": "2026-10-01",
        "end": "2026-10-02",
        "filters": {},
        "expected": {
            "paid_cents": 9000,
            "refund_cents": 0,
            "net_cents": 9000,
            "paid_order_count": 1,
        },
    },
    {
        "id": "two_month_distinct_orders",
        "start": "2026-08-01",
        "end": "2026-10-01",
        "filters": {},
        "expected": {
            "paid_cents": 90000,
            "refund_cents": 18000,
            "net_cents": 72000,
            "paid_order_count": 6,
        },
    },
]


def reference_report(dataset: Dataset) -> dict:
    validate_dataset(dataset)
    events = build_events(dataset)
    cases = {}
    for case in GOLDEN_CASES:
        period = Period(local_time(case["start"]), local_time(case["end"]))
        actual = summarize(selected(events, period, REFERENCE_ORG, **case["filters"]))
        for field, value in case["expected"].items():
            if actual[field] != value:
                raise ValueError(f"handwritten reference mismatch: {case['id']}/{field}")
        cases[case["id"]] = actual
    august = selected(
        events, Period(local_time("2026-08-01"), local_time("2026-09-01")), REFERENCE_ORG
    )
    september = selected(
        events, Period(local_time("2026-09-01"), local_time("2026-10-01")), REFERENCE_ORG
    )
    previous, current = grouped(august, "channel_id"), grouped(september, "channel_id")
    total_delta = cases["sep_total"]["net_cents"] - cases["aug_total"]["net_cents"]
    contributions = {}
    for channel in sorted(set(previous) | set(current)):
        comparison = compare(
            previous.get(channel, summarize([])), current.get(channel, summarize([]))
        )
        contributions[channel] = comparison | {
            "contribution_rate": ratio(comparison["delta_cents"], total_delta)
        }
    return {
        "scope": "handwritten_reference_organization_only",
        "org_id": REFERENCE_ORG,
        "business_timezone": "Asia/Shanghai",
        "currency": "CNY",
        "cases": cases,
        "september_by_channel": current,
        "september_by_category": grouped(september, "category"),
        "september_vs_august": compare(cases["aug_total"], cases["sep_total"]),
        "channel_contributions": contributions,
        "assumptions": [
            "payment/refund success timestamps",
            "half-open periods",
            "integer minor units",
            "historical item category snapshots",
            "paid order count is distinct within each selected scope",
        ],
        "postgresql_query_verified": False,
    }
