import json
from datetime import datetime
from pathlib import Path

import pytest
from pydantic import ValidationError

from datapilot.datasets.bundle import load_bundle, publish_bundle
from datapilot.datasets.generate import BACKGROUND_ORG, REFERENCE_ORG, generate_dataset, local_time
from datapilot.datasets.models import OrderItem, Payment
from datapilot.datasets.reference import Period, build_events, reference_report, selected, summarize
from datapilot.datasets.validate import DatasetInvariantError, validate_dataset


def replace_row(dataset, table, identifier, **changes):
    for index, row in enumerate(dataset.tables[table]):
        if row.org_id == REFERENCE_ORG and row.id == identifier:
            dataset.tables[table][index] = row.model_copy(update=changes)
            return
    raise AssertionError("Test fixture not found")


def test_handwritten_financial_totals_and_non_additive_order_count():
    report = reference_report(generate_dataset(background_orders=0))
    august, september = report["cases"]["aug_total"], report["cases"]["sep_total"]
    assert (august["paid_cents"], august["refund_cents"], august["net_cents"]) == (47000, 0, 47000)
    assert (september["paid_cents"], september["refund_cents"], september["net_cents"]) == (
        43000,
        18000,
        25000,
    )
    assert september["paid_aov_cny"] == "107.50"
    assert august["paid_order_count"] + september["paid_order_count"] == 7
    assert report["cases"]["two_month_distinct_orders"]["paid_order_count"] == 6
    assert report["cases"]["refund_only"]["net_cents"] == -15000


def test_dimension_contributions_reconcile_and_can_be_negative_or_above_one():
    report = reference_report(generate_dataset(background_orders=0))
    channels = report["september_by_channel"]
    assert {key: value["net_cents"] for key, value in channels.items()} == {
        "online": 25000,
        "store": -8000,
        "mall": 8000,
    }
    contributions = report["channel_contributions"]
    assert {key: value["delta_cents"] for key, value in contributions.items()} == {
        "online": -7000,
        "store": -23000,
        "mall": 8000,
    }
    assert sum(row["delta_cents"] for row in contributions.values()) == -22000
    assert contributions["store"]["contribution_rate"] == "1.045455"
    assert contributions["mall"]["contribution_rate"] == "-0.363636"
    assert contributions["mall"]["change_rate"] is None
    assert contributions["mall"]["change_rate_unavailable_reason"] == "non_positive_baseline"


def test_historical_category_and_no_payment_refund_join_fanout():
    dataset = generate_dataset(background_orders=0)
    report = reference_report(dataset)
    assert dataset.index("products")[(REFERENCE_ORG, "product-1")].current_category == "家居"
    assert report["september_by_category"]["数码"]["net_cents"] == 22000
    assert report["september_by_category"]["家居"]["net_cents"] == -5000
    items = [row for row in dataset.tables["order_items"] if row.order_id == "ref-a"]
    payments = [
        row
        for row in dataset.tables["payments"]
        if row.order_id == "ref-a" and row.status == "succeeded"
    ]
    refunds = [
        row
        for row in dataset.tables["refunds"]
        if row.order_id == "ref-a" and row.status == "succeeded"
    ]
    naive_total = sum(payment.amount_cents for payment in payments for _ in items for _ in refunds)
    assert naive_total == 120000  # Eight joined rows; each payment repeated four times.
    assert report["cases"]["fanout_order"]["paid_cents"] == 30000


def test_timezone_half_open_boundaries_and_empty_period():
    dataset = generate_dataset(background_orders=0)
    period = Period(local_time("2026-09-01"), local_time("2026-10-01"))
    events = selected(build_events(dataset), period, REFERENCE_ORG)
    assert period.start.isoformat() == "2026-08-31T16:00:00+00:00"
    assert "ref-h" in {event.order_id for event in events}
    assert "ref-i" not in {event.order_id for event in events}
    report = reference_report(dataset)
    assert report["cases"]["empty_july"]["paid_order_count"] == 0
    assert report["cases"]["empty_july"]["paid_aov_cny"] is None
    with pytest.raises(ValueError):
        Period(datetime(2026, 9, 1), datetime(2026, 10, 1))


def test_seeded_background_does_not_change_reference_answers_or_global_random_state():
    import random

    random.seed(42)
    before = random.getstate()
    first, second = (
        generate_dataset(seed=1, background_orders=20),
        generate_dataset(seed=2, background_orders=20),
    )
    assert random.getstate() == before
    assert reference_report(first) == reference_report(second)
    assert first.tables["orders"] != second.tables["orders"]
    assert (REFERENCE_ORG, "customer-001") in first.index("customers")
    assert (BACKGROUND_ORG, "customer-001") in first.index("customers")
    period = Period(local_time("2026-08-01"), local_time("2026-10-01"))
    assert summarize(selected(build_events(first), period, REFERENCE_ORG))["net_cents"] == 72000


@pytest.mark.parametrize(
    "mutation",
    ["duplicate", "cross_org", "allocation", "refund", "cancelled", "line_math", "payment_time"],
)
def test_corrupted_business_facts_are_rejected(mutation):
    dataset = generate_dataset(background_orders=0)
    if mutation == "duplicate":
        dataset.tables["payments"].append(dataset.tables["payments"][0])
    elif mutation == "cross_org":
        replace_row(dataset, "order_items", "ref-a-item-1", org_id=BACKGROUND_ORG)
    elif mutation == "allocation":
        replace_row(dataset, "payment_allocations", "ref-a-pay-1-allocation-1", amount_cents=4001)
    elif mutation == "refund":
        replace_row(dataset, "refunds", "ref-a-refund-1", amount_cents=4001)
    elif mutation == "cancelled":
        replace_row(dataset, "orders", "ref-b", status="cancelled")
    elif mutation == "line_math":
        replace_row(dataset, "order_items", "ref-a-item-1", payable_cents=10001)
    else:
        replace_row(dataset, "payments", "ref-a-pay-1", succeeded_at=local_time("2026-08-01"))
    with pytest.raises((DatasetInvariantError, ValidationError)):
        validate_dataset(dataset)


@pytest.mark.parametrize("value", [1.5, True, "100"])
def test_money_is_strict_integer_minor_units(value):
    item = generate_dataset(background_orders=0).tables["order_items"][0].model_dump(mode="json")
    item["unit_price_cents"] = value
    with pytest.raises(ValidationError):
        OrderItem.model_validate_json(json.dumps(item))


def test_naive_timestamp_and_false_success_are_rejected():
    payment = generate_dataset(background_orders=0).index("payments")[(REFERENCE_ORG, "ref-b-pay")]
    values = payment.model_dump(mode="json")
    values["attempted_at"] = "2026-08-15T12:00:00"
    with pytest.raises(ValidationError):
        Payment.model_validate_json(json.dumps(values))
    with pytest.raises(ValidationError):
        Payment(**(payment.model_dump() | {"status": "failed"}))


def test_export_reproducibility_reload_and_identical_reuse(tmp_path: Path):
    left, left_manifest = publish_bundle(tmp_path / "left", seed=123, background_orders=25)
    right, right_manifest = publish_bundle(tmp_path / "right", seed=123, background_orders=25)
    assert left_manifest == right_manifest
    assert {path.name: path.read_bytes() for path in left.iterdir()} == {
        path.name: path.read_bytes() for path in right.iterdir()
    }
    reloaded, manifest = load_bundle(left)
    assert len(reloaded.tables["orders"]) == 34
    assert manifest.simulated_data is True
    assert len(manifest.files) == 13
    reused, reused_manifest = publish_bundle(tmp_path / "left", seed=123, background_orders=25)
    assert reused == left and reused_manifest == left_manifest


def test_tampered_bundle_is_rejected_without_overwrite(tmp_path: Path):
    directory, _ = publish_bundle(tmp_path, background_orders=0)
    path = directory / "orders.jsonl"
    path.write_bytes(path.read_bytes() + b"\n")
    tampered = path.read_bytes()
    with pytest.raises(ValueError, match="integrity"):
        load_bundle(directory)
    with pytest.raises(ValueError):
        publish_bundle(tmp_path, background_orders=0)
    assert path.read_bytes() == tampered


def test_manifest_cannot_add_an_external_file(tmp_path: Path):
    directory, _ = publish_bundle(tmp_path, background_orders=0)
    path = directory / "manifest.json"
    manifest = json.loads(path.read_bytes())
    manifest["files"]["../external"] = manifest["files"]["orders.jsonl"]
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="file list"):
        load_bundle(directory)


@pytest.mark.parametrize("orders", [-1, 100001, True])
def test_invalid_generation_sizes_fail_before_writing(tmp_path: Path, orders):
    target = tmp_path / "not-created"
    with pytest.raises(ValueError):
        publish_bundle(target, background_orders=orders)
    assert not target.exists()
