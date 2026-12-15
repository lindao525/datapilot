"""Python event oracle. Never executes SQL or production analytical arithmetic."""

from collections import defaultdict
from decimal import ROUND_HALF_UP, Decimal

from datapilot.datasets.generate import generate_dataset, local_time
from datapilot.datasets.reference import build_events, summarize
from datapilot.evaluation.suite import verify_dataset

UNITS = {
    "paid_amount": "CNY_cent",
    "refund_amount": "CNY_cent",
    "net_sales": "CNY_cent",
    "paid_order_count": "orders",
    "paid_aov": "CNY",
    "net_sales_change": "CNY_cent",
    "net_sales_growth": "ratio",
    "net_sales_contribution": "ratio",
}
DIMENSIONS = {"channel": "channel_id", "region": "region_id", "category": "category"}


def ratio(numerator, denominator):
    return format(
        (Decimal(numerator) / Decimal(denominator)).quantize(
            Decimal("0.000001"), rounding=ROUND_HALF_UP
        ),
        ".6f",
    )


def cells(current, baseline, metrics, total_change, *, total):
    now, before = summarize(current), summarize(baseline)
    change = now["net_cents"] - before["net_cents"]
    values = {
        "paid_amount": now["paid_cents"],
        "refund_amount": now["refund_cents"],
        "net_sales": now["net_cents"],
        "paid_order_count": now["paid_order_count"],
        "paid_aov": now["paid_aov_cny"],
        "net_sales_change": change,
        "net_sales_growth": ratio(change, before["net_cents"]) if before["net_cents"] > 0 else None,
        "net_sales_contribution": ratio(change, total_change)
        if not total and total_change
        else None,
    }
    reasons = {
        "paid_aov": "no_paid_orders",
        "net_sales_growth": "non_positive_baseline",
        "net_sales_contribution": "defined_for_groups_only" if total else "zero_total_change",
    }
    return {
        name: {
            "value": values[name],
            "unit": UNITS[name],
            "unavailable_reason": reasons.get(name) if values[name] is None else None,
        }
        for name in metrics
    }


def section_statistics(request, totals, rows):
    selected = set(request.metrics)
    comparison = {
        "available": False,
        "reason": "no_comparison" if not request.comparison else "missing_net_components",
    }
    contribution = {
        "available": False,
        "reason": "no_comparison"
        if not request.comparison
        else "no_grouping"
        if not request.group_by
        else "missing_net_components",
    }
    checks = []
    if {"paid_amount", "paid_order_count", "paid_aov"} <= selected:
        checks.append("aov_uses_independent_distinct_order_total")
    if {"paid_amount", "refund_amount", "net_sales"} <= selected:
        checks.append("paid_minus_refund_equals_net")
    additive = {"paid_amount", "refund_amount", "net_sales", "net_sales_change"}
    if request.group_by:
        checks.extend(
            "group_sum_matches_total:" + name for name in request.metrics if name in additive
        )
    if request.comparison and {"net_sales", "net_sales_change"} <= selected:
        current, change = (totals[name]["value"] for name in ("net_sales", "net_sales_change"))
        base = current - change
        comparison = {
            "available": True,
            "basis": request.comparison.basis,
            "unit": "CNY_cent",
            "current": current,
            "baseline": base,
            "change": change,
            "growth": ratio(change, base) if base > 0 else None,
            "growth_unavailable_reason": None if base > 0 else "non_positive_baseline",
            "direction": "increase" if change > 0 else "decrease" if change < 0 else "unchanged",
            "baseline_method": "current_minus_change_from_one_canonical_query",
        }
        if "net_sales_growth" in selected:
            checks.append("growth_recomputed_with_positive_baseline")
        if request.group_by:
            groups = []
            for row in rows:
                c, d = (row["values"][name]["value"] for name in ("net_sales", "net_sales_change"))
                groups.append(
                    {
                        "dimensions": row["dimensions"],
                        "current": c,
                        "baseline": c - d,
                        "change": d,
                        "contribution": ratio(d, change) if change else None,
                        "relation": "no_change"
                        if d == 0
                        else "balanced_change"
                        if change == 0
                        else "same_direction"
                        if d * change > 0
                        else "offset",
                    }
                )
            groups.sort(key=lambda r: (-abs(r["change"]), tuple(sorted(r["dimensions"].items()))))
            rounded = (
                sum((Decimal(r["contribution"]) for r in groups), Decimal(0)) if change else None
            )
            contribution = {
                "available": True,
                "unit": "CNY_cent",
                "denominator_change": change,
                "ratio_unavailable_reason": None if change else "zero_total_change",
                "groups": groups,
                "group_count": len(groups),
                "all_groups_reconciled": True,
                "rounded_ratio_sum": format(rounded, ".6f") if rounded is not None else None,
                "rounding_residual": format(1 - rounded, ".6f") if rounded is not None else None,
                "rounding_tolerance": str(len(groups) * Decimal("0.0000005")),
                "formula": "group_change / independent_total_change",
            }
            checks.append("group_baselines_and_changes_reconciled")
    return {
        "comparison": comparison,
        "contribution": contribution,
        "checks": sorted(checks),
        "causal_claims_supported": False,
        "hypotheses": [],
    }


def reference_request(events, request, case):
    def select(period):
        if period is None:
            return []
        filters = (*case.mandatory_filters, *request.filters)
        return [
            event
            for event in events
            if event.org_id == case.org_id
            and local_time(period.start.isoformat())
            <= event.occurred_at
            < local_time(period.end.isoformat())
            and all(getattr(event, DIMENSIONS[f.dimension]) in f.values for f in filters)
        ]

    current = select(request.period)
    baseline = select(request.comparison.period if request.comparison else None)
    total_change = summarize(current)["net_cents"] - summarize(baseline)["net_cents"]
    totals = cells(current, baseline, request.metrics, total_change, total=True)
    groups = [defaultdict(list), defaultdict(list)]
    for bag, selected in zip(groups, (current, baseline), strict=True):
        for event in selected:
            key = tuple(getattr(event, DIMENSIONS[name]) for name in request.group_by)
            bag[key].append(event)
    keys = sorted(set(groups[0]) | set(groups[1])) if request.group_by else []
    rows = [
        {
            "dimensions": dict(zip(request.group_by, key, strict=True)),
            "values": cells(
                groups[0][key], groups[1][key], request.metrics, total_change, total=False
            ),
        }
        for key in keys
    ]
    return {
        "request": request.model_dump(mode="json"),
        "totals": totals,
        "rows": rows,
        "statistics": section_statistics(request, totals, rows),
    }


def build_reference(suite, dataset=None):
    dataset = dataset or generate_dataset(suite.dataset.seed, suite.dataset.background_orders)
    verify_dataset(suite, dataset)
    events = build_events(dataset)
    return {
        case.id: [reference_request(events, request, case) for request in case.expected_requests]
        for case in suite.cases
    }
