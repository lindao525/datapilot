"""Arithmetic evidence, not language-model judgments; all inputs are synthetic."""

from copy import deepcopy
from decimal import getcontext

import pytest
from test_analysis_answer import metric_result, scope_for

from datapilot.analysis.answer import build_answer
from datapilot.analysis.plans import TaskStep, authorize_steps
from datapilot.analysis.statistics import analyze_steps, prepare_request
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query, public_plan


def net_data(
    groups,
    *,
    grouped=True,
    comparison=True,
    month=9,
    filters=(),
    metric="net_sales",
    period=None,
    scope=None,
):
    """Canonical test peer supplies integer components; ratios are tested independently."""
    catalog, scope = load_catalog(), scope or scope_for()
    request = QueryRequest(
        catalog_version=catalog.version,
        metrics=("net_sales", "net_sales_change") if comparison else (metric,),
        period=period
        or {
            "kind": "calendar_month",
            "start": f"2026-{month:02d}-01",
            "end": f"2026-{month + 1:02d}-01",
        },
        comparison={
            "basis": "previous_period",
            "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
        }
        if comparison
        else None,
        group_by=("channel",) if grouped else (),
        filters=filters,
    )
    plan = plan_query(request, scope, catalog)

    def values(current, base):
        if comparison:
            return {
                "net_sales": {"value": current, "unit": "CNY_cent", "unavailable_reason": None},
                "net_sales_change": {
                    "value": current - base,
                    "unit": "CNY_cent",
                    "unavailable_reason": None,
                },
            }
        unit = next(m.unit for m in catalog.metrics if m.id == metric)
        return {
            metric: {
                "value": current,
                "unit": unit,
                "unavailable_reason": "no_paid_orders" if current is None else None,
            }
        }

    data = public_plan(plan, scope, catalog)
    data = {
        key: data[key]
        for key in (
            "plan_id",
            "catalog_version",
            "catalog_sha256",
            "scope",
            "selection",
            "warnings",
        )
    }
    current = sum(c for c, _ in groups) if metric != "paid_aov" else groups[0][0]
    baseline = sum(b for _, b in groups)
    data |= {
        "totals": values(current, baseline),
        "rows": [
            {"dimensions": {"channel": f"g{index}"}, "values": values(c, b)}
            for index, (c, b) in enumerate(groups)
        ]
        if grouped
        else [],
        "row_count": len(groups) if grouped else 0,
        "truncated": False,
        "execution_source": "postgresql_compiled_semantics",
    }
    return data


def answer(data):
    return build_answer(data, load_catalog(), scope_for())


def point(identifier, month, value, *, filters=(), metric="net_sales", period=None):
    data = net_data(
        [(value, 0)],
        grouped=False,
        comparison=False,
        month=month,
        filters=filters,
        metric=metric,
        period=period,
    )
    step = TaskStep(
        step_id=identifier,
        tool="query_metrics",
        depends_on=(),
        request=QueryRequest.model_validate(data["selection"]),
    )
    return step, answer(data)


def analyze(*pairs, scope=None):
    return analyze_steps(
        tuple(p[0] for p in pairs),
        {p[0].step_id: p[1] for p in pairs},
        scope or scope_for(),
        load_catalog(),
    )


def test_contributions_include_offsets_and_values_above_one_hundred_percent():
    result = answer(metric_result())["analysis"]
    groups = {r["dimensions"]["channel"]: r for r in result["contribution"]["groups"]}
    assert groups["online"]["contribution"] == "1.666667"
    assert groups["store"]["contribution"] == "-0.866667"
    assert groups["store"]["relation"] == "offset"
    assert result["comparison"]["baseline"] == 10000
    assert result["comparison"]["growth"] == "1.500000"
    assert result["contribution"]["rounded_ratio_sum"] == "1.000000"
    assert result["causal_claims_supported"] is False and result["hypotheses"] == []


@pytest.mark.parametrize(
    "groups,base,change,growth",
    [
        ([(5, 0)], 0, 5, None),
        ([(0, 0)], 0, 0, None),
        ([(-10, -5)], -5, -5, None),
        ([(-10, 10)], 10, -20, "-2.000000"),
        ([(25000, 47000)], 47000, -22000, "-0.468085"),
    ],
)
def test_zero_negative_and_positive_baselines_are_distinct(groups, base, change, growth):
    value = answer(net_data(groups))["analysis"]["comparison"]
    assert (value["baseline"], value["change"], value["growth"]) == (base, change, growth)
    assert value["growth_unavailable_reason"] == ("non_positive_baseline" if base <= 0 else None)


def test_zero_total_change_keeps_offsetting_group_changes_without_ratios():
    analysis = answer(net_data([(15, 10), (5, 10)]))["analysis"]
    contribution = analysis["contribution"]
    assert contribution["denominator_change"] == 0
    assert contribution["ratio_unavailable_reason"] == "zero_total_change"
    assert [g["change"] for g in contribution["groups"]] == [5, -5]
    assert all(g["contribution"] is None for g in contribution["groups"])
    assert contribution["rounded_ratio_sum"] is None


def test_individual_ratio_rounding_does_not_invent_exact_sum():
    c = answer(net_data([(1, 0)] * 3))["analysis"]["contribution"]
    assert c["rounded_ratio_sum"] == "0.999999"
    assert c["rounding_residual"] == "0.000001"
    assert c["all_groups_reconciled"] is True


def test_decline_contributors_and_positive_offsets_use_signed_denominator():
    c = answer(net_data([(0, 20), (15, 5)]))["analysis"]["contribution"]
    assert c["denominator_change"] == -10
    assert [g["contribution"] for g in c["groups"]] == ["2.000000", "-1.000000"]
    assert [g["relation"] for g in c["groups"]] == ["same_direction", "offset"]


@pytest.mark.parametrize(
    "field,value", [("net_sales_growth", "0.100000"), ("net_sales_contribution", "0.300000")]
)
def test_well_shaped_but_wrong_derived_ratios_are_rejected(field, value):
    data = metric_result()
    data["rows"][0]["values"][field]["value"] = value
    with pytest.raises(SemanticError) as error:
        answer(data)
    assert error.value.code == "analysis_arithmetic_mismatch"


@pytest.mark.parametrize(
    "mutation", ["group_value", "dropped_group", "total_value", "change_value"]
)
def test_non_reconciling_group_data_is_not_presented_as_analysis(mutation):
    data = net_data([(15, 10), (5, 10)])
    if mutation == "group_value":
        data["rows"][0]["values"]["net_sales"]["value"] += 1
    elif mutation == "dropped_group":
        data["rows"].pop()
        data["row_count"] -= 1
    elif mutation == "total_value":
        data["totals"]["net_sales"]["value"] += 1
    else:
        data["rows"][0]["values"]["net_sales_change"]["value"] += 1
    with pytest.raises(SemanticError) as error:
        answer(data)
    assert error.value.code == "analysis_group_reconciliation"


@pytest.mark.parametrize("field,value", [("net_sales", 25001), ("paid_aov", "201.00")])
def test_money_and_aov_identities_are_checked_independently(field, value):
    data = metric_result()
    data["totals"][field]["value"] = value
    with pytest.raises(SemanticError):
        answer(data)


def test_distinct_orders_and_ratios_are_never_summed_across_groups():
    data = metric_result()
    data["rows"][0]["values"]["paid_order_count"]["value"] = 2
    data["rows"][0]["values"]["paid_aov"]["value"] = "50.00"
    result = answer(data)
    assert result["totals"]["paid_order_count"]["value"] == 3
    assert sum(row["values"]["paid_order_count"]["value"] for row in result["table"]["rows"]) == 4
    assert result["totals"]["paid_aov"]["value"] == "200.00"
    assert "group_sum_matches_total:paid_order_count" not in result["analysis"]["checks"]


def test_positive_payment_without_a_paid_order_is_inconsistent():
    data = metric_result()
    data["rows"][0]["values"]["paid_order_count"]["value"] = 0
    data["rows"][0]["values"]["paid_aov"] = {
        "value": None,
        "unit": "CNY",
        "unavailable_reason": "no_paid_orders",
    }
    with pytest.raises(SemanticError) as error:
        answer(data)
    assert error.value.code == "analysis_arithmetic_mismatch"


def test_decimal_context_cannot_change_large_integer_contribution_results():
    old = getcontext().prec
    try:
        getcontext().prec = 6
        c = answer(net_data([(10**38, 10**38 - 1), (1, 0)]))["analysis"]["contribution"]
        assert [g["contribution"] for g in c["groups"]] == ["0.500000", "0.500000"]
    finally:
        getcontext().prec = old


def test_planning_adds_authorized_components_before_execution_and_deduplication():
    data = metric_result()
    request = QueryRequest.model_validate(data["selection"] | {"metrics": ["net_sales_growth"]})
    prepared = prepare_request(request, scope_for(), load_catalog())
    assert prepared.metrics == ("net_sales_growth", "net_sales", "net_sales_change")
    steps = (
        TaskStep(step_id="s1", tool="query_metrics", depends_on=(), request=request),
        TaskStep(step_id="s2", tool="query_metrics", depends_on=(), request=prepared),
    )
    with pytest.raises(SemanticError) as error:
        authorize_steps((), steps, scope_for(), load_catalog(), 6)
    assert error.value.code == "plan_duplicate_query"


def test_missing_component_permission_is_not_silently_expanded():
    data = metric_result()
    request = QueryRequest.model_validate(
        data["selection"] | {"metrics": ["net_sales_growth"], "group_by": []}
    )
    scope = scope_for().model_copy(update={"metric_ids": frozenset({"net_sales_growth"})})
    with pytest.raises(SemanticError) as error:
        prepare_request(request, scope, load_catalog())
    assert error.value.code == "analysis_anchor_not_available"


def test_monthly_trend_is_sorted_and_real_empty_month_is_not_missing():
    report = analyze(point("s3", 9, 25000), point("s1", 7, 0), point("s2", 8, 47000))
    series = report["series"][0]
    assert [p["value"] for p in series["points"]] == [0, 47000, 25000]
    assert [t["change"] for t in series["transitions"]] == [47000, -22000]
    assert [t["growth"] for t in series["transitions"]] == [None, "-0.468085"]
    assert not series["has_incomparable_gaps"] and not report["shared_database_snapshot"]
    assert report["hypotheses"] == []


def test_unobserved_month_is_a_gap_not_a_zero_or_an_automatic_monthly_change():
    series = analyze(point("s1", 7, 0), point("s2", 9, 25000))["series"][0]
    assert len(series["points"]) == 2 and series["has_incomparable_gaps"]
    assert series["transitions"][0]["comparable"] is False
    assert series["transitions"][0]["change"] is None


@pytest.mark.parametrize(
    "first,second",
    [
        (("2026-09-01", "2026-09-04"), ("2026-09-04", "2026-09-08")),
        (("2026-09-01", "2026-09-05"), ("2026-09-03", "2026-09-07")),
    ],
)
def test_unequal_or_overlapping_custom_periods_are_not_compared(first, second):
    def p(identifier, dates):
        return point(
            identifier, 9, 100, period={"kind": "date_range", "start": dates[0], "end": dates[1]}
        )

    t = analyze(p("s1", first), p("s2", second))["series"][0]["transitions"][0]
    assert not t["comparable"] and t["growth"] is None


def test_filters_are_part_of_the_series_identity():
    east = [{"dimension": "region", "values": ["east"]}]
    west = [{"dimension": "region", "values": ["west"]}]
    report = analyze(point("s1", 8, 10, filters=east), point("s2", 9, 20, filters=west))
    assert report["series"] == []


def test_cross_step_equal_period_conflicts_stop_composition():
    with pytest.raises(SemanticError) as error:
        analyze(point("s1", 9, 10), point("s2", 9, 11))
    assert error.value.code == "analysis_cross_step_conflict"


def test_equal_period_replicates_keep_evidence_without_double_counting():
    series = analyze(point("s1", 8, 10), point("s2", 9, 20), point("s3", 9, 20))["series"][0]
    assert len(series["points"]) == 2 and len(series["points"][1]["evidence"]) == 2
    assert series["transitions"][0]["change"] == 10


def test_aov_null_is_not_replaced_with_zero_in_trends():
    series = analyze(
        point("s1", 8, None, metric="paid_aov"), point("s2", 9, "10.00", metric="paid_aov")
    )["series"][0]
    assert series["points"][0]["value"] is None
    assert series["transitions"][0]["reason"] == "missing_value"


@pytest.mark.parametrize(
    "field,value",
    [("plan_id", "a" * 64), ("catalog_sha256", "b" * 64), ("execution_source", "model_claim")],
)
def test_series_requires_current_plan_and_trusted_provenance(field, value):
    pair = point("s1", 9, 20)
    pair[1]["provenance"][field] = value
    with pytest.raises(SemanticError) as error:
        analyze(pair)
    assert error.value.code == "analysis_evidence_mismatch"


def test_series_cannot_be_rebound_to_another_organization():
    with pytest.raises(SemanticError):
        analyze(point("s1", 9, 20), scope=scope_for().model_copy(update={"org_id": "another"}))


def test_single_step_comparison_supplies_labeled_baseline_evidence():
    data = net_data([(25000, 47000)])
    step = TaskStep(
        step_id="s1",
        tool="query_metrics",
        depends_on=(),
        request=QueryRequest.model_validate(data["selection"]),
    )
    a = answer(data)
    unchanged = deepcopy(a)
    series = analyze((step, a))["series"][0]
    assert series["points"][0]["evidence"][0]["component"] == "baseline_inferred"
    assert a == unchanged


def test_month_to_date_comparison_uses_equal_elapsed_days_not_adjacent_end_dates():
    first = point(
        "s1", 8, 10, period={"kind": "month_to_date", "start": "2026-08-01", "end": "2026-08-11"}
    )
    second = point(
        "s2", 9, 15, period={"kind": "month_to_date", "start": "2026-09-01", "end": "2026-09-11"}
    )
    transition = analyze(first, second)["series"][0]["transitions"][0]
    assert transition["comparable"] and transition["change"] == 5
    assert transition["growth"] == "0.500000"


def test_explicit_year_over_year_does_not_become_consecutive_month_growth():
    data = net_data([(25, 20)])
    request = QueryRequest.model_validate(
        data["selection"]
        | {
            "comparison": {
                "basis": "year_over_year",
                "period": {"kind": "calendar_month", "start": "2025-09-01", "end": "2025-10-01"},
            }
        }
    )
    plan = plan_query(request, scope_for(), load_catalog())
    data["selection"], data["plan_id"], data["warnings"] = (
        request.model_dump(mode="json"),
        plan.plan_id,
        list(plan.warnings),
    )
    a = answer(data)
    assert a["analysis"]["comparison"]["basis"] == "year_over_year"
    assert a["analysis"]["comparison"]["growth"] == "0.250000"


def test_arithmetic_failure_stops_before_another_model_review(gateway_scope):
    from test_planning import Harness, decision, task

    data = net_data([(15, 10), (5, 10)], scope=gateway_scope)
    data["rows"][0]["values"]["net_sales"]["value"] += 1
    harness = Harness(
        gateway_scope,
        [decision(task(request=data["selection"])), decision(outcome="complete")],
        overrides={"query_metrics": data},
    )
    result = harness.run()
    assert result["status"] == "failed" and result["answer"] is None
    assert result["error"]["code"] == "analysis_group_reconciliation"
    assert len(harness.model.calls) == 1 and not result["evidence"]["completed_steps"]


def test_cross_step_conflict_stops_before_inconsistent_data_is_sent_to_model(gateway_scope):
    from test_planning import Harness, decision, task

    first = net_data([(10, 0)], grouped=False, comparison=False, scope=gateway_scope)
    second = net_data([(11, 0)], comparison=False, scope=gateway_scope)
    supplied = iter([first, second])
    harness = Harness(
        gateway_scope,
        [
            decision(
                task(request=first["selection"]),
                task("s2", request=second["selection"], deps=("s1",)),
            ),
            decision(outcome="continue"),
            decision(outcome="complete"),
        ],
        overrides={"query_metrics": lambda *_: next(supplied)},
    )
    result = harness.run()
    assert (
        result["status"] == "failed" and result["error"]["code"] == "analysis_cross_step_conflict"
    )
    assert len(harness.model.calls) == 2 and result["evidence"]["completed_steps"] == ["s1"]
