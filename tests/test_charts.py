"""Read-only chart semantics; no model, MCP process, database or credentials."""

import json
from copy import deepcopy
from decimal import getcontext
from uuid import uuid4

import pytest
from pydantic import ValidationError
from test_analysis_answer import metric_result, scope_for
from test_statistics import net_data, point

from datapilot.analysis.answer import build_answer
from datapilot.analysis.plans import TaskStep
from datapilot.analysis.statistics import analyze_steps
from datapilot.charts import ChartBundle, build_charts
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query


def snapshot(*pairs):
    steps = tuple(p[0] for p in pairs)
    answers = {step.step_id: answer for step, answer in pairs}
    return {
        "query_id": str(uuid4()),
        "kind": "multi_step_analysis",
        "status": "completed",
        "plan": [s.model_dump(mode="json") for s in steps],
        "answer": {
            "sections": [{"step_id": s.step_id, "answer": answers[s.step_id]} for s in steps],
            "analysis": analyze_steps(steps, answers, scope_for(), load_catalog()),
            "is_synthetic": True,
        },
        "evidence": {
            "completed_steps": [s.step_id for s in steps],
            "result_digests": {key: digest(value) for key, value in answers.items()},
            "data_batch": {
                "dataset_id": "synthetic-test",
                "manifest_sha256": "a" * 64,
                "imported_at": "2026-10-26T00:00:00+00:00",
            },
            "model_call_refs": [str(uuid4())],
        },
    }


def grouped(data=None):
    data = metric_result() if data is None else data
    request = QueryRequest.model_validate(data["selection"])
    step = TaskStep(step_id="s1", tool="query_metrics", depends_on=(), request=request)
    return snapshot((step, build_answer(data, load_catalog(), scope_for())))


def bundle(result):
    return build_charts(result, scope_for(), digest(result))


def chart(result, kind, metric=None):
    return next(
        c
        for c in bundle(result)["charts"]
        if c["type"] == kind and (metric is None or c["metric"]["id"] == metric)
    )


def rehash(result):
    for section in result["answer"]["sections"]:
        result["evidence"]["result_digests"][section["step_id"]] = digest(section["answer"])


def test_actual_canonical_answers_produce_four_types_with_exact_evidence():
    result = grouped()
    before = deepcopy(result)
    output = bundle(result)
    assert result == before
    assert {c["type"] for c in output["charts"]} == {
        "grouped_bar",
        "period_comparison",
        "contribution_bar",
        "time_series",
    }
    net = chart(result, "grouped_bar", "net_sales")
    assert [p["exact"] for p in net["points"]] == ["8000", "25000", "-8000"]
    assert [p["display"] for p in net["points"]] == ["80.00元", "250.00元", "-80.00元"]
    assert net["axis"]["min_exact"] == "-8000"
    assert 0 < net["axis"]["zero"] < 1
    assert all(p["evidence"][0]["step_id"] == "s1" for p in net["points"])
    assert ChartBundle.model_validate_json(json.dumps(output))
    assert bundle(result) == output


@pytest.mark.parametrize(
    "mutation",
    [
        "section_digest",
        "root_digest",
        "plan_id",
        "catalog",
        "scope",
        "period",
        "metric",
        "display",
        "analysis",
        "totals",
        "unit",
        "extra_cell",
        "step_duplicate",
        "count",
    ],
)
def test_tampered_persisted_semantics_rejected_even_with_rehashed_root(mutation):
    result = grouped()
    answer = result["answer"]["sections"][0]["answer"]
    if mutation == "section_digest":
        answer["summary"] += "伪造"
    elif mutation == "root_digest":
        with pytest.raises(SemanticError, match="图表来源"):
            build_charts(result, scope_for(), "f" * 64)
        return
    elif mutation == "plan_id":
        answer["provenance"]["plan_id"] = "f" * 64
    elif mutation == "catalog":
        answer["provenance"]["catalog_sha256"] = "f" * 64
    elif mutation == "scope":
        answer["scope"]["label"] = "别的组织"
    elif mutation == "period":
        answer["period"]["end_exclusive"] = "2026-11-01"
    elif mutation == "metric":
        answer["table"]["metric_ids"].reverse()
    elif mutation == "display":
        answer["totals"]["net_sales"]["display"] = "1元"
    elif mutation == "analysis":
        answer["analysis"]["comparison"]["baseline"] = 0
    elif mutation == "totals":
        answer["totals"]["net_sales"]["value"] += 1
    elif mutation == "unit":
        answer["totals"]["net_sales"]["unit"] = "CNY"
    elif mutation == "extra_cell":
        answer["totals"]["net_sales"]["execute"] = "alert(1)"
    elif mutation == "step_duplicate":
        result["answer"]["sections"].append(deepcopy(result["answer"]["sections"][0]))
    else:
        answer["table"]["row_count"] += 1
    if mutation != "section_digest":
        rehash(result)
    with pytest.raises(SemanticError) as error:
        bundle(result)
    assert error.value.code.startswith("charts_")


@pytest.mark.parametrize("values", [[(0, 0)], [(-10, -5)], [(15, 10), (5, 10)], [(0, 20), (15, 5)]])
def test_zero_negative_and_offsetting_changes_have_honest_geometry(values):
    result = grouped(net_data(values))
    contribution = chart(result, "contribution_bar")
    assert [p["exact"] for p in contribution["points"]] == [
        str(c - b) for c, b in sorted(values, key=lambda v: -abs(v[0] - v[1]))
    ]
    assert all(0 <= p["position"] <= 1 for p in contribution["points"])
    assert float(contribution["axis"]["min_exact"]) <= 0 <= float(contribution["axis"]["max_exact"])
    if sum(c - b for c, b in values) == 0:
        assert all(p["contribution_ratio"] is None for p in contribution["points"])
        assert all(
            p["contribution_unavailable_reason"] == "zero_total_change"
            for p in contribution["points"]
        )
        assert all(p["unavailable_reason"] is None for p in contribution["points"])
        assert contribution["status"] == "available"


def test_contribution_ratios_above_one_negative_and_rounding_preserved():
    c = chart(grouped(), "contribution_bar")
    assert {p["contribution_ratio"] for p in c["points"]} == {"1.666667", "-0.866667", "0.200000"}
    c = chart(grouped(net_data([(1, 0)] * 3)), "contribution_bar")
    assert [p["contribution_ratio"] for p in c["points"]] == ["0.333333"] * 3


def test_null_aov_does_not_turn_into_zero_and_nonadditive_totals_are_independent():
    result = grouped()
    aov = chart(result, "grouped_bar", "paid_aov")
    assert aov["points"][2]["exact"] is None
    assert aov["points"][2]["position"] is None
    assert aov["points"][2]["unavailable_reason"] == "no_paid_orders"
    assert "non_additive_metric" in aov["warnings"]
    # 100 + 250 does not equal independent total 200; no sum assertion is invented.
    assert bundle(result)["status"] == "available"


def test_distinct_order_total_is_not_replaced_by_a_sum_of_group_counts():
    data = metric_result()
    data["totals"]["paid_order_count"]["value"] = 2
    data["totals"]["paid_aov"]["value"] = "300.00"
    result = grouped(data)
    orders = chart(result, "grouped_bar", "paid_order_count")
    assert [p["exact"] for p in orders["points"]] == ["1", "2", "0"]
    assert result["answer"]["sections"][0]["answer"]["totals"]["paid_order_count"]["value"] == 2
    assert "non_additive_metric" in orders["warnings"]


def test_all_null_group_series_and_empty_groups_are_explicit():
    missing = grouped(net_data([(None, 0)], comparison=False, metric="paid_aov"))
    output = bundle(missing)
    assert output["status"] == "unavailable"
    assert output["charts"][0]["reason"] == "all_values_unavailable"
    data = net_data([], comparison=False)
    output = bundle(grouped(data))
    assert output["status"] == "empty"
    assert output["charts"][0]["reason"] == "no_group_rows"
    assert output["charts"][0]["point_count"] == 0


def test_trend_links_use_observation_dates_and_never_connect_gaps():
    result = snapshot(point("s1", 6, 400), point("s2", 8, 47000), point("s3", 9, 25000))
    trend = chart(result, "time_series")
    assert [p["exact"] for p in trend["points"]] == ["400", "47000", "25000"]
    assert trend["points"][0]["x"] == 0
    assert trend["points"][-1]["x"] == 1
    assert len(trend["links"]) == 1
    assert trend["links"][0] == {
        "from_key": trend["points"][1]["key"],
        "to_key": trend["points"][2]["key"],
    }
    assert "incomparable_gaps" in trend["warnings"]
    assert trend["period"] == {"kind": "date_range", "start": "2026-06-01", "end": "2026-10-01"}
    assert trend["baseline_period"] is None
    assert all(p["dimensions"] == {} for p in trend["points"])


def test_real_august_september_trend_span_contains_both_months():
    trend = chart(snapshot(point("s1", 8, 47000), point("s2", 9, 25000)), "time_series")
    assert trend["period"] == {"kind": "date_range", "start": "2026-08-01", "end": "2026-10-01"}
    assert [p["period"]["kind"] for p in trend["points"]] == ["calendar_month"] * 2
    assert len(trend["links"]) == 1


def test_same_start_different_end_observations_remain_distinct_and_unlinked():
    first = point(
        "s1", 7, 100, period={"kind": "date_range", "start": "2026-07-01", "end": "2026-07-10"}
    )
    second = point(
        "s2", 7, 200, period={"kind": "date_range", "start": "2026-07-01", "end": "2026-07-20"}
    )
    trend = chart(snapshot(second, first), "time_series")
    assert len({p["key"] for p in trend["points"]}) == 2
    assert [p["exact"] for p in trend["points"]] == ["100", "200"]
    assert [p["x"] for p in trend["points"]] == [0.5, 0.5]
    assert trend["period"] == {"kind": "date_range", "start": "2026-07-01", "end": "2026-07-20"}
    assert trend["links"] == []


def test_missing_time_observations_have_dates_and_never_link_across_null():
    result = snapshot(
        point("s1", 7, "1.01", metric="paid_aov"),
        point("s2", 8, None, metric="paid_aov"),
        point("s3", 9, "2.02", metric="paid_aov"),
    )
    trend = chart(result, "time_series")
    missing = trend["points"][1]
    assert missing["exact"] is None and missing["position"] is None
    assert missing["period"]["start"] == "2026-08-01" and 0 < missing["x"] < 1
    assert trend["links"] == []


def test_filters_and_period_kinds_never_mix_into_one_time_series():
    a = point("s1", 8, 4)
    b = point("s2", 9, 5, filters=({"dimension": "channel", "values": ["online"]},))
    c = point("s3", 9, 7, period={"kind": "date_range", "start": "2026-09-01", "end": "2026-10-01"})
    assert bundle(snapshot(a, b, c))["status"] == "empty"


def test_large_integers_remain_decimal_strings_under_small_decimal_context():
    result = grouped(net_data([(10**39 + 1, 10**39)], comparison=False))
    old = getcontext().prec
    try:
        getcontext().prec = 6
        output = chart(result, "grouped_bar")
    finally:
        getcontext().prec = old
    assert output["points"][0]["exact"] == str(10**39 + 1)
    assert output["axis"]["max_exact"] == str(10**39 + 1)
    assert output["points"][0]["display"].endswith(".01元")


def test_derived_baseline_also_respects_outgoing_numeric_limit():
    result = grouped(net_data([(1, 2)]))
    data = net_data([(10**40 - 1, 2 * 10**40 - 2)])
    result["answer"]["sections"][0]["answer"] = build_answer(data, load_catalog(), scope_for())
    rehash(result)
    with pytest.raises(SemanticError) as error:
        bundle(result)
    assert error.value.code == "charts_result_invalid"


@pytest.mark.parametrize("value", [True, 1.5, 10**40, "NaN", "Infinity", "1e100"])
def test_invalid_number_types_and_bounds_cannot_enter_a_chart(value):
    result = grouped()
    result["answer"]["sections"][0]["answer"]["totals"]["net_sales"]["value"] = value
    rehash(result)
    with pytest.raises(SemanticError):
        bundle(result)


def test_source_whitelist_never_copies_questions_sql_keys_or_provider_receipts():
    result = grouped()
    result["question"] = "secret SQL key"
    result["binding"] = {"credential_sha256": "secret", "key_id": "secret"}
    result["evidence"]["model_calls"] = [{"prompt": "secret", "api_key": "secret"}]
    encoded = json.dumps(bundle(result))
    assert "secret" not in encoded and "credential" not in encoded and "key_id" not in encoded


def test_long_adversarial_composed_labels_are_bounded_text_not_identity():
    data = net_data([(1, 0)], comparison=False)
    data["rows"][0]["dimensions"]["channel"] = '<script>alert("x")</script>\n' + "中" * 65
    result = grouped(data)
    item = chart(result, "grouped_bar")
    assert "\n" not in item["points"][0]["label"]
    assert item["points"][0]["dimensions"]["channel"] == data["rows"][0]["dimensions"]["channel"]
    assert len(item["points"][0]["key"]) == 64


def compound_data(values):
    data = net_data([(i + 1, 0) for i in range(len(values))], comparison=False)
    data["selection"]["group_by"] = ["channel", "region"]
    plan = plan_query(QueryRequest.model_validate(data["selection"]), scope_for(), load_catalog())
    data["plan_id"], data["selection"] = plan.plan_id, plan.request.model_dump(mode="json")
    for row, dimensions in zip(data["rows"], values, strict=True):
        row["dimensions"] = dimensions
    return data


def test_compound_dimension_values_with_delimiters_have_unambiguous_labels():
    dimensions = [{"channel": "a / b", "region": "c"}, {"channel": "a", "region": "b / c"}]
    result = grouped(compound_data(dimensions))
    items = chart(result, "grouped_bar")["points"]
    assert [p["dimensions"] for p in items] == dimensions
    assert items[0]["label"] == '渠道"a / b" / 区域"c"'
    assert items[1]["label"] == '渠道"a" / 区域"b / c"'
    assert items[0]["key"] != items[1]["key"]


def test_truncated_compound_label_keeps_full_dimension_map_and_notice():
    dimensions = {"channel": "中" * 100, "region": "文" * 100}
    item = chart(grouped(compound_data([dimensions])), "grouped_bar")
    assert len(item["points"][0]["label"]) == 160
    assert item["points"][0]["label"].endswith("…")
    assert item["points"][0]["dimensions"] == dimensions
    assert "label_truncated" in item["warnings"]


def test_fifty_groups_comparison_has_one_hundred_marks_without_other_bucket():
    output = chart(grouped(net_data([(1, 0)] * 50)), "period_comparison")
    assert output["point_count"] == 100 and output["omitted_count"] == 0
    assert len({p["key"] for p in output["points"]}) == 100


def test_chart_limit_reports_exact_omissions_without_changing_retained_values(monkeypatch):
    import datapilot.charts.build as module

    result = grouped()
    full = bundle(result)
    monkeypatch.setattr(module, "MAX_CHARTS", 1)
    limited = bundle(result)
    assert limited["charts"] == full["charts"][:1]
    assert limited["omitted_count"] == len(full["charts"]) - 1
    assert "chart_limit_reached" in limited["warnings"]


def test_projection_byte_limit_is_explicit_unavailable_not_partial(monkeypatch):
    import datapilot.charts.build as module

    result = grouped()
    size = len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8"))
    monkeypatch.setattr(module, "MAX_BYTES", size + 100)
    output = bundle(result)
    assert output["status"] == "unavailable" and output["reason"] == "bundle_byte_limit"
    assert output["charts"] == [] and output["omitted_count"] > 0


def test_source_byte_limit_and_noncompleted_results_are_rejected():
    result = grouped()
    result["untrusted_extra"] = "x" * (1024 * 1024)
    with pytest.raises(SemanticError) as error:
        bundle(result)
    assert error.value.code == "charts_source_byte_limit"
    result = grouped()
    result["status"] = "failed"
    with pytest.raises(SemanticError) as error:
        bundle(result)
    assert error.value.code == "charts_result_unavailable"


def test_oversized_source_group_count_is_rejected_instead_of_silent_top_n():
    result = grouped(net_data([(1, 0)] * 50))
    answer = result["answer"]["sections"][0]["answer"]
    answer["table"]["rows"].append(deepcopy(answer["table"]["rows"][0]))
    answer["table"]["row_count"] = 51
    rehash(result)
    with pytest.raises(SemanticError):
        bundle(result)


@pytest.mark.parametrize(
    "mutation", ["extra", "nan", "out_of_range", "exact_float", "link", "point_count"]
)
def test_chart_protocol_rejects_extra_fields_and_unsafe_geometry(mutation):
    output = bundle(grouped())
    first = output["charts"][0]
    if mutation == "extra":
        first["script"] = "alert(1)"
    elif mutation == "nan":
        first["points"][0]["position"] = float("nan")
    elif mutation == "out_of_range":
        first["axis"]["zero"] = 2.0
    elif mutation == "exact_float":
        first["points"][0]["exact"] = 1.0
    elif mutation == "link":
        first["links"] = [{"from_key": "a" * 64, "to_key": "b" * 64}]
    else:
        first["point_count"] = 10
    with pytest.raises(ValidationError):
        ChartBundle.model_validate(output)
