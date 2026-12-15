"""Answer and cross-check tests are deterministic and perform no external calls."""

from copy import deepcopy

import pytest

from datapilot.analysis.answer import assert_sql_equivalent, build_answer
from datapilot.query.policy import POLICY_VERSION
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query


def scope_for():
    catalog = load_catalog()
    return TrustedScope(
        principal_id="answer-test",
        label="参考模拟组织",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
    )


def value_cells(values):
    definitions = load_catalog().metrics
    return {
        metric.id: {
            "value": value,
            "unit": metric.unit,
            "unavailable_reason": reason,
        }
        for metric, (value, reason) in zip(definitions, values, strict=True)
    }


def metric_result(*, grouped=True):
    catalog, scope = load_catalog(), scope_for()
    metrics = [metric.id for metric in catalog.metrics] if grouped else ["net_sales"]
    plan = plan_query(
        QueryRequest.model_validate(
            {
                "catalog_version": catalog.version,
                "metrics": metrics,
                "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
                "group_by": ["channel"] if grouped else [],
                "comparison": {
                    "basis": "previous_period",
                    "period": {
                        "kind": "calendar_month",
                        "start": "2026-08-01",
                        "end": "2026-09-01",
                    },
                }
                if grouped
                else None,
            }
        ),
        scope,
        catalog,
    )
    totals = value_cells(
        [
            (60000, None),
            (35000, None),
            (25000, None),
            (3, None),
            ("200.00", None),
            (15000, None),
            ("1.500000", None),
            (None, "defined_for_groups_only"),
        ]
    )
    groups = [
        (
            "mall",
            [
                (10000, None),
                (2000, None),
                (8000, None),
                (1, None),
                ("100.00", None),
                (3000, None),
                ("0.600000", None),
                ("0.200000", None),
            ],
        ),
        (
            "online",
            [
                (50000, None),
                (25000, None),
                (25000, None),
                (2, None),
                ("250.00", None),
                (25000, None),
                (None, "non_positive_baseline"),
                ("1.666667", None),
            ],
        ),
        (
            "store",
            [
                (0, None),
                (8000, None),
                (-8000, None),
                (0, None),
                (None, "no_paid_orders"),
                (-13000, None),
                ("-2.600000", None),
                ("-0.866667", None),
            ],
        ),
    ]
    rows = (
        [
            {"dimensions": {"channel": name}, "values": value_cells(values)}
            for name, values in groups
        ]
        if grouped
        else []
    )
    return {
        "plan_id": plan.plan_id,
        "catalog_version": catalog.version,
        "catalog_sha256": plan.catalog_sha256,
        "scope": {"principal_id": scope.principal_id, "org_id": scope.org_id, "label": scope.label},
        "selection": plan.request.model_dump(mode="json"),
        "totals": totals if grouped else {"net_sales": totals["net_sales"]},
        "rows": rows,
        "row_count": len(rows),
        "truncated": False,
        "warnings": list(plan.warnings),
        "execution_source": "postgresql_compiled_semantics",
    }


def sql_result(semantic):
    request = semantic["selection"]
    rows = (
        [
            [
                *(row["dimensions"][name] for name in request["group_by"]),
                *(row["values"][name]["value"] for name in request["metrics"]),
            ]
            for row in semantic["rows"]
        ]
        if request["group_by"]
        else [[semantic["totals"][name]["value"] for name in request["metrics"]]]
    )
    return {
        "fingerprint": "a" * 64,
        "policy_version": POLICY_VERSION,
        "scope_sha256": digest(scope_for()),
        "columns": request["group_by"] + request["metrics"],
        "rows": rows,
        "row_count": len(rows),
        "truncated": False,
        "estimates": {"maximum_total_cost": 2.0, "maximum_plan_rows": 3},
        "execution_source": "postgresql_sql_gateway",
    }


def test_answer_retains_units_definitions_provenance_and_exact_values():
    data = metric_result()
    untouched = deepcopy(data)
    answer = build_answer(data, load_catalog(), scope_for())
    assert data == untouched
    assert answer["period"] == {
        "kind": "calendar_month",
        "start_inclusive": "2026-09-01",
        "end_exclusive": "2026-10-01",
        "business_timezone": "Asia/Shanghai",
    }
    assert answer["comparison"]["period"]["start_inclusive"] == "2026-08-01"
    assert answer["totals"]["net_sales"] == {
        "value": 25000,
        "unit": "CNY_cent",
        "unavailable_reason": None,
        "display_value": "250.00",
        "display_unit": "元",
        "display": "250.00元",
    }
    assert answer["totals"]["paid_aov"]["display"] == "200.00元"
    assert answer["totals"]["paid_order_count"]["display"] == "3单"
    assert answer["totals"]["net_sales_growth"]["display"] == "150.0000%"
    assert answer["table"]["dimensions"] == [{"id": "channel", "title": "渠道"}]
    assert len(answer["metrics"]) == 8
    assert answer["metrics"][2]["formula"] == load_catalog().metrics[2].formula
    assert answer["scope"] == {"label": "参考模拟组织"}
    assert answer["is_synthetic"] is True
    assert answer["provenance"] == {
        "source": "retail.metric_events",
        "catalog_version": load_catalog().version,
        "catalog_sha256": data["catalog_sha256"],
        "plan_id": data["plan_id"],
        "execution_source": data["execution_source"],
    }
    assert "净销售额变化率150.0000%" in answer["summary"]
    assert "共3组" in answer["summary"]
    assert "模拟" in answer["warnings"][-1]


def test_answer_negative_zero_and_null_are_different():
    answer = build_answer(metric_result(), load_catalog(), scope_for())
    store = answer["table"]["rows"][2]["values"]
    assert store["net_sales"]["display"] == "-80.00元"
    assert store["paid_amount"]["display"] == "0.00元"
    assert store["paid_aov"]["display_value"] is None
    assert store["paid_aov"]["unavailable_reason"] == "no_paid_orders"
    assert "没有成功支付订单" in store["paid_aov"]["display"]
    assert store["net_sales_growth"]["display"] == "-260.0000%"
    assert answer["totals"]["net_sales_contribution"]["value"] is None


def test_summary_is_computed_from_current_values_instead_of_a_fixed_demo():
    data = metric_result(grouped=False)
    data["totals"]["net_sales"]["value"] = -123
    answer = build_answer(data, load_catalog(), scope_for())
    assert "期间净销售额-1.23元" in answer["summary"]
    assert "250.00" not in answer["summary"]
    assert answer["table"]["rows"] == []
    assert answer["comparison"] is None


def test_large_integer_and_decimal_display_do_not_use_default_decimal_precision():
    data = metric_result(grouped=False)
    data["totals"]["net_sales"]["value"] = 123456789012345678901234567890123456789
    answer = build_answer(data, load_catalog(), scope_for())
    assert answer["totals"]["net_sales"]["display"] == (
        "1234567890123456789012345678901234567.89元"
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("plan_id", "b" * 64),
        ("catalog_sha256", "b" * 64),
        ("catalog_version", "other"),
        ("warnings", ["伪造结论"]),
        ("execution_source", "untrusted"),
        ("truncated", True),
        ("row_count", 4),
        ("row_count", True),
        ("rows", {}),
        ("scope", {"principal_id": "other", "org_id": "org_reference", "label": "参考模拟组织"}),
    ],
)
def test_answer_rejects_stale_or_tampered_metadata(field, value):
    data = metric_result()
    data[field] = value
    with pytest.raises(SemanticError) as caught:
        build_answer(data, load_catalog(), scope_for())
    assert caught.value.code == "analysis_result_invalid"


@pytest.mark.parametrize("change", ["selection", "extra", "scope", "catalog"])
def test_answer_rejects_changed_plan_scope_and_catalog(change):
    data, catalog, scope = metric_result(), load_catalog(), scope_for()
    if change == "selection":
        data["selection"]["period"]["start"] = "2026-08-01"
    elif change == "extra":
        data["extra"] = "untrusted"
    elif change == "scope":
        scope = scope.model_copy(update={"org_id": "org_background"})
    else:
        altered_metric = catalog.metrics[0].model_copy(update={"formula": "unpublished"})
        catalog = catalog.model_copy(update={"metrics": (altered_metric, *catalog.metrics[1:])})
    with pytest.raises(SemanticError) as caught:
        build_answer(data, catalog, scope)
    assert caught.value.code == "analysis_result_invalid"


@pytest.mark.parametrize(
    "metric,value,reason,unit",
    [
        ("net_sales", 100.0, None, "CNY_cent"),
        ("net_sales", True, None, "CNY_cent"),
        ("net_sales", "100", None, "CNY_cent"),
        ("net_sales", 100, None, "CNY"),
        ("net_sales", None, "no_paid_orders", "CNY_cent"),
        ("net_sales", 100, "no_paid_orders", "CNY_cent"),
        ("paid_amount", -1, None, "CNY_cent"),
        ("paid_order_count", -1, None, "orders"),
        ("paid_aov", "-0.01", None, "CNY"),
        ("paid_aov", "1.234", None, "CNY"),
        ("paid_aov", None, "zero_total_change", "CNY"),
        ("net_sales_growth", float("nan"), None, "ratio"),
        ("net_sales_growth", "NaN", None, "ratio"),
        ("net_sales_growth", "Infinity", None, "ratio"),
        ("net_sales_growth", "1e3", None, "ratio"),
        ("net_sales_growth", "1.0000001", None, "ratio"),
        ("net_sales_contribution", "1.000000", None, "ratio"),
    ],
)
def test_answer_rejects_invalid_metric_value_and_unavailable_reason(metric, value, reason, unit):
    data = metric_result()
    data["totals"][metric] = {"value": value, "unit": unit, "unavailable_reason": reason}
    with pytest.raises(SemanticError) as caught:
        build_answer(data, load_catalog(), scope_for())
    assert caught.value.code == "analysis_result_invalid"


@pytest.mark.parametrize("change", ["duplicate", "dimension", "null", "extra", "ungrouped"])
def test_answer_rejects_duplicate_or_malformed_dimension_rows(change):
    data = metric_result()
    if change == "duplicate":
        data["rows"][1]["dimensions"] = data["rows"][0]["dimensions"]
    elif change == "dimension":
        data["rows"][0]["dimensions"] = {"region": "east"}
    elif change == "null":
        data["rows"][0]["dimensions"] = {"channel": None}
    elif change == "extra":
        data["rows"][0]["extra"] = 1
    else:
        data = metric_result(grouped=False)
        data["rows"] = [{"dimensions": {}, "values": data["totals"]}]
        data["row_count"] = 1
    with pytest.raises(SemanticError):
        build_answer(data, load_catalog(), scope_for())


@pytest.mark.parametrize("grouped", [True, False])
def test_sql_result_matches_exact_metrics_with_reordered_rows(grouped):
    canonical = metric_result(grouped=grouped)
    candidate = sql_result(canonical)
    candidate["rows"].reverse()
    assert_sql_equivalent(canonical, candidate, load_catalog())


def test_sql_decimal_integer_is_exact_not_truncated():
    canonical = metric_result(grouped=False)
    candidate = sql_result(canonical)
    candidate["rows"][0][0] = "25000.0000"
    assert_sql_equivalent(canonical, candidate, load_catalog())
    candidate["rows"][0][0] = "25000.1"
    with pytest.raises(SemanticError) as caught:
        assert_sql_equivalent(canonical, candidate, load_catalog())
    assert caught.value.code == "query_result_mismatch"


def test_sql_decimal_comparison_uses_documented_semantic_half_up_precision():
    canonical = metric_result()
    candidate = sql_result(canonical)
    aov_index = candidate["columns"].index("paid_aov")
    ratio_index = candidate["columns"].index("net_sales_contribution")
    candidate["rows"][0][aov_index] = "100.004999999"
    candidate["rows"][0][ratio_index] = "0.200000499999"
    assert_sql_equivalent(canonical, candidate, load_catalog())
    candidate["rows"][0][ratio_index] = "0.2000005"
    with pytest.raises(SemanticError):
        assert_sql_equivalent(canonical, candidate, load_catalog())
    candidate["rows"][0][ratio_index] = "0.2"
    candidate["rows"][0][aov_index] = "100.005"
    with pytest.raises(SemanticError):
        assert_sql_equivalent(canonical, candidate, load_catalog())


@pytest.mark.parametrize(
    "bad",
    [
        "duplicate_columns",
        "reordered_columns",
        "wrong_alias",
        "wrong_amount",
        "wrong_unit",
        "duplicate_group",
        "missing_group",
        "extra_group",
        "wrong_group",
        "wrong_count",
        "bool_count",
        "truncated",
        "wrong_shape",
        "wrong_source",
        "wrong_policy",
        "wrong_scope_hash",
        "wrong_fingerprint",
        "extra_field",
        "null_mismatch",
    ],
)
def test_sql_mismatch_fails_closed_without_exposing_result(bad):
    canonical = metric_result()
    candidate = sql_result(canonical)
    if bad == "duplicate_columns":
        candidate["columns"][1] = candidate["columns"][0]
    elif bad == "reordered_columns":
        candidate["columns"][1:3] = reversed(candidate["columns"][1:3])
    elif bad == "wrong_alias":
        candidate["columns"][0] = "channel_id"
    elif bad == "wrong_amount":
        candidate["rows"][0][1] += 1
    elif bad == "wrong_unit":
        candidate["rows"][0][1] = "100.00"
    elif bad == "duplicate_group":
        candidate["rows"][1][0] = "mall"
    elif bad == "missing_group":
        candidate["rows"].pop()
        candidate["row_count"] -= 1
    elif bad == "extra_group":
        candidate["rows"].append(["extra", *candidate["rows"][0][1:]])
        candidate["row_count"] += 1
    elif bad == "wrong_group":
        candidate["rows"][0][0] = "other"
    elif bad == "wrong_count":
        candidate["row_count"] = 99
    elif bad == "bool_count":
        candidate["row_count"] = True
    elif bad == "truncated":
        candidate["truncated"] = True
    elif bad == "wrong_shape":
        candidate["rows"][0].pop()
    elif bad == "wrong_source":
        candidate["execution_source"] = "untrusted"
    elif bad == "wrong_policy":
        candidate["policy_version"] = "unknown"
    elif bad == "wrong_scope_hash":
        candidate["scope_sha256"] = "not-a-hash"
    elif bad == "wrong_fingerprint":
        candidate["fingerprint"] = "not-a-hash"
    elif bad == "extra_field":
        candidate["extra"] = "sensitive-result-marker"
    else:
        candidate["rows"][1][candidate["columns"].index("net_sales_growth")] = "0"
    with pytest.raises(SemanticError) as caught:
        assert_sql_equivalent(canonical, candidate, load_catalog())
    assert caught.value.code == "query_result_mismatch"
    assert "sensitive-result-marker" not in str(caught.value.public())


@pytest.mark.parametrize(
    "value",
    [
        True,
        25000.0,
        float("nan"),
        float("inf"),
        "NaN",
        "Infinity",
        "2.5e4",
        " 25000",
        {},
        [],
    ],
)
def test_sql_non_exact_or_non_finite_numbers_are_rejected(value):
    canonical = metric_result(grouped=False)
    candidate = sql_result(canonical)
    candidate["rows"][0][0] = value
    with pytest.raises(SemanticError) as caught:
        assert_sql_equivalent(canonical, candidate, load_catalog())
    assert caught.value.code == "query_result_mismatch"


def test_empty_groups_match_empty_sql_but_ungrouped_requires_one_total_row():
    grouped = metric_result()
    grouped["rows"], grouped["row_count"] = [], 0
    assert_sql_equivalent(grouped, sql_result(grouped), load_catalog())
    aggregate = metric_result(grouped=False)
    candidate = sql_result(aggregate)
    candidate["rows"], candidate["row_count"] = [], 0
    with pytest.raises(SemanticError):
        assert_sql_equivalent(aggregate, candidate, load_catalog())


def test_invalid_canonical_result_is_also_a_failed_sql_cross_check():
    canonical = metric_result()
    candidate = sql_result(canonical)
    canonical["totals"]["net_sales"]["unit"] = "USD"
    with pytest.raises(SemanticError) as caught:
        assert_sql_equivalent(canonical, candidate, load_catalog())
    assert caught.value.code == "query_result_mismatch"
