"""Pinned new numerical questions, independent Python facts, and dependency hard gates."""

import hashlib
import json
from copy import deepcopy

import pytest
from pydantic import ValidationError
from test_evaluation_core import observation, report_for

from datapilot.acceptance import (
    AcceptanceSuite,
    dependency_contract_matches,
    load_reference,
    load_suite,
    score_acceptance_case,
    suite_sha256,
)
from datapilot.acceptance.cases import DEFAULT_SUITE, PUBLISHED_SUITE_SHA256, _transition
from datapilot.evaluation.suite import request_key
from datapilot.semantic.catalog import digest

# Frozen same-scope/full-request-sequence identities of the 18 disk-audited numerical
# historical tasks; these contain no runtime IDs, credentials, or claimed new runs.
HISTORICAL_TASK_KEYS = {
    "038db11a8c5dc9011d14499eb4c6eb32fe90037b47660c85deb436c3f800731f",
    "03b93471605d5e71b540985496aa6b5c7e8da8fadc738db7372679d10cebf8fa",
    "1bc60af228334aea20824d2cf2163e257a8f7783fc46dc44e947ce2bd7094a14",
    "22918bc3d1f5cd267e9a791dc1c82932768de0e7119abb7143c1b28a79c2e70c",
    "2f3636ce8574542f6c2e44f24f7f3360b377421052662c6c7715430eb8f77e0e",
    "3905023350214593f3ce2de141f1ef1a0474c7af41261034a17f6c0b39af4776",
    "39f1b68f8c482bf0a38e61822de50bfc81aa5ad23ac5be0fe35420775be39271",
    "407d63c639273597bcffd75ab124033603311d151754018918b76d8034aaad12",
    "57b754bc986515f4d176f8cbcc4c39e6960292430137ef7c3e628308b12deede",
    "5e5b932a98abe85d82628121b699c7b5d87d2347320fccd30da870861ce16e6b",
    "65862bb26c008ec32c634e3192072aaf04f61fb5f87337bc3aacef8d26f6262e",
    "819b723ae4cbae10c26c725ce456e2e4279d90b670247e1fde21d6d7f1af93e8",
    "93442e1eec5137db70ca0076bf7dbfb51cddef5849b5ed92647e49213ee14b16",
    "938aee2def2671cef7f39ce26a0355697514d934032d0581eaefac709a125e8b",
    "94b3b9db8d1f7705b1f35bd6e4750771cda0a3b7fa0de994b1fa8d49e62584bb",
    "a5c8c998c8380496fbdb234c88ce27d62aa411add0ed99bcb091eae965031521",
    "ad54440386e658599020e873f9d28f1da91966b8cd2696bf153f2ca462af1fa3",
    "e52ddc9c181cfb3ca9d13956c397790ee3659c5d97c77e17a37a397410150ac6",
}


@pytest.fixture(scope="module")
def suite():
    return load_suite()


@pytest.fixture(scope="module")
def reference(suite):
    return load_reference(suite)


def test_frozen_numerical_denominator_and_historical_uniqueness(suite):
    assert suite_sha256(suite) == PUBLISHED_SUITE_SHA256
    assert suite.reference_date.isoformat() == "2026-10-29"
    assert suite.reference_date_policy == "fixed_business_reference_not_execution_date"
    assert len(suite.cases) == 12
    assert sum(c.min_steps == 2 for c in suite.cases) == 4
    assert sum(c.require_report for c in suite.cases) == 5
    assert all(c.expected_status == "completed" for c in suite.cases)
    assert suite.limits.max_cost_micro_cny * len(suite.cases) == 3_000_000
    keys = {
        digest(
            {
                "principal_id": c.principal_id,
                "org_id": c.org_id,
                "requests": [request_key(r, c.mandatory_filters) for r in c.expected_requests],
            }
        )
        for c in suite.cases
    }
    assert len(keys) == 12
    assert not keys & HISTORICAL_TASK_KEYS


def values(reference, case_id, index=0):
    return {name: cell["value"] for name, cell in reference[case_id][index]["totals"].items()}


def test_handwritten_business_values_and_independent_order_totals(reference):
    assert values(reference, "sep_store_core") == {
        "paid_amount": 7000,
        "refund_amount": 15000,
        "net_sales": -8000,
        "paid_order_count": 1,
        "paid_aov": "70.00",
    }
    assert values(reference, "sep_category_refunds") == {
        "refund_amount": 18000,
        "net_sales": 25000,
    }
    assert values(reference, "aug_sep_distinct_aov") == {
        "paid_amount": 90000,
        "paid_order_count": 6,
        "paid_aov": "150.00",
    }
    # ref-a pays in both months and spans two historical categories: neither monthly
    # counts (3+4) nor category counts are the independent interval order total (6).
    grouped = reference["aug_sep_distinct_aov"][0]["rows"]
    assert sum(row["values"]["paid_order_count"]["value"] for row in grouped) > 6
    assert values(reference, "cross_month_core", 0) == {
        "paid_amount": 30000,
        "refund_amount": 0,
        "net_sales": 30000,
        "paid_order_count": 1,
        "paid_aov": "300.00",
    }
    assert values(reference, "cross_month_core", 1) == {
        "paid_amount": 16000,
        "refund_amount": 0,
        "net_sales": 16000,
        "paid_order_count": 2,
        "paid_aov": "80.00",
    }


def test_empty_period_and_non_positive_baseline_oracle(reference):
    assert values(reference, "july_empty_core") == {
        "paid_amount": 0,
        "refund_amount": 0,
        "net_sales": 0,
        "paid_order_count": 0,
        "paid_aov": None,
    }
    assert reference["july_empty_core"][0]["rows"] == []
    assert reference["aug_mall_zero_aov"][0]["totals"]["paid_aov"] == {
        "value": None,
        "unit": "CNY",
        "unavailable_reason": "no_paid_orders",
    }
    assert reference["aug_year_over_year"][0]["totals"]["net_sales_growth"] == {
        "value": None,
        "unit": "ratio",
        "unavailable_reason": "non_positive_baseline",
    }


@pytest.mark.parametrize("index", range(12))
def test_full_synthetic_contract_with_real_rendering(suite, reference, index):
    # This validates grading/rendering only; it is deliberately labelled synthetic,
    # and cannot be counted as the actual paid-model acceptance.
    case = suite.cases[index]
    result, scope = observation(case, reference)
    for before, after in case.expected_dependencies:
        result["plan"][after]["depends_on"] = [result["plan"][before]["step_id"]]
    report = report_for(result, scope) if case.require_report else None
    score = score_acceptance_case(
        case, result, reference=reference[case.id], scope=scope, report=report
    )
    assert score.passed, score
    if case.id == "july_empty_core":
        assert report is not None
        assert all(item["size"] > 0 for item in report["manifest"]["files"])


def test_dependency_is_matched_by_request_and_cannot_be_omitted(suite, reference):
    case = next(c for c in suite.cases if c.expected_dependencies)
    result, scope = observation(case, reference)
    report = report_for(result, scope)
    score = score_acceptance_case(
        case, result, reference=reference[case.id], scope=scope, report=report
    )
    assert not score.passed
    assert "dependencies_failed" in score.failures
    result["plan"][0]["step_id"] = "s8"
    result["plan"][1]["step_id"] = "s5"
    result["plan"][1]["depends_on"] = ["s8"]
    result["plan"].reverse()
    assert dependency_contract_matches(case, result)
    result["plan"][1]["depends_on"] = ["s5"]
    assert not dependency_contract_matches(case, result)


@pytest.mark.parametrize("change", ["question", "request", "reference_date", "budget"])
def test_changed_fixture_rejected(tmp_path, change):
    raw = json.loads(DEFAULT_SUITE.read_text(encoding="utf-8"))
    if change == "question":
        raw["cases"][0]["question"] += " 新增文字"
    elif change == "request":
        raw["cases"][0]["expected_requests"][0]["metrics"].pop()
    elif change == "reference_date":
        raw["reference_date"] = "2026-10-31"
    else:
        raw["limits"]["max_cost_micro_cny"] = 500000
    target = tmp_path / "changed.json"
    target.write_text(json.dumps(raw, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(ValueError):
        load_suite(target)


def test_non_numeric_or_duplicate_tasks_rejected(suite):
    raw = suite.model_dump(mode="json")
    raw["cases"][0]["expected_status"] = "unsupported"
    raw["cases"][0]["expected_requests"] = []
    raw["cases"][0]["require_report"] = False
    with pytest.raises(ValidationError):
        AcceptanceSuite.model_validate(raw)
    raw = suite.model_dump(mode="json")
    duplicate = deepcopy(raw["cases"][0])
    duplicate["id"] = "different_name_same_task"
    raw["cases"][1] = duplicate
    with pytest.raises(ValidationError, match="duplicate numerical acceptance task"):
        AcceptanceSuite.model_validate(raw)


def test_question_and_request_hashes_are_explicit(suite):
    for case in suite.cases:
        assert case.question_sha256 == hashlib.sha256(case.question.encode("utf-8")).hexdigest()
        assert case.request_sequence_sha256 == digest(
            [r.model_dump(mode="json") for r in case.expected_requests]
        )


@pytest.mark.parametrize("mutation", ["decimal_change", "gap_flag", "point_source", "filter_scope"])
def test_global_statistics_tampering_is_rejected(suite, reference, mutation):
    case = next(c for c in suite.cases if c.id == "monthly_core")
    result, scope = observation(case, reference)
    report = report_for(result, scope)
    if mutation == "decimal_change":
        series = next(
            s for s in result["answer"]["analysis"]["series"] if s["metric"] == "paid_aov"
        )
        series["transitions"][0]["change"] = "-49.16"
    elif mutation == "gap_flag":
        result["answer"]["analysis"]["series"][0]["has_incomparable_gaps"] = True
    elif mutation == "point_source":
        result["answer"]["analysis"]["series"][0]["points"][0]["evidence"][0]["step_id"] = "s99"
    else:
        result["answer"]["analysis"]["series"][0]["filters"] = [
            {"dimension": "region", "values": ["east"]}
        ]
    score = score_acceptance_case(
        case, result, reference=reference[case.id], scope=scope, report=report
    )
    assert not score.passed
    assert "statistics_failed" in score.failures


@pytest.mark.parametrize(
    "base,current,change,reason",
    [
        ("156.67", "107.50", "-49.17", None),
        (None, "107.50", None, "missing_value"),
        ("0.00", "107.50", "107.50", None),
        ("-1.00", "107.50", "108.50", None),
    ],
)
def test_global_decimal_null_and_non_positive_transitions(base, current, change, reason):
    previous = {
        "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
        "value": base,
    }
    now = {
        "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        "value": current,
    }
    actual = _transition(previous, now, "CNY")
    assert actual["change"] == change
    assert actual["reason"] == reason
    if base in {"0.00", "-1.00"}:
        assert actual["growth"] is None
        assert actual["growth_unavailable_reason"] == "non_positive_baseline"


def test_global_nonadjacent_range_preserves_incomparability():
    previous = {
        "period": {"kind": "date_range", "start": "2026-08-31", "end": "2026-09-02"},
        "value": 30000,
    }
    now = {
        "period": {"kind": "date_range", "start": "2026-09-30", "end": "2026-10-02"},
        "value": 16000,
    }
    assert _transition(previous, now, "CNY_cent") == {
        "comparable": False,
        "reason": "incomparable_periods",
        "change": None,
        "growth": None,
        "direction": "not_comparable",
    }
