"""Calendar closure contract and existing period/UTC behavior; no NLP execution claim."""

import json
from datetime import date

import pytest

from datapilot.analysis.plans import PlanState
from datapilot.model.contracts import MAX_BODY_BYTES, Proposal, request_body
from datapilot.model.planning import PLAN_PROMPT_VERSION, planning_body
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import PeriodSpec, QueryRequest
from datapilot.semantic.planner import plan_query, utc_bounds


@pytest.mark.parametrize("phase", ["initial", "review"])
def test_temporal_prompt_defines_inclusive_day_conversion_and_half_open_exceptions(
    gateway_scope, phase
):
    body = planning_body(
        "查询明确期间的净销售额",
        gateway_scope,
        date(2026, 7, 9),
        {"phase": phase, "approved_steps": [], "observations": []},
    )
    system = body["input"]["messages"][0]["content"]
    for rule in (
        "在业务时区按日历给末日加一个自然日作为end",
        "不是跳过周末节假日",
        "保持该end，不得再加一天",
        "下月1日已经是排他边界，不得再加一天",
        "reference_date仅用于解析今天、昨天、上月等相对日历",
        "end=2026-07-10",
        "end=2024-03-01",
        "end=2027-01-01",
        "比较两期都要分别按是否包含末日规范化",
        "同比闰日无法合法对齐",
        "应clarify，不擅自改日或缩短期间",
    ):
        assert rule in system
    user = json.loads(body["input"]["messages"][1]["content"])
    assert user["reference_date"] == "2026-07-09"
    assert len(json.dumps(body, ensure_ascii=False).encode("utf-8")) <= MAX_BODY_BYTES


def test_shared_period_schema_exposes_closure_to_single_and_planning_requests(gateway_scope):
    proposal = request_body("明确期间净销售额", gateway_scope, date(2026, 7, 9), "intent")
    planning = planning_body("明确期间净销售额", gateway_scope, date(2026, 7, 9), {})
    for body in (proposal, planning):
        schema = json.loads(body["input"]["messages"][1]["content"])["schema"]
        properties = schema["$defs"]["PeriodSpec"]["properties"]
        assert properties["start"]["type"] == properties["end"]["type"] == "string"
        assert properties["end"]["format"] == "date"
        assert "包含该日" in properties["start"]["description"]
        assert "排他结束日期" in properties["end"]["description"]
        assert "不重复加一天" in properties["end"]["description"]
    assert (
        Proposal.model_json_schema()["$defs"]["PeriodSpec"]
        == (PlanState.model_json_schema()["$defs"]["PeriodSpec"])
    )


@pytest.mark.parametrize(
    "kind,start,end,utc_start,utc_end",
    [
        (
            "date_range",
            "2026-06-30",
            "2026-07-02",
            "2026-06-29T16:00:00+00:00",
            "2026-07-01T16:00:00+00:00",
        ),
        (
            "date_range",
            "2024-02-28",
            "2024-03-01",
            "2024-02-27T16:00:00+00:00",
            "2024-02-29T16:00:00+00:00",
        ),
        (
            "date_range",
            "2026-12-31",
            "2027-01-01",
            "2026-12-30T16:00:00+00:00",
            "2026-12-31T16:00:00+00:00",
        ),
        (
            "calendar_month",
            "2026-12-01",
            "2027-01-01",
            "2026-11-30T16:00:00+00:00",
            "2026-12-31T16:00:00+00:00",
        ),
        (
            "month_to_date",
            "2026-07-01",
            "2026-07-10",
            "2026-06-30T16:00:00+00:00",
            "2026-07-09T16:00:00+00:00",
        ),
        (
            "date_range",
            "2026-07-01",
            "2026-08-01",
            "2026-06-30T16:00:00+00:00",
            "2026-07-31T16:00:00+00:00",
        ),
    ],
)
def test_existing_planner_and_utc_helper_preserve_already_normalized_exclusive_dates(
    gateway_scope, kind, start, end, utc_start, utc_end
):
    catalog = load_catalog()
    period = PeriodSpec(kind=kind, start=start, end=end)
    request = QueryRequest(catalog_version=catalog.version, metrics=["net_sales"], period=period)
    canonical = plan_query(request, gateway_scope, catalog).request
    assert canonical.period.model_dump(mode="json") == {"kind": kind, "start": start, "end": end}
    first, last = utc_bounds(canonical.period, catalog)
    assert first.isoformat() == utc_start and last.isoformat() == utc_end


def test_comparison_uses_both_explicit_half_open_periods_and_rejects_invalid_leap_alignment(
    gateway_scope,
):
    catalog = load_catalog()
    request = QueryRequest(
        catalog_version=catalog.version,
        metrics=["net_sales_change"],
        period={"kind": "date_range", "start": "2026-07-01", "end": "2026-07-03"},
        comparison={
            "basis": "previous_period",
            "period": {
                "kind": "date_range",
                "start": "2026-06-29",
                "end": "2026-07-01",
            },
        },
    )
    assert plan_query(request, gateway_scope, catalog).request == request
    invalid = request.model_copy(
        update={
            "period": PeriodSpec(kind="date_range", start="2024-02-29", end="2024-03-01"),
            "comparison": request.comparison.model_copy(
                update={
                    "basis": "year_over_year",
                    "period": PeriodSpec(kind="date_range", start="2023-02-28", end="2023-03-01"),
                }
            ),
        }
    )
    with pytest.raises(SemanticError) as caught:
        plan_query(invalid, gateway_scope, catalog)
    assert caught.value.code == "incomparable_periods"


def test_temporal_profile_version_is_v10():
    assert PLAN_PROMPT_VERSION == "datapilot-task-plan-v11"
