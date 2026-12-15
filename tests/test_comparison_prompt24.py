"""Comparison tool capability contract; no database, service or model calls."""

import json
from datetime import date

import pytest

from datapilot.analysis.statistics import prepare_request
from datapilot.model.contracts import MAX_BODY_BYTES, MODEL, PRICE_VERSION, PROMPT_VERSION
from datapilot.model.planning import PLAN_PROMPT_VERSION, planning_body
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import QueryRequest


@pytest.mark.parametrize("phase", ["initial", "review"])
def test_prompt_explains_combined_comparison_and_preserves_staged_analysis_exceptions(
    gateway_scope, phase
):
    context = {"phase": phase, "approved_steps": [], "observations": []}
    body = planning_body("比较已明确期间的经营指标", gateway_scope, date(2026, 10, 23), context)
    system = body["input"]["messages"][0]["content"]
    assert "同一个带comparison的query_metrics请求可同时选择本期基础指标" in system
    assert "基础指标对应period本期，派生指标使用comparison基期" in system
    assert "基期净额由同一规范查询的current减change得到" in system
    assert "优先一个query_metrics包含本期基础指标和所需比较指标" in system
    assert "这不代表已返回基期支付额、退款额、去重订单数或客单价" in system
    assert "用户明确要求分步骤独立取证、不同期间序列、不同分组或筛选" in system
    assert "根据真实观察追加查询" in system
    assert "不得为合并查询改写已批准计划或忽略这些要求" in system
    assert json.loads(body["input"]["messages"][1]["content"])["execution_context"] == context
    assert len(json.dumps(body, ensure_ascii=False).encode("utf-8")) <= MAX_BODY_BYTES


@pytest.mark.parametrize(
    "basis,start,end",
    [
        ("previous_period", "2026-08-01", "2026-09-01"),
        ("year_over_year", "2025-09-01", "2025-10-01"),
    ],
)
def test_published_planner_accepts_basic_and_derived_metrics_in_one_comparison_request(
    gateway_scope, basis, start, end
):
    catalog = load_catalog()
    metrics = (
        "paid_amount",
        "refund_amount",
        "net_sales",
        "paid_order_count",
        "paid_aov",
        "net_sales_change",
        "net_sales_growth",
        "net_sales_contribution",
    )
    request = QueryRequest(
        catalog_version=catalog.version,
        metrics=metrics,
        period={"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        comparison={
            "basis": basis,
            "period": {"kind": "calendar_month", "start": start, "end": end},
        },
        group_by=["channel"],
        filters=[{"dimension": "region", "values": ["east"]}],
    )
    canonical = prepare_request(request, gateway_scope, catalog)
    assert canonical.metrics == metrics
    assert canonical.comparison.basis == basis
    assert canonical.group_by == ("channel",) and canonical.filters[0].values == ("east",)


def test_new_planning_profile_keeps_same_proposal_model_and_price():
    assert PLAN_PROMPT_VERSION == "datapilot-task-plan-v11"
    assert PROMPT_VERSION == "datapilot-proposal-v5"
    assert MODEL == "qwen-plus-2025-12-01"
    assert PRICE_VERSION == "beijing-qwen-plus-2025-12-01-2026-10-23"
