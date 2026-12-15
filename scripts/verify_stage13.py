"""Real model/MCP/statistical acceptance; replay does not issue model requests."""

import argparse
import json
from functools import lru_cache
from pathlib import Path

from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.generate import local_time
from datapilot.datasets.reference import Period, build_events, grouped, selected, summarize

if __package__:
    from .verify_stage12 import main
else:
    from verify_stage12 import main

CASES = {
    "monthly_trend": (
        "local-reference",
        "查询2026年7月、8月、9月净销售额的逐月趋势。请为每个自然月分别建立一个查询步骤，保留空月份；展示相邻月变化与变化率，但不要推断原因。",
    ),
    "channel_contribution": (
        "local-reference",
        "在一个指标查询步骤内，比较2026年9月相对8月的各渠道净销售额、净额变化值、变化率及变化贡献率。核对渠道变化加总与总体一致，只陈述数值构成，不推断因果。",
    ),
    "zero_baseline": (
        "local-reference",
        "用一个查询比较2026年8月相对7月的净销售额、净额变化和变化率。基期为零时保留不可计算的事实，不改基期。",
    ),
    "negative_baseline": (
        "local-reference",
        "仅查询渠道ID=store（门店），比较2026-09-08（含）至2026-09-15（不含），相对2026-09-01（含）至2026-09-08（不含）的净销售额、变化值和变化率。两期是相邻等长7天，基期非正时不计算增长率。一个查询即可。",
    ),
    "zero_change": (
        "local-reference",
        "用一个查询对比2026年7月与6月净销售额变化，按渠道展示净额、净额变化及变化贡献率。若总变化为零，贡献率不可计算，保留该事实后结束，不换期间。",
    ),
    "east_trend": (
        "local-east",
        "分别查询2026年8月、9月净销售额，使用两个查询步骤展示两个月度观测，不查询对比指标。",
    ),
    "gap": (
        "local-reference",
        "只分别查询2026年7月和9月各自的净销售额，使用两个查询步骤；不要查询8月、不要查询比较指标。展示这两个观测以及中间未观测月份的缺口，不要补零。",
    ),
    "aov": (
        "local-reference",
        "用一个查询统计2026年9月按品类的支付商品金额、支付订单数与支付客单价，同时保留独立总体结果；订单数和客单价不能直接跨品类相加。",
    ),
}


@lru_cache(maxsize=1)
def events():
    dataset, _ = load_bundle(
        Path(__file__).resolve().parents[1] / "data/datasets/retail-v1-s20261023-n1000"
    )
    return build_events(dataset)


def month(month_number, *, org="org_reference", **filters):
    return selected(
        events(),
        Period(
            local_time(f"2026-{month_number:02d}-01"),
            local_time(f"2026-{month_number + 1:02d}-01"),
        ),
        org,
        **filters,
    )


def check_case(name, record, *, graph_version):
    result = record["result"]
    assert record["http_status"] == 200 and result["status"] == "completed", (
        name,
        result.get("error"),
    )
    e = result["evidence"]
    assert e["workflow"]["version"] == graph_version and e["workflow"]["checkpointed"] is False
    assert e["workflow"]["termination"] == "graph_terminal"
    assert len(e["model_calls"]) == 1 + len(e["completed_steps"])
    assert [c["tool"] for c in e["tool_calls"]] == ["plan_metrics", "query_metrics"] * len(
        e["completed_steps"]
    )
    assert all(c["category"] == "success" for c in e["tool_calls"])
    a = result["answer"]
    assert a["is_synthetic"] is True and a["analysis"]["causal_claims_supported"] is False
    assert a["analysis"]["hypotheses"] == [] and not a["analysis"]["shared_database_snapshot"]
    sections = [s["answer"] for s in a["sections"]]
    assert len(sections) == len(result["plan"])
    for section in sections:
        assert section["analysis"]["version"] == "datapilot-statistics-1.0.0"
        assert section["analysis"]["hypotheses"] == []
        assert section["analysis"]["causal_claims_supported"] is False
    if name in {"monthly_trend", "gap", "east_trend"}:
        series = next(s for s in a["analysis"]["series"] if s["metric"] == "net_sales")
        if name == "monthly_trend":
            assert len(sections) == 3
            assert [p["value"] for p in series["points"]] == [0, 47000, 25000]
            assert [t["growth"] for t in series["transitions"]] == [None, "-0.468085"]
            assert not series["has_incomparable_gaps"]
        elif name == "gap":
            assert len(sections) == 2 and len(series["points"]) == 2
            assert [p["value"] for p in series["points"]] == [0, 25000]
            assert series["has_incomparable_gaps"]
            assert series["transitions"][0]["change"] is None
        else:
            assert len(sections) == 2
            expected = [
                summarize(month(m, org="org_background", region_id="east"))["net_cents"]
                for m in (8, 9)
            ]
            assert [p["value"] for p in series["points"]] == expected
            assert expected[-1] == 16182960
    elif name == "channel_contribution":
        assert len(sections) == 1
        section = sections[0]["analysis"]
        c = section["contribution"]
        assert (
            section["comparison"]["current"] == 25000 and section["comparison"]["baseline"] == 47000
        )
        assert section["comparison"]["growth"] == "-0.468085"
        assert c["denominator_change"] == -22000 and c["all_groups_reconciled"]
        assert {r["dimensions"]["channel"]: r["change"] for r in c["groups"]} == {
            "mall": 8000,
            "online": -7000,
            "store": -23000,
        }
        assert {r["dimensions"]["channel"]: r["contribution"] for r in c["groups"]} == {
            "mall": "-0.363636",
            "online": "0.318182",
            "store": "1.045455",
        }
        assert c["rounded_ratio_sum"] == "1.000001" and c["rounding_residual"] == "-0.000001"
    elif name == "zero_baseline":
        assert len(sections) == 1
        c = sections[0]["analysis"]["comparison"]
        assert c["baseline"] == 0 and c["current"] == 47000 and c["growth"] is None
        assert c["growth_unavailable_reason"] == "non_positive_baseline"
    elif name == "negative_baseline":
        assert len(sections) == 1
        c = sections[0]["analysis"]["comparison"]
        assert c["baseline"] == -15000 and c["current"] == 0 and c["change"] == 15000
        assert c["growth"] is None and c["growth_unavailable_reason"] == "non_positive_baseline"
    elif name == "zero_change":
        assert len(sections) == 1
        c = sections[0]["analysis"]["contribution"]
        assert c["denominator_change"] == 0 and c["rounded_ratio_sum"] is None
        assert c["ratio_unavailable_reason"] == "zero_total_change"
    elif name == "aov":
        assert len(sections) == 1
        s = sections[0]
        expected = summarize(month(9))
        assert s["totals"]["paid_aov"]["value"] == expected["paid_aov_cny"] == "107.50"
        assert s["totals"]["paid_order_count"]["value"] == expected["paid_order_count"] == 4
        expected_groups = grouped(month(9), "category")
        for row in s["table"]["rows"]:
            source = expected_groups[row["dimensions"]["category"]]
            assert row["values"]["paid_order_count"]["value"] == source["paid_order_count"]
            assert row["values"]["paid_aov"]["value"] == source["paid_aov_cny"]
        assert "aov_uses_independent_distinct_order_total" in s["analysis"]["checks"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--resume", action="store_true")
    parser.add_argument("--case", choices=CASES)
    try:
        main(
            parser.parse_args(),
            stage="13",
            report_name="statistics",
            cases=CASES,
            verifier=check_case,
        )
    except Exception as exc:
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}), flush=True)
        raise SystemExit(1) from None
