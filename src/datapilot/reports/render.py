"""Deterministic offline reports over authenticated, frozen canonical evidence only."""

import base64
import csv
import hashlib
import io
import re
from datetime import UTC, datetime
from decimal import Decimal, localcontext
from html import escape
from uuid import UUID

from datapilot.analysis.answer import REASONS, _display
from datapilot.charts import build_charts, verify_completed_source
from datapilot.charts.models import ChartBundle
from datapilot.reports.models import (
    CSV_POLICY,
    FILE_LIMITS,
    LEGACY_VERSION,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    MEDIA_TYPES,
    SUPPORTED_VERSIONS,
    VERSION,
    RenderedFile,
    RenderedReport,
    canonical_bytes,
)
from datapilot.reports.svg import render_svg
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

LEGACY_CSS = """*{box-sizing:border-box}
html{color:#152b43;
background:#f1f5fa;
font-family:Arial,"Microsoft YaHei",sans-serif;
font-size:15px;
line-height:1.7}
body{margin:0}
main{max-width:1120px;
margin:auto;
padding:44px 32px}
header{border-top:7px solid #245bc1;
padding:24px 0;
border-bottom:1px solid #b9c9df}
h1{font-size:32px;
line-height:1.25;
margin:8px 0 20px}
h2{font-size:23px;
margin:38px 0 16px}
h3{font-size:18px;
margin:24px 0 10px}
h4{font-size:16px;
margin:12px 0}
p{margin:10px 0}
.eyebrow{font-size:12px;
letter-spacing:2px;
color:#245bc1;
font-weight:700}
.tag{display:inline-block;
border:1px solid #197c75;
color:#197c75;
padding:2px 9px;
font-size:12px}
.meta,.note{color:#516780;
font-size:13px;
overflow-wrap:anywhere}
.notice{border-left:4px solid #197c75;
padding:12px 18px;
background:#e8f1f4}
.summary{display:grid;
grid-template-columns:repeat(3,minmax(0,1fr));
gap:0;
border:1px solid #c9d6e6;
background:white}
.fact{padding:18px 20px;
border-right:1px solid #c9d6e6;
overflow-wrap:anywhere}
.fact strong{display:block;
font-size:24px;
color:#245bc1}
.fact small{display:block;
color:#516780}
.scroll{overflow:auto;
max-width:100%;
border:1px solid #d9e2ee;
background:white}
table{border-collapse:collapse;
min-width:620px;
width:100%;
font-size:13px}
th,td{text-align:left;
vertical-align:top;
border-bottom:1px solid #e0e7f0;
padding:9px 12px;
overflow-wrap:anywhere}
thead{background:#eaf0f8}
th{font-weight:600}
.number{font-family:Consolas,monospace;
text-align:right;
white-space:nowrap}
a{color:#245bc1;
text-underline-offset:3px}
a:focus-visible,.scroll:focus-visible{outline:3px solid #197c75;
outline-offset:3px}
figure{margin:22px 0;
padding:18px;
background:#fff;
border:1px solid #c9d6e6}
.plot{display:block;
width:100%;
max-width:100%;
overflow:visible}
figcaption{font-size:12px;
color:#516780;
overflow-wrap:anywhere}
code{font-family:Consolas,monospace;
font-size:12px;
overflow-wrap:anywhere}
details{margin:16px 0}
summary{cursor:pointer;
color:#245bc1}
footer{margin-top:40px;
padding-top:20px;
border-top:1px solid #b9c9df}
.evidence{scroll-margin-top:20px}
caption{text-align:left;
padding:10px 12px;
font-weight:600}
dl{display:grid;
grid-template-columns:140px minmax(0,1fr);
gap:7px 14px}
dt{color:#516780}
dd{margin:0;
overflow-wrap:anywhere}
@media(max-width:600px){main{padding:24px 14px}
h1{font-size:27px}
.summary{grid-template-columns:1fr}
.fact{border-right:0;
border-bottom:1px solid #c9d6e6}
figure{padding:12px 8px}
dl{grid-template-columns:1fr;
gap:2px}
dd{margin-bottom:12px}
}
@media print{html{background:white}
main{padding:10px;
max-width:none}
.scroll{overflow:visible}
table{min-width:0;
font-size:10px}
.plot{max-width:100%}
figure{break-inside:avoid}
a{color:#152b43}
}
"""
CSS = (
    LEGACY_CSS
    + """.summary{grid-template-columns:repeat(auto-fit,minmax(min(220px,100%),1fr));
margin-top:18px}
.fact:last-child{border-right:0}
.fact strong{font-size:26px;line-height:1.45;margin:8px 0}
.verification{padding:12px 16px;border:1px solid #c9d6e6;background:#fff}
.verification>summary{font-weight:600}
figure details{font-size:12px;border-top:1px solid #e0e7f0;padding-top:8px}
.source-ref{margin:0;font-size:12px}
@media(max-width:600px){.fact{padding:16px}.fact:last-child{border-bottom:0}}
"""
)


def css_for_version(version):
    if version not in SUPPORTED_VERSIONS:
        _fail("report_version_unavailable")
    return LEGACY_CSS if version == LEGACY_VERSION else CSS


def csp_for_version(version):
    style_hash = base64.b64encode(hashlib.sha256(css_for_version(version).encode("utf-8")).digest())
    return (
        "default-src 'none'; script-src 'none'; style-src 'sha256-"
        + style_hash.decode("ascii")
        + "'; img-src 'none'; font-src 'none'; connect-src 'none'; object-src 'none'; "
        "base-uri 'none'; form-action 'none'"
    )


STYLE_HASH = base64.b64encode(hashlib.sha256(CSS.encode("utf-8")).digest()).decode("ascii")
CSP = csp_for_version(VERSION)
CSV_HEADERS = (
    "evidence_id",
    "query_id",
    "result_sha256",
    "step_id",
    "plan_id",
    "component",
    "metric",
    "unit",
    "period",
    "dimensions",
    "filters",
    "exact_value",
    "unavailable_reason",
    "display",
    "exact_text",
    "source_path",
    "source_refs",
    "baseline_period",
)
EXACT = re.compile(r"-?(?:0|[1-9][0-9]{0,39})(?:\.[0-9]{1,30})?\Z")
BIDI = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def _fail(code="report_render_invalid"):
    raise SemanticError(code, "报告来源、数值或产物大小未通过核验", status=409) from None


def visible(value) -> str:
    """Display representation only: original canonical text remains in evidence JSON."""
    return "".join(
        f"\\u{ord(char):04x}" if ord(char) < 32 or ord(char) == 127 or char in BIDI else char
        for char in str(value)
    )


def _e(value):
    return escape(visible(value), quote=True)


DIMENSION_LABELS = {"channel": "渠道", "region": "地区", "category": "历史品类"}
UNIT_LABELS = {"CNY_cent": "分", "CNY": "元", "orders": "单", "ratio": "比例"}
PERIOD_LABELS = {"calendar_month": "自然月", "date_range": "日期范围", "month_to_date": "月初至今"}
CHART_LABELS = {
    "grouped_bar": "分组条形图",
    "period_comparison": "本期与基期对比图",
    "contribution_bar": "变化贡献图",
    "time_series": "期间趋势图",
}
SERIES_LABELS = {"value": "观测值", "current": "本期", "baseline": "基期"}
COMPONENT_LABELS = {
    "total": "总体汇总",
    "group": "分组观测",
    "comparison_current": "本期净额",
    "comparison_baseline": "基期净额",
    "comparison_change": "净额变化",
    "comparison_growth": "净额变化率",
    "contribution_current": "分组本期净额",
    "contribution_baseline": "分组基期净额",
    "contribution_change": "分组变化额",
    "contribution_contribution": "分组变化贡献率",
    "contribution_denominator_change": "总体变化额",
    "contribution_rounded_ratio_sum": "贡献率舍入合计",
    "contribution_rounding_residual": "舍入尾差",
    "series_point": "期间观测",
    "transition_change": "相邻变化额",
    "transition_growth": "相邻变化率",
}


def _period_label(period):
    return (
        period["start"]
        + " 至 "
        + period["end"]
        + "（结束不含，"
        + PERIOD_LABELS[period["kind"]]
        + "）"
    )


def _dimension_label(dimensions):
    return (
        "；".join(DIMENSION_LABELS[key] + "：" + value for key, value in dimensions.items())
        or "总体"
    )


def _filter_label(filters):
    return (
        "；".join(
            DIMENSION_LABELS[item["dimension"]] + "：" + "、".join(item["values"])
            for item in filters
        )
        or "无额外筛选（仍受授权范围约束）"
    )


def _reason_label(reason):
    if not reason:
        return ""
    return REASONS.get(
        reason,
        {
            "missing_value": "相邻观测存在缺失值",
            "comparison_period_invalid": "相邻期间不满足可比条件",
        }.get(reason, "相邻期间不满足可比条件或缺少可用值"),
    )


def _business_display(entry):
    return (
        entry["display"]
        if entry["exact_value"] is not None
        else "不可计算：" + _reason_label(entry["unavailable_reason"])
    )


def _details(content, title="核验来源"):
    return "<details><summary>" + _e(title) + "</summary>" + content + "</details>"


def csv_text(value) -> str:
    # Apply to every text cell, so whitespace/full-width prefix tricks cannot bypass it.
    return "'" + visible(value)


def _exact(value):
    if value is None:
        return None
    if type(value) not in {int, str}:
        _fail()
    text = str(value)
    if not EXACT.fullmatch(text) or not Decimal(text).is_finite():
        _fail()
    return text


def _display_report(value, unit, reason):
    if value is None and not reason:
        _fail("report_numeric_provenance_invalid")
    if value is None and reason not in REASONS:
        explanation = {
            "missing_value": "相邻观测存在缺失值",
            "comparison_period_invalid": "相邻观测期间不可比",
        }.get(reason, "相邻观测不可比或缺少可用值")
        return "不可计算：" + explanation + "（" + reason + "）"
    return _display({"value": value, "unit": unit, "unavailable_reason": reason})["display"]


def _json(value):
    return canonical_bytes(value).decode("utf-8")


def _pointer(value):
    return str(value).replace("~", "~0").replace("/", "~1")


def _created(value):
    parsed = datetime.fromisoformat(value) if isinstance(value, str) else value
    if not isinstance(parsed, datetime) or parsed.tzinfo is None or parsed.utcoffset() is None:
        _fail()
    return parsed.astimezone(UTC).isoformat()


def _canonical(result, verified):
    calls = result["evidence"].get("tool_calls", [])
    if not isinstance(calls, list) or len(calls) > 64:
        _fail()
    tool_refs = []
    for item in calls:
        if not isinstance(item, dict) or not isinstance(item.get("tool"), str):
            _fail()
        if not re.fullmatch(r"[a-z][a-z0-9_]{0,63}", item["tool"]):
            _fail()
        ref = {"tool": item["tool"]}
        for key in ("client_call_id", "server_call_id"):
            value = item.get(key)
            if value is not None and (not isinstance(value, str) or str(UUID(value)) != value):
                _fail()
            ref[key] = value
        tool_refs.append(ref)
    return {
        "query_id": result["query_id"],
        "kind": "multi_step_analysis",
        "status": "completed",
        "plan": [step.model_dump(mode="json") for step in verified.steps],
        "answer": {
            "sections": [
                {"step_id": step.step_id, "answer": verified.answers[step.step_id]}
                for step in verified.steps
            ],
            "analysis": verified.statistics,
            "is_synthetic": True,
        },
        "evidence": {
            "completed_steps": [step.step_id for step in verified.steps],
            "result_digests": {
                step.step_id: digest(verified.answers[step.step_id]) for step in verified.steps
            },
            **verified.source.model_dump(mode="json"),
            "tool_call_refs": tool_refs,
            "tool_call_metadata_sha256": digest(calls),
        },
    }


def _index(canonical, verified, result_sha256):
    entries = []

    def add(
        step,
        path,
        component,
        metric,
        unit,
        value,
        reason=None,
        dimensions=None,
        period=None,
        *,
        source_refs=None,
        baseline_period=None,
        filters=None,
    ):
        exact = _exact(value)
        request = step.request.model_dump(mode="json")
        entry = {
            "evidence_id": "n-" + digest([canonical["query_id"], path]),
            "query_id": canonical["query_id"],
            "result_sha256": result_sha256,
            "step_id": step.step_id,
            "plan_id": verified.answers[step.step_id]["provenance"]["plan_id"],
            "component": component,
            "metric": metric,
            "unit": unit,
            "period": period or request["period"],
            "dimensions": dimensions or {},
            "filters": request["filters"] if filters is None else filters,
            "exact_value": exact,
            "unavailable_reason": reason,
            "display": _display_report(value, unit, reason),
            "source_path": path,
            "source_refs": source_refs
            or [
                {
                    "step_id": step.step_id,
                    "plan_id": verified.answers[step.step_id]["provenance"]["plan_id"],
                    "component": (
                        "baseline_inferred"
                        if component.endswith("_baseline")
                        else "change"
                        if "change" in component or "contribution" in component
                        else "group"
                        if dimensions
                        else "current"
                    ),
                }
            ],
            "baseline_period": baseline_period,
        }
        entries.append(entry)

    for section_no, step in enumerate(verified.steps):
        answer = verified.answers[step.step_id]
        base = f"/canonical_result/answer/sections/{section_no}/answer"
        for metric, cell in answer["totals"].items():
            add(
                step,
                base + "/totals/" + _pointer(metric) + "/value",
                "total",
                metric,
                cell["unit"],
                cell["value"],
                cell["unavailable_reason"],
            )
        for row_no, row in enumerate(answer["table"]["rows"]):
            for metric, cell in row["values"].items():
                add(
                    step,
                    base + f"/table/rows/{row_no}/values/" + _pointer(metric) + "/value",
                    "group",
                    metric,
                    cell["unit"],
                    cell["value"],
                    cell["unavailable_reason"],
                    row["dimensions"],
                )
        comparison = answer["analysis"]["comparison"]
        if comparison["available"]:
            for key in ("current", "baseline", "change", "growth"):
                add(
                    step,
                    base + "/analysis/comparison/" + key,
                    "comparison_" + key,
                    "net_sales_growth" if key == "growth" else "net_sales",
                    "ratio" if key == "growth" else "CNY_cent",
                    comparison[key],
                    comparison["growth_unavailable_reason"] if key == "growth" else None,
                    period=(
                        step.request.comparison.period.model_dump(mode="json")
                        if key == "baseline"
                        else None
                    ),
                )
        contribution = answer["analysis"]["contribution"]
        if contribution["available"]:
            for row_no, row in enumerate(contribution["groups"]):
                for key in ("current", "baseline", "change", "contribution"):
                    add(
                        step,
                        base + f"/analysis/contribution/groups/{row_no}/" + key,
                        "contribution_" + key,
                        (
                            "net_sales_contribution"
                            if key == "contribution"
                            else "net_sales_change"
                            if key == "change"
                            else "net_sales"
                        ),
                        "ratio" if key == "contribution" else "CNY_cent",
                        row[key],
                        contribution["ratio_unavailable_reason"] if key == "contribution" else None,
                        row["dimensions"],
                        period=(
                            step.request.comparison.period.model_dump(mode="json")
                            if key == "baseline"
                            else None
                        ),
                    )
            for key in ("denominator_change", "rounded_ratio_sum", "rounding_residual"):
                add(
                    step,
                    base + "/analysis/contribution/" + key,
                    "contribution_" + key,
                    "net_sales_change" if key == "denominator_change" else key,
                    "CNY_cent" if key == "denominator_change" else "ratio",
                    contribution[key],
                    contribution["ratio_unavailable_reason"] if contribution[key] is None else None,
                )
    steps_by_id = {step.step_id: step for step in verified.steps}

    def primary_step(point):
        refs = point["evidence"]
        current = next((ref for ref in refs if ref["component"] == "current"), refs[0])
        return steps_by_id[current["step_id"]]

    for series_no, series in enumerate(verified.statistics["series"]):
        base = f"/canonical_result/answer/analysis/series/{series_no}"
        for point_no, point in enumerate(series["points"]):
            step = primary_step(point)
            reason = (
                verified.answers[step.step_id]["totals"][series["metric"]]["unavailable_reason"]
                if point["value"] is None
                else None
            )
            add(
                step,
                base + f"/points/{point_no}/value",
                "series_point",
                series["metric"],
                series["unit"],
                point["value"],
                reason,
                period=point["period"],
                source_refs=point["evidence"],
                filters=series["filters"],
            )
        for transition_no, transition in enumerate(series["transitions"]):
            previous, current = series["points"][transition_no : transition_no + 2]
            # These are recorded references to both operands, not a second computation.
            source_refs = list(
                {
                    (ref["step_id"], ref["plan_id"], ref["component"]): ref
                    for ref in [*previous["evidence"], *current["evidence"]]
                }.values()
            )
            for key in ("change", "growth"):
                reason = transition["reason"]
                if key == "growth" and reason is None:
                    reason = transition["growth_unavailable_reason"]
                add(
                    primary_step(current),
                    base + f"/transitions/{transition_no}/" + key,
                    "transition_" + key,
                    series["metric"],
                    "ratio" if key == "growth" else series["unit"],
                    transition[key],
                    reason,
                    period=current["period"],
                    baseline_period=previous["period"],
                    source_refs=source_refs,
                    filters=series["filters"],
                )
    return entries


def _csv(entries):
    output = io.StringIO(newline="")
    writer = csv.writer(output, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerow(CSV_HEADERS)
    for entry in entries:
        row = []
        for key in CSV_HEADERS:
            if key == "exact_value":
                row.append(entry[key] if entry[key] is not None else "")
            elif key == "exact_text":
                row.append(csv_text(entry["exact_value"] or ""))
            else:
                value = entry.get(key)
                row.append(
                    csv_text(
                        _json(value)
                        if isinstance(value, (dict, list))
                        else ("" if value is None else value)
                    )
                )
        writer.writerow(row)
    return b"\xef\xbb\xbf" + output.getvalue().encode("utf-8")


def _table(entries, caption, *, evidence_ids=False, readable=False, metric_titles=None):
    rows = []
    for item in entries:
        identity = _e(item["evidence_id"])
        numeric = _e(item["exact_value"] if item["exact_value"] is not None else "不可计算")
        value = numeric if evidence_ids else f'<a href="#{identity}">{numeric}</a>'
        rows.append(
            (f'<tr id="{identity}" class="evidence">' if evidence_ids else "<tr>")
            + f'<th scope="row">{_e(item["step_id"])} · '
            + _e(
                (metric_titles or {}).get(
                    item["metric"], COMPONENT_LABELS.get(item["component"], item["metric"])
                )
                if readable
                else item["metric"]
            )
            + "</th>"
            + "<td>"
            + _e(COMPONENT_LABELS[item["component"]] if readable else item["component"])
            + "</td><td>"
            + _e(_dimension_label(item["dimensions"]) if readable else (_json(item["dimensions"])))
            + "</td>"
            + f'<td class="number">{value}</td><td>'
            + _e(UNIT_LABELS[item["unit"]] if readable else item["unit"])
            + "</td>"
            + "<td>"
            + _e(_business_display(item) if readable else item["display"])
            + "<br>"
            + _e(
                _reason_label(item["unavailable_reason"])
                if readable
                else (item["unavailable_reason"] or "")
            )
            + "</td>"
            + (
                f"<td><code>{_e(item['source_path'])}</code><br><code>{_e(item['plan_id'])}</code>"
                f"<br>本期 {_e(_json(item['period']))}"
                f"<br>基期 {_e(_json(item['baseline_period']))}"
                f"<br>来源引用 <code>{_e(_json(item['source_refs']))}</code></td>"
                if evidence_ids
                else ""
            )
            + "</tr>"
        )
    return (
        '<div class="scroll" tabindex="0" role="region" aria-label="' + _e(caption) + '">'
        "<table><caption>" + _e(caption) + "</caption><thead><tr>"
        '<th scope="col">步骤 / 指标</th><th scope="col">分量</th><th scope="col">维度</th>'
        '<th scope="col">精确原值</th><th scope="col">原始单位</th>'
        '<th scope="col">显示 / 缺失原因</th>'
        + ('<th scope="col">JSON Pointer / 计划 / 期间 / 来源引用</th>' if evidence_ids else "")
        + "</tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )


def _point_sources(chart, point, entries, *, ratio=False):
    found = []
    for ref in point.evidence:
        if ratio:
            metric, component = "net_sales_contribution", "contribution_contribution"
        else:
            metric = chart.metric.id
            component = {
                "group": "group",
                "current": "group" if point.dimensions else "total",
                "baseline_inferred": (
                    "contribution_baseline" if point.dimensions else "comparison_baseline"
                ),
                "change": "contribution_change",
            }[ref.component]
        value = point.contribution_ratio if ratio else point.exact
        found += [
            entry
            for entry in entries
            if entry["step_id"] == ref.step_id
            and entry["plan_id"] == ref.plan_id
            and entry["component"] == component
            and entry["metric"] == metric
            and entry["dimensions"] == point.dimensions
            and entry["exact_value"] == value
            and entry["unit"] == ("ratio" if ratio else chart.metric.unit)
            and (point.period is None or entry["period"] == point.period.model_dump(mode="json"))
        ]
    return found


def _chart_mapping(bundle, entries):
    mappings = []
    for chart_no, chart in enumerate(bundle.charts):
        for point_no, point in enumerate(chart.points):
            references = [ref.model_dump(mode="json") for ref in point.evidence]
            candidates = _point_sources(chart, point, entries)
            if not candidates:
                _fail("report_numeric_provenance_invalid")
            mappings.append(
                {
                    "chart_id": chart.id,
                    "point_key": point.key,
                    "source_path": f"/chart_bundle/charts/{chart_no}/points/{point_no}/exact",
                    "exact_value": point.exact,
                    "unit": chart.metric.unit,
                    "references": references,
                    "numeric_evidence_ids": [entry["evidence_id"] for entry in candidates],
                    "contribution_ratio_evidence_ids": [
                        entry["evidence_id"]
                        for entry in _point_sources(chart, point, entries, ratio=True)
                    ]
                    if chart.type == "contribution_bar"
                    else [],
                }
            )
    return mappings


def _summary_cards(verified, entries):
    """Select recorded comparable facts; gaps only show their two observations."""
    selected = []
    for step in reversed(verified.steps):
        candidates = {
            entry["component"]: entry
            for entry in entries
            if entry["step_id"] == step.step_id and entry["component"].startswith("comparison_")
        }
        if candidates:
            selected = [
                (label, candidates[component])
                for label, component in (
                    ("本期净销售额", "comparison_current"),
                    ("基期净销售额", "comparison_baseline"),
                    ("净销售额变化额", "comparison_change"),
                    ("净销售额变化率", "comparison_growth"),
                )
            ]
            break
    if not selected:
        series_candidates = [
            (number, series)
            for number, series in enumerate(verified.statistics["series"])
            if series["metric"] == "net_sales"
        ]
        if series_candidates:
            number, series = series_candidates[-1]
            current_no = len(series["points"]) - 1
            base = f"/canonical_result/answer/analysis/series/{number}"
            by_path = {entry["source_path"]: entry for entry in entries}
            current = by_path[base + f"/points/{current_no}/value"]
            previous = by_path[base + f"/points/{current_no - 1}/value"]
            transition = series["transitions"][-1]
            if transition["comparable"] and transition["reason"] is None:
                selected = [
                    ("本期净销售额", current),
                    ("基期净销售额", previous),
                    ("净销售额变化额", by_path[base + f"/transitions/{current_no - 1}/change"]),
                    ("净销售额变化率", by_path[base + f"/transitions/{current_no - 1}/growth"]),
                ]
            else:
                selected = [("较早期间净销售额观测", previous), ("较晚期间净销售额观测", current)]
    if not selected:
        titles = {metric.id: metric.title for metric in verified.catalog.metrics}
        last_step = verified.steps[-1].step_id
        totals = [
            entry
            for entry in entries
            if entry["component"] == "total" and entry["step_id"] == last_step
        ]
        selected = [
            (titles[entry["metric"]], entry)
            for entry in totals
            if entry["metric"] in {"net_sales", "paid_order_count", "paid_aov"}
        ]
        if not selected:
            selected = [(titles[entry["metric"]], entry) for entry in totals[:3]]
    return "".join(
        '<div class="fact"><small>'
        + _e(label)
        + '</small><strong><a href="#'
        + _e(entry["evidence_id"])
        + '">'
        + _e(_business_display(entry))
        + "</a></strong><small>"
        + _e(_period_label(entry["period"]))
        + "</small></div>"
        for label, entry in selected
    )


def _series_sections(verified, entries, *, readable=False):
    """Readable consolidated observations and recorded adjacent-transition statistics."""
    definitions = {metric.id: metric for metric in verified.catalog.metrics}
    indexed = {entry["source_path"]: entry for entry in entries}
    parts = [
        '<h2>整合期间趋势与相邻变化</h2><p class="note">下列观测与相邻变化直接来自已核验统计结果。'
        "观测值、变化额和变化率是不同分量，会与步骤原值重复出现；CSV 长表不能整体加总。"
        "跨缺期或存在缺失值时，保留未计算原因，不补零，也不额外推算。</p>"
    ]

    def period_text(period):
        return (
            _e(_period_label(period))
            if readable
            else (_e(period["start"]) + " 至 " + _e(period["end"]) + "（结束不含）")
        )

    def linked(entry):
        return (
            '<a href="#'
            + _e(entry["evidence_id"])
            + '">'
            + _e(entry["exact_value"] if entry["exact_value"] is not None else "不可计算")
            + "</a><br>"
            + _e(_business_display(entry) if readable else entry["display"])
        )

    for series_no, series in enumerate(verified.statistics["series"]):
        base = f"/canonical_result/answer/analysis/series/{series_no}"
        parts.append(
            "<h3>"
            + _e(definitions[series["metric"]].title)
            + " · "
            + _e(PERIOD_LABELS[series["period_kind"]] if readable else series["period_kind"])
            + '</h3><p class="note">过滤 '
            + _e(_filter_label(series["filters"]) if readable else _json(series["filters"]))
            + "；原始单位 "
            + _e(UNIT_LABELS[series["unit"]] if readable else series["unit"])
            + "</p>"
        )
        rows = []
        for point_no, point in enumerate(series["points"]):
            entry = indexed[base + f"/points/{point_no}/value"]
            rows.append(
                '<tr><th scope="row">'
                + period_text(point["period"])
                + '</th><td class="number">'
                + linked(entry)
                + "</td><td>"
                + (
                    _details("<code>" + _e(_json(entry["source_refs"])) + "</code>")
                    if readable
                    else "<code>" + _e(_json(entry["source_refs"])) + "</code>"
                )
                + "</td></tr>"
            )
        parts.append(
            '<div class="scroll" tabindex="0" role="region" aria-label="趋势全部观测">'
            '<table><caption>全部期间观测</caption><thead><tr><th scope="col">观测期间</th>'
            '<th scope="col">精确原值 / 显示值</th><th scope="col">来源引用</th>'
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        )
        rows = []
        for transition_no, transition in enumerate(series["transitions"]):
            previous, current = series["points"][transition_no : transition_no + 2]
            change = indexed[base + f"/transitions/{transition_no}/change"]
            growth = indexed[base + f"/transitions/{transition_no}/growth"]
            rows.append(
                '<tr><th scope="row">'
                + period_text(previous["period"])
                + "<br>→ "
                + period_text(current["period"])
                + "</th><td>"
                + ("可比" if transition["comparable"] else "不可比")
                + "<br>"
                + _e(
                    {
                        "increase": "增加",
                        "decrease": "减少",
                        "unchanged": "不变",
                        "unknown": "方向未知",
                        "not_comparable": "不计算变化方向",
                    }[transition["direction"]]
                    if readable
                    else transition["direction"]
                )
                + '</td><td class="number">'
                + linked(change)
                + '</td><td class="number">'
                + linked(growth)
                + "</td><td>"
                + _e(
                    _reason_label(change["unavailable_reason"])
                    if readable
                    else (change["unavailable_reason"] or "")
                )
                + "<br>"
                + _e(
                    _reason_label(growth["unavailable_reason"])
                    if readable
                    else (growth["unavailable_reason"] or "")
                )
                + (
                    "<br>"
                    + _details(
                        "<code>"
                        + _e(_json(change["source_refs"]))
                        + "</code><br>"
                        + _e(change["unavailable_reason"] or "")
                        + "<br>"
                        + _e(growth["unavailable_reason"] or "")
                    )
                    if readable
                    else "<br><code>" + _e(_json(change["source_refs"])) + "</code>"
                )
                + "</td></tr>"
            )
        parts.append(
            '<div class="scroll" tabindex="0" role="region" aria-label="相邻观测变化">'
            "<table><caption>已核验的相邻观测变化</caption><thead><tr>"
            '<th scope="col">基期 → 本期</th><th scope="col">可比性 / 方向</th>'
            '<th scope="col">变化额（'
            + _e(UNIT_LABELS[series["unit"]] if readable else series["unit"])
            + "）</th>"
            + (
                '<th scope="col">变化率（比例）</th>'
                if readable
                else '<th scope="col">变化率（ratio）</th>'
            )
            + '<th scope="col">未计算原因 / 双侧来源</th>'
            "</tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
        )
    if not verified.statistics["series"]:
        parts.append("<p>当前冻结结果没有可整合为多期间序列的观测。</p>")
    return "".join(parts)


def _html(
    report_id,
    created_at,
    scope,
    verified,
    bundle,
    entries,
    svgs,
    result_sha256,
    canonical,
    *,
    report_version=VERSION,
):
    readable = report_version != LEGACY_VERSION
    definitions = {metric.id: metric for metric in verified.catalog.metrics}
    totals = [item for item in entries if item["component"] == "total"]
    preferred = [
        item for item in totals if item["metric"] in {"net_sales", "paid_order_count", "paid_aov"}
    ]
    cards = "".join(
        '<div class="fact"><small>'
        + _e(item["step_id"])
        + " · "
        + _e(definitions[item["metric"]].title)
        + '</small><strong><a href="#'
        + _e(item["evidence_id"])
        + '">'
        + _e(item["display"])
        + "</a></strong><small>"
        + _e(_json(item["period"]))
        + " · "
        + _e(item["unit"])
        + "</small></div>"
        for item in preferred
    )
    if readable:
        cards = _summary_cards(verified, entries)
    metadata = (
        '<p class="meta">查询 '
        + _e(bundle.query_id)
        + "<br>报告 "
        + _e(report_id)
        + "<br>版本登记时间 "
        + _e(created_at)
        + "</p></header>"
    )
    if readable:
        metadata = (
            '<p class="meta">版本登记时间 '
            + _e(created_at)
            + "</p>"
            + _details(
                '<p class="meta">查询 '
                + _e(bundle.query_id)
                + "<br>报告 "
                + _e(report_id)
                + "<br>生成器 "
                + _e(report_version)
                + "<br>组织标识 "
                + _e(scope.org_id)
                + "<br>数据表 "
                + _e(verified.catalog.dataset.source)
                + "<br>权限范围摘要 "
                + _e(digest(scope))
                + "</p>",
                "报告身份与版本",
            )
            + "</header>"
        )
    parts = [
        '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="'
        + escape(csp_for_version(report_version), quote=True)
        + '">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        '<meta name="referrer" content="no-referrer"><title>DataPilot 经营分析报告</title>',
        "<style>" + css_for_version(report_version) + "</style></head><body><main><header>",
        '<p class="eyebrow">DATAPILOT / ANALYTICAL RECORD</p>'
        '<span class="tag">可复核模拟数据</span>',
        "<h1>经营分析报告</h1><p>从已完成任务的冻结结果生成，数值、图表与来源一并交付。</p>",
        metadata,
        '<h2>已核验事实</h2><div class="notice">本报告使用可复现模拟经营数据，'
        "不能视为真实企业经营结论。"
        "汇总与分组遵循指标目录；点击精确值可定位其证据。数值勾稽不证明因果。</div>",
        '<div class="summary">' + cards + "</div>",
        "<h2>口径与范围</h2><dl><dt>组织范围</dt><dd>"
        + _e(scope.label)
        + ("" if readable else " / " + _e(scope.org_id))
        + "</dd>",
        "<dt>业务时区</dt><dd>"
        + ("中国标准时间（" if readable else "")
        + _e(verified.catalog.business_timezone)
        + ("）" if readable else "")
        + "</dd>",
        "<dt>时间边界</dt><dd>开始日包含，结束日不包含；每个步骤分别保留原期间与过滤条件。</dd>",
        "<dt>数据来源</dt><dd>"
        + ("可复现模拟零售交易事件" if readable else _e(verified.catalog.dataset.source))
        + " / "
        + _e(verified.catalog.dataset.grain)
        + "</dd></dl>",
    ]
    for step in verified.steps:
        request = step.request.model_dump(mode="json")
        parts.append(
            "<h3>"
            + _e(step.step_id)
            + ' · 规范指标查询</h3><p class="note">期间 '
            + _e(_period_label(request["period"]) if readable else _json(request["period"]))
            + "；过滤 "
            + _e(_filter_label(request["filters"]) if readable else _json(request["filters"]))
            + "；分组 "
            + _e(
                ("、".join(DIMENSION_LABELS[name] for name in request["group_by"]) or "不分组")
                if readable
                else _json(request["group_by"])
            )
            + "</p>"
        )
        for metric in step.request.metrics:
            definition = definitions[metric]
            parts.append(
                '<p class="note"><strong>'
                + _e(definition.title)
                + "</strong>："
                + _e(definition.formula)
                + "；原始单位 "
                + _e(UNIT_LABELS[definition.unit] if readable else definition.unit)
                + ("；可加总。" if definition.additive else "；非可加总指标，使用独立总体。")
                + "</p>"
            )
        parts.append(
            _table(
                [
                    e
                    for e in entries
                    if e["step_id"] == step.step_id
                    and e["component"]
                    not in {"series_point", "transition_change", "transition_growth"}
                ],
                step.step_id + " 完整数值与派生统计",
                readable=readable,
                metric_titles={key: value.title for key, value in definitions.items()},
            )
        )
    parts.append(_series_sections(verified, entries, readable=readable))
    parts.append(
        '<h2>图表与精确读数</h2><p class="note">图中仅使用经核验的有限几何坐标；'
        "图表投影可能省略，完整规范表格和 CSV 始终保留。基期为本期减变化额推得。"
        "蓝色为本期，青色浅填充为基期，红色保留负向值；零值为圆点，缺失不补零。</p>"
    )
    for chart in bundle.charts:
        parts.append(
            "<figure><h3>"
            + _e(chart.title)
            + '</h3><p class="note">'
            + _e(chart.period.start)
            + " 至 "
            + _e(chart.period.end)
            + "（结束不含）；"
            + _e(UNIT_LABELS[chart.metric.unit] if readable else chart.metric.unit)
            + "；"
            + _e(CHART_LABELS[chart.type] if readable else chart.type)
            + "</p>"
            + svgs[chart.id].decode("utf-8")
        )
        rows = []
        for point in chart.points:
            links = _point_sources(chart, point, entries)
            link = (
                (
                    '<a href="#'
                    + _e(links[0]["evidence_id"])
                    + '">'
                    + _e(point.exact if point.exact is not None else "不可计算")
                    + "</a>"
                )
                if links
                else (_e(point.exact if point.exact is not None else "不可计算"))
            )
            ratio_sources = (
                _point_sources(chart, point, entries, ratio=True)
                if chart.type == "contribution_bar"
                else []
            )
            ratio_value = (
                '<a href="#'
                + _e(ratio_sources[0]["evidence_id"])
                + '">'
                + _e(point.contribution_ratio or "不可计算")
                + "</a>"
                if ratio_sources
                else "—"
            )
            rows.append(
                '<tr><th scope="row">'
                + _e(point.label)
                + "</th><td>"
                + _e(_dimension_label(point.dimensions) if readable else _json(point.dimensions))
                + "</td><td>"
                + _e(SERIES_LABELS[point.series] if readable else point.series)
                + '</td><td class="number">'
                + link
                + "</td><td>"
                + _e(point.display)
                + "</td><td>"
                + _e(
                    _reason_label(point.unavailable_reason)
                    if readable
                    else (point.unavailable_reason or "")
                )
                + "</td><td>"
                + ratio_value
                + "<br>"
                + _e(
                    _reason_label(point.contribution_unavailable_reason)
                    if readable
                    else (point.contribution_unavailable_reason or "")
                )
                + "</td></tr>"
            )
        parts.append(
            '<div class="scroll" tabindex="0" role="region" aria-label="图表精确读数">'
            '<table><caption>该图全部绘制点</caption><thead><tr><th scope="col">标签</th>'
            '<th scope="col">完整维度</th><th scope="col">系列</th><th scope="col">精确原值</th>'
            '<th scope="col">显示值</th><th scope="col">缺失原因</th>'
            '<th scope="col">变化贡献率原值 / 原因</th></tr></thead><tbody>'
            + "".join(rows)
            + "</tbody></table></div><figcaption>"
            + ("<details><summary>核验来源</summary>" if readable else "")
            + "图表 "
            + _e(chart.id)
            + "；状态 "
            + _e(chart.status)
            + "；省略点 "
            + _e(chart.omitted_count)
            + "；提示 "
            + _e(_json(chart.warnings))
            + ("</details>" if readable else "")
            + "</figcaption></figure>"
        )
    parts += [
        "<h2>限制与待验证假设</h2><ul><li>未证明经营因果；没有根据模型自由文本补写原因。"
        "原因假设须结合业务证据另行验证。</li><li>各步骤为独立查询事务，不承诺跨步骤同一数据库快照。</li>"
        "<li>空值明确保留缺失原因；非正基期增长率、零总体变化贡献率不强行记为零。</li>"
        "<li>图表省略总数 "
        + _e(bundle.omitted_count)
        + "；图表的上限不影响本报告完整规范表格与 CSV。</li>"
        "<li>CSV 原值列保留精确十进制字节；电子表格自动导入可能舍入超过十五位的数字，"
        "请将 exact_text 按文本导入。文本前缀不保证所有软件保存后重开仍防公式。</li></ul>",
        ('<details class="verification"><summary>核验来源与逐数证据</summary>' if readable else "")
        + "<h2>来源与复核索引</h2><dl><dt>结果 SHA-256</dt><dd><code>"
        + _e(result_sha256)
        + "</code></dd><dt>目录</dt><dd>"
        + _e(verified.source.catalog_version)
        + "<br><code>"
        + _e(verified.source.catalog_sha256)
        + "</code></dd><dt>批次</dt><dd><code>"
        + _e(_json(verified.source.model_dump(mode="json")["data_batch"]))
        + "</code></dd><dt>模型调用引用</dt><dd><code>"
        + _e(_json(verified.source.model_call_refs))
        + "</code>（仅记录原分析来源；本次报告未调用模型）</dd>"
        + "<dt>工具调用引用</dt><dd><code>"
        + _e(_json(canonical["evidence"]["tool_call_refs"]))
        + "</code><br>原工具元数据摘要：<code>"
        + _e(canonical["evidence"]["tool_call_metadata_sha256"])
        + "</code>；来自冻结结果记录，报告阶段未重新读取工具账本或执行工具。</dd></dl>",
        _table(entries, "逐数证据索引：路径以 evidence.json 为根", evidence_ids=True),
        *(["</details>"] if readable else []),
        '<footer><p class="note">DataPilot · '
        + _e(report_version)
        + " · 离线静态报告。evidence.json 保留规范数据及数值索引，charts.json 保留有限图表协议。"
        "HTML 无脚本与网络资源；下载后的文件权限由本机管理。</p></footer></main></body></html>",
    ]
    return "".join(parts).encode("utf-8")


def render_report(
    result, scope, result_sha256, *, report_id, created_at, report_version=VERSION
) -> RenderedReport:
    """Produce bounded bytes in memory. No model, tool, database query or file write."""
    try:
        if str(UUID(report_id)) != report_id or report_version not in SUPPORTED_VERSIONS:
            _fail()
        created = _created(created_at)
        with localcontext() as context:
            context.prec = 100
            verified = verify_completed_source(result, scope, result_sha256)
            bundle = ChartBundle.model_validate(build_charts(result, scope, result_sha256))
            chart_data = bundle.model_dump(mode="json")
            chart_bytes = canonical_bytes(chart_data)
            canonical = _canonical(result, verified)
            entries = _index(canonical, verified, result_sha256)
            svgs = {
                chart.id: render_svg(chart, report_version=report_version)
                for chart in bundle.charts
            }
            evidence = canonical_bytes(
                {
                    "version": report_version,
                    "report_id": report_id,
                    "query_id": bundle.query_id,
                    "result_sha256": result_sha256,
                    "scope_sha256": digest(scope),
                    "chart_sha256": hashlib.sha256(chart_bytes).hexdigest(),
                    "created_at": created,
                    "canonical_result": canonical,
                    "chart_bundle": chart_data,
                    "numeric_index": entries,
                    "chart_numeric_mapping": _chart_mapping(bundle, entries),
                    "csv_policy": CSV_POLICY,
                    "limitations": [
                        "synthetic_data",
                        "independent_transactions",
                        "causal_not_proven",
                    ],
                }
            )
            contents = [
                (
                    "html",
                    "html",
                    "reports",
                    "report.html",
                    _html(
                        report_id,
                        created,
                        scope,
                        verified,
                        bundle,
                        entries,
                        svgs,
                        result_sha256,
                        canonical,
                        report_version=report_version,
                    ),
                    "离线经营分析报告",
                ),
                ("csv", "csv", "reports", "data.csv", _csv(entries), "完整精确数据"),
                ("evidence", "evidence", "reports", "evidence.json", evidence, "逐数来源证据"),
                ("charts", "charts", "charts", "charts.json", chart_bytes, "有限图表协议"),
                *[
                    (
                        "svg-" + chart.id,
                        "svg",
                        "charts",
                        "chart-" + chart.id + ".svg",
                        svgs[chart.id],
                        chart.title,
                    )
                    for chart in bundle.charts
                ],
            ]
            files = tuple(
                RenderedFile(file_id, kind, storage, name, content, MEDIA_TYPES[kind], label)
                for file_id, kind, storage, name, content, label in contents
            )
            if (
                len(files) > MAX_FILES
                or sum(f.size for f in files) > MAX_TOTAL_BYTES
                or any(not f.size or f.size > FILE_LIMITS[f.kind] for f in files)
            ):
                _fail("report_byte_limit")
            return RenderedReport(
                report_id,
                bundle.query_id,
                digest(scope),
                result_sha256,
                hashlib.sha256(chart_bytes).hexdigest(),
                report_version,
                bundle.version,
                created,
                verified.source.model_dump(mode="json"),
                files,
                tuple(entries),
            )
    except SemanticError as error:
        if error.code.startswith(("report_", "charts_")):
            raise
        _fail()
    except Exception:
        _fail()
