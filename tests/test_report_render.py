"""Report publication content is deterministic, precise, inert and entirely offline."""

import base64
import csv
import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
from copy import deepcopy
from datetime import UTC, datetime
from decimal import getcontext
from html.parser import HTMLParser
from uuid import uuid4

import pytest
from pydantic import ValidationError
from test_analysis_answer import metric_result, scope_for
from test_charts import grouped, snapshot
from test_statistics import net_data, point

from datapilot.charts import verify_completed_source
from datapilot.reports.models import (
    CSV_POLICY,
    FILE_LIMITS,
    LEGACY_VERSION,
    VERSION,
    PublicationManifest,
    manifest_bytes,
)
from datapilot.reports.render import (
    CSP,
    CSS,
    STYLE_HASH,
    csp_for_version,
    css_for_version,
    csv_text,
    render_report,
)
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

REPORT_ID = "550e8400-e29b-41d4-a716-446655440000"
ATTEMPT_ID = "550e8400-e29b-41d4-a716-446655440001"
CREATED_AT = datetime(2026, 10, 26, 12, 0, tzinfo=UTC)


def render(result=None, **kwargs):
    result = result or grouped()
    return render_report(
        result, scope_for(), digest(result), report_id=REPORT_ID, created_at=CREATED_AT, **kwargs
    )


def file_for(rendered, identifier):
    return next(file for file in rendered.files if file.file_id == identifier)


def evidence(rendered):
    return json.loads(file_for(rendered, "evidence").content)


def csv_rows(rendered):
    return list(csv.DictReader(io.StringIO(file_for(rendered, "csv").content.decode("utf-8-sig"))))


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []

    def handle_starttag(self, tag, attrs):
        self.tags.append((tag, dict(attrs)))


def test_report_is_deterministic_and_does_not_mutate_inputs():
    result = grouped()
    before = deepcopy(result)
    first, second = render(result), render(result)
    assert result == before
    assert first == second
    assert first.result_sha256 == digest(result)
    assert first.chart_sha256 == file_for(first, "charts").sha256
    assert all(file.sha256 == hashlib.sha256(file.content).hexdigest() for file in first.files)
    assert all(file.size == len(file.content) <= FILE_LIMITS[file.kind] for file in first.files)
    assert {file.kind for file in first.files} == {"html", "csv", "evidence", "charts", "svg"}
    assert all(file.storage == "charts" for file in first.files if file.kind in {"svg", "charts"})


def test_legacy_version_rebuilds_all_original_bytes_after_new_template_added():
    result = grouped()
    result["query_id"] = "550e8400-e29b-41d4-a716-446655440009"
    result["evidence"]["model_call_refs"] = ["550e8400-e29b-41d4-a716-446655440008"]
    output = render(result, report_version=LEGACY_VERSION)
    # Captured before the 1.1 template change, covering HTML/CSV/evidence/charts and all 11 SVGs.
    assert digest({file.file_id: file.sha256 for file in output.files}) == (
        "4bb7931c2bf40d165999db957dffc2e19767d9835fd27e1e7918f0e6ffcbef38"
    )
    assert manifest_for(output).report_version == LEGACY_VERSION


def test_versions_change_presentation_but_preserve_canonical_numbers_csv_and_charts():
    result = grouped()
    old = render(result, report_version=LEGACY_VERSION)
    current = render(result)
    assert current.report_version == VERSION == "datapilot-report-1.1.0"
    assert old.numeric_index == current.numeric_index
    assert file_for(old, "csv").content == file_for(current, "csv").content
    assert file_for(old, "charts").content == file_for(current, "charts").content
    assert file_for(old, "html").content != file_for(current, "html").content
    old_doc, current_doc = evidence(old), evidence(current)
    assert old_doc.pop("version") == LEGACY_VERSION
    assert current_doc.pop("version") == VERSION
    assert old_doc == current_doc
    assert any(
        old_file.content != file_for(current, old_file.file_id).content
        for old_file in old.files
        if old_file.kind == "svg"
    )
    assert manifest_for(current).report_version == VERSION


@pytest.mark.parametrize("version", [LEGACY_VERSION, VERSION])
def test_each_version_csp_matches_its_exact_static_stylesheet(version):
    output = render(report_version=version)
    html = file_for(output, "html").content.decode()
    css = re.search(r"<style>(.*?)</style>", html, re.DOTALL).group(1)
    assert css == css_for_version(version)
    style_hash = base64.b64encode(hashlib.sha256(css.encode()).digest()).decode()
    policy = csp_for_version(version)
    assert "sha256-" + style_hash in policy
    parser = Tags()
    parser.feed(html)
    assert [
        attrs["content"]
        for tag, attrs in parser.tags
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"
    ] == [policy]
    assert "'unsafe-inline'" not in policy
    assert "script-src 'none'" in policy


class VisibleBusinessText(HTMLParser):
    def __init__(self):
        super().__init__()
        self.details = 0
        self.style = 0
        self.text = []

    def handle_starttag(self, tag, attrs):
        if tag == "details":
            self.details += 1
        if tag == "style":
            self.style += 1

    def handle_endtag(self, tag):
        if tag == "details":
            self.details -= 1
        if tag == "style":
            self.style -= 1

    def handle_data(self, data):
        if not self.details and not self.style:
            self.text.append(data)


def test_current_business_summary_has_four_evidenced_readable_comparison_facts():
    result = grouped()
    output = render(result)
    html = file_for(output, "html").content.decode()
    summary = html.split('<div class="summary">', 1)[1].split("<h2>口径与范围", 1)[0]
    assert summary.count('class="fact"') == 4
    assert all(
        label in summary
        for label in (
            "本期净销售额",
            "基期净销售额",
            "净销售额变化额",
            "净销售额变化率",
        )
    )
    comparison = {
        item["component"]: item
        for item in output.numeric_index
        if item["component"].startswith("comparison_")
    }
    assert all(f'href="#{item["evidence_id"]}"' in summary for item in comparison.values())
    assert '{"' not in summary and "自然月" in summary and "结束不含" in summary
    assert "auto-fit" in css_for_version(VERSION)
    visible = VisibleBusinessText()
    visible.feed(html)
    text = "".join(visible.text)
    assert not any(
        token in text
        for token in (
            "CNY_cent",
            "grouped_bar",
            "period_comparison",
            "contribution_bar",
            "time_series",
            '"step_id"',
            '"plan_id"',
            '"kind"',
            '"end"',
            "available",
            result["query_id"],
        )
    )
    assert "原始单位 分" in text and "分组条形图" in text and "基期" in text
    assert "<summary>核验来源</summary>" in html
    assert "<summary>核验来源与逐数证据</summary>" in html


def test_gap_summary_only_shows_the_two_recorded_observations():
    output = render(snapshot(point("s1", 8, 47000), point("s2", 10, 25000)))
    html = file_for(output, "html").content.decode()
    summary = html.split('<div class="summary">', 1)[1].split("<h2>口径与范围", 1)[0]
    assert summary.count('class="fact"') == 2
    assert "较早期间净销售额观测" in summary and "较晚期间净销售额观测" in summary
    assert "变化额" not in summary and "变化率" not in summary
    assert "470.00元" in summary and "250.00元" in summary


def test_every_numeric_index_pointer_resolves_exactly_and_csv_covers_it():
    rendered = render()
    document = evidence(rendered)
    records = csv_rows(rendered)
    assert len(records) == len(document["numeric_index"]) == len(rendered.numeric_index)
    ids = {item["evidence_id"] for item in document["numeric_index"]}
    assert len(ids) == len(records)
    html = file_for(rendered, "html").content.decode()
    for record, entry in zip(records, document["numeric_index"], strict=True):
        value = document
        for component in entry["source_path"].split("/")[1:]:
            component = component.replace("~1", "/").replace("~0", "~")
            value = value[int(component)] if isinstance(value, list) else value[component]
        assert (None if value is None else str(value)) == entry["exact_value"]
        assert record["exact_value"] == (entry["exact_value"] or "")
        assert record["exact_text"] == "'" + (entry["exact_value"] or "")
        assert f'id="{entry["evidence_id"]}"' in html
    assert document["chart_numeric_mapping"]
    assert all(
        set(m["numeric_evidence_ids"]) <= ids and m["numeric_evidence_ids"]
        for m in document["chart_numeric_mapping"]
    )
    # Exact provenance does not silently choose another metric with the same number.
    index = {item["evidence_id"]: item for item in document["numeric_index"]}
    charts = {chart["id"]: chart for chart in document["chart_bundle"]["charts"]}
    for mapping in document["chart_numeric_mapping"]:
        for identifier in mapping["numeric_evidence_ids"]:
            assert index[identifier]["metric"] == charts[mapping["chart_id"]]["metric"]["id"]


def test_decimal_context_is_restored_and_39_digit_integer_is_preserved():
    value = 900719925474099312345678901234567890123
    result = grouped(net_data([(value, 0)], comparison=False))
    before = getcontext().prec
    try:
        getcontext().prec = 6
        output = render(result)
        assert getcontext().prec == 6
    finally:
        getcontext().prec = before
    assert str(value).encode() in file_for(output, "csv").content
    assert all(row["exact_value"] == str(value) for row in csv_rows(output))
    assert all(row["exact_text"] == "'" + str(value) for row in csv_rows(output))
    assert "e+" not in file_for(output, "csv").content.decode().lower()


@pytest.mark.parametrize("value", [0, -123, -(10**39 - 1), 10**39 - 1])
def test_zero_and_negative_canonical_numbers_are_not_prefixed(value):
    rows = csv_rows(render(grouped(net_data([(value, 0)], comparison=False))))
    assert all(row["exact_value"] == str(value) for row in rows)
    assert all(not row["exact_value"].startswith("'") for row in rows)


@pytest.mark.parametrize(
    "label",
    [
        '=HYPERLINK("https://invalid.example","x")',
        "+1",
        "-123",
        "@SUM(1)",
        " =1",
        "\t=1",
        "\r\n=1",
        "＝＋－＠",
        "\u202e=1",
        "\u2066@SUM(1)",
        'x",=1\r\nnext',
        '<svg onload="alert(1)"></svg>',
        "</text><script>x</script>",
        '逗号,引号"中文😀',
        "NULL\x00=1",
    ],
)
def test_text_csv_policy_and_html_escaping_preserve_original_evidence(label):
    data = net_data([(1, 0)], comparison=False)
    data["rows"][0]["dimensions"]["channel"] = label
    rendered = render(grouped(data))
    doc = evidence(rendered)
    original = doc["canonical_result"]["answer"]["sections"][0]["answer"]["table"]["rows"][0]
    assert original["dimensions"]["channel"] == label
    assert doc["csv_policy"] == CSV_POLICY
    for row in csv_rows(rendered):
        for key, value in row.items():
            assert value.startswith("'") if key != "exact_value" else value == "1"
    assert csv_text(label).startswith("'")
    assert "\x00" not in csv_text(label) and "\u202e" not in csv_text(label)
    parser = Tags()
    parser.feed(file_for(rendered, "html").content.decode())
    assert not {"script", "iframe", "object", "embed", "image", "use", "foreignobject"} & {
        tag.lower() for tag, _ in parser.tags
    }
    for _, attrs in parser.tags:
        assert not any(key.lower().startswith("on") for key in attrs)
        assert all(value.startswith("#n-") for key, value in attrs.items() if key == "href")


def test_complete_csv_is_independent_of_chart_projection_limit(monkeypatch):
    import datapilot.charts.build as build

    result = grouped(metric_result())
    monkeypatch.setattr(build, "MAX_CHARTS", 1)
    rendered = render(result)
    doc = evidence(rendered)
    assert len(doc["chart_bundle"]["charts"]) == 1
    assert doc["chart_bundle"]["omitted_count"] > 0
    canonical = [e for e in doc["numeric_index"] if e["component"] in {"total", "group"}]
    assert len(canonical) == 4 * 8
    assert len(csv_rows(rendered)) > len(canonical)
    assert {"comparison_baseline", "contribution_baseline", "contribution_change"} <= {
        row["component"].removeprefix("'") for row in csv_rows(rendered)
    }


def test_all_fifty_canonical_groups_survive_omitted_charts(monkeypatch):
    import datapilot.charts.build as build

    monkeypatch.setattr(build, "MAX_CHARTS", 1)
    result = grouped(net_data([(index - 20, index - 10) for index in range(50)]))
    output = render(result)
    entries = evidence(output)["numeric_index"]
    groups = [entry for entry in entries if entry["component"] == "group"]
    assert len(groups) == 100
    assert {entry["dimensions"]["channel"] for entry in groups} == {f"g{i}" for i in range(50)}
    assert len(csv_rows(output)) == len(entries)
    assert len([entry for entry in entries if entry["component"] == "contribution_baseline"]) == 50


def test_tool_references_are_allowlisted_and_original_metadata_is_only_hashed():
    result = grouped()
    call = {
        "tool": "query_metrics",
        "client_call_id": str(uuid4()),
        "server_call_id": str(uuid4()),
        "secret_unexpected_payload": "must-not-be-exported",
    }
    result["evidence"]["tool_calls"] = [call]
    output = render(result)
    original = evidence(output)["canonical_result"]["evidence"]
    assert original["tool_call_metadata_sha256"] == digest([call])
    assert original["tool_call_refs"] == [
        {k: call[k] for k in ("tool", "client_call_id", "server_call_id")}
    ]
    assert all(b"must-not-be-exported" not in file.content for file in output.files)


def test_publication_content_limits_fail_closed(monkeypatch):
    import datapilot.reports.render as renderer

    monkeypatch.setitem(renderer.FILE_LIMITS, "html", 1)
    with pytest.raises(SemanticError) as failure:
        render()
    assert failure.value.code == "report_byte_limit"


@pytest.mark.parametrize("groups", [[(0, 0)], [(-10, -5)], [(15, 10), (5, 10)]])
def test_svg_zero_negative_and_zero_total_change_are_inert(groups):
    output = render(grouped(net_data(groups)))
    for file in output.files:
        if file.kind != "svg":
            continue
        node = ET.fromstring(file.content)
        assert node.attrib["width"] == "800"
        for element in node.iter():
            assert element.tag.split("}")[-1] in {
                "svg",
                "title",
                "desc",
                "text",
                "line",
                "circle",
                "rect",
            }
            assert not any(
                key.lower().startswith("on") or key in {"href", "style"} for key in element.attrib
            )
        assert b'font-size="12"' in file.content
        assert b"viewBox" not in file.content
    if sum(current - baseline for current, baseline in groups) == 0:
        assert b"zero_total_change" in file_for(output, "html").content
    assert {e["exact_value"] for e in evidence(output)["numeric_index"]} >= {
        str(current - baseline) for current, baseline in groups
    }


def test_null_is_missing_and_trend_gaps_remain_disconnected():
    output = render(grouped(net_data([(None, 0)], comparison=False, metric="paid_aov")))
    assert all(row["exact_value"] == "" for row in csv_rows(output))
    assert b"no_paid_orders" in file_for(output, "html").content
    result = snapshot(point("s1", 6, 400), point("s2", 8, 47000), point("s3", 9, 25000))
    output = render(result)
    bundle = json.loads(file_for(output, "charts").content)
    trend = next(chart for chart in bundle["charts"] if chart["type"] == "time_series")
    node = ET.fromstring(file_for(output, "svg-" + trend["id"]).content)
    series_lines = [
        n for n in node.iter() if n.tag.endswith("line") and n.attrib.get("stroke-width") == "2"
    ]
    assert len(series_lines) == len(trend["links"]) == 1


def _assert_series_pointer_coverage(document):
    indexed = {entry["source_path"]: entry for entry in document["numeric_index"]}
    expected_paths = set()
    for series_no, series in enumerate(
        document["canonical_result"]["answer"]["analysis"]["series"]
    ):
        base = f"/canonical_result/answer/analysis/series/{series_no}"
        expected_paths.update(base + f"/points/{i}/value" for i in range(len(series["points"])))
        expected_paths.update(
            base + f"/transitions/{i}/{key}"
            for i in range(len(series["transitions"]))
            for key in ("change", "growth")
        )
    actual_paths = {
        path for path in indexed if path.startswith("/canonical_result/answer/analysis/series/")
    }
    assert actual_paths == expected_paths
    for path in expected_paths:
        value = document
        for part in path.split("/")[1:]:
            value = value[int(part)] if isinstance(value, list) else value[part]
        assert indexed[path]["exact_value"] == (None if value is None else str(value))
        assert indexed[path]["source_refs"]
    return indexed


def test_adjacent_august_september_statistics_export_exact_values_and_both_sources():
    result = snapshot(point("s1", 8, 47000), point("s2", 9, 25000))
    before = deepcopy(result)
    output = render(result)
    assert result == before
    document = evidence(output)
    indexed = _assert_series_pointer_coverage(document)
    series = document["canonical_result"]["answer"]["analysis"]["series"][0]
    path = "/canonical_result/answer/analysis/series/0/transitions/0/"
    change, growth = indexed[path + "change"], indexed[path + "growth"]
    assert change["exact_value"] == "-22000" and change["unit"] == "CNY_cent"
    assert growth["exact_value"] == "-0.468085" and growth["unit"] == "ratio"
    assert change["component"] == "transition_change"
    assert growth["component"] == "transition_growth"
    assert change["step_id"] == growth["step_id"] == "s2"
    refs = [*series["points"][0]["evidence"], *series["points"][1]["evidence"]]
    assert change["source_refs"] == growth["source_refs"] == refs
    assert {ref["step_id"] for ref in refs} == {"s1", "s2"}
    assert change["baseline_period"] == series["points"][0]["period"]
    assert change["period"] == series["points"][1]["period"]
    records = {row["source_path"].removeprefix("'"): row for row in csv_rows(output)}
    for entry in (change, growth):
        row = records[entry["source_path"]]
        assert row["exact_value"] == entry["exact_value"]
        assert json.loads(row["source_refs"].removeprefix("'")) == refs
    html = file_for(output, "html").content.decode()
    assert "已核验的相邻观测变化" in html and "CSV 长表不能整体加总" in html
    assert "版本登记时间" in html and "生成时间" not in html
    assert all(f'href="#{entry["evidence_id"]}"' in html for entry in (change, growth))


def test_august_october_gap_exports_null_statistics_with_reason_and_complete_source_pointers():
    result = snapshot(point("s1", 8, 47000), point("s2", 10, 25000))
    output = render(result)
    document = evidence(output)
    indexed = _assert_series_pointer_coverage(document)
    series = document["canonical_result"]["answer"]["analysis"]["series"][0]
    transition = series["transitions"][0]
    assert transition["comparable"] is False and transition["reason"]
    refs = [*series["points"][0]["evidence"], *series["points"][1]["evidence"]]
    records = {row["source_path"].removeprefix("'"): row for row in csv_rows(output)}
    for key in ("change", "growth"):
        path = "/canonical_result/answer/analysis/series/0/transitions/0/" + key
        entry = indexed[path]
        assert entry["exact_value"] is None
        assert entry["unavailable_reason"] == transition["reason"]
        assert entry["source_refs"] == refs
        assert entry["step_id"] == "s2"
        assert records[path]["exact_value"] == ""
        assert records[path]["unavailable_reason"] == "'" + transition["reason"]
    html = file_for(output, "html").content.decode()
    assert "不可比" in html and transition["reason"] in html


def test_html_csp_hash_matches_only_static_css():
    output = render()
    html = file_for(output, "html").content.decode()
    assert re.search(r"<style>(.*?)</style>", html, re.DOTALL).group(1) == CSS
    assert "sha256-" + STYLE_HASH in CSP
    assert "'unsafe-inline'" not in CSP
    parser = Tags()
    parser.feed(html)
    policies = [
        attrs["content"]
        for tag, attrs in parser.tags
        if tag == "meta" and attrs.get("http-equiv") == "Content-Security-Policy"
    ]
    assert policies == [CSP]
    assert "url(" not in CSS.lower() and "@import" not in CSS.lower()
    assert "width:100%" in CSS


@pytest.mark.parametrize("mutation", ["source", "digest", "display", "plan", "precision"])
def test_invalid_frozen_sources_are_sanitized(mutation):
    result = grouped()
    expected = digest(result)
    if mutation == "source":
        result["evidence"]["data_batch"]["manifest_sha256"] = "secret-invalid"
        expected = digest(result)
    elif mutation == "digest":
        expected = "f" * 64
    elif mutation == "display":
        result["answer"]["sections"][0]["answer"]["totals"]["net_sales"]["display"] = "1"
        expected = digest(result)
    elif mutation == "plan":
        result["plan"] = "secret-invalid"
        expected = digest(result)
    else:
        result["answer"]["sections"][0]["answer"]["totals"]["net_sales"]["value"] = float("nan")
    with pytest.raises(SemanticError) as failure:
        render_report(result, scope_for(), expected, report_id=REPORT_ID, created_at=CREATED_AT)
    assert "secret-invalid" not in str(failure.value)
    assert failure.value.code.startswith(("charts_", "report_"))


def manifest_for(output):
    return PublicationManifest(
        report_id=output.report_id,
        attempt_id=ATTEMPT_ID,
        publication_fence=1,
        query_id=output.query_id,
        scope_sha256=output.scope_sha256,
        result_sha256=output.result_sha256,
        chart_sha256=output.chart_sha256,
        report_version=output.report_version,
        chart_version=output.chart_version,
        created_at=output.created_at,
        source=output.source,
        files=[
            dict(
                file_id=f.file_id,
                kind=f.kind,
                storage=f.storage,
                name=f.name,
                relative_path=f"{output.report_id}/{ATTEMPT_ID}/{f.name}",
                sha256=f.sha256,
                size=f.size,
                media_type=f.media_type,
            )
            for f in output.files
        ],
    )


def test_manifest_canonical_bytes_have_exact_keys_paths_hashes_and_no_self_reference():
    manifest = manifest_for(render())
    raw = manifest_bytes(manifest)
    assert manifest_bytes(json.loads(raw)) == raw
    assert all(file.file_id != "manifest" for file in manifest.files)
    assert manifest.csv_policy == CSV_POLICY
    assert PublicationManifest.model_validate_json(raw) == manifest


@pytest.mark.parametrize(
    "mutation", ["path", "storage", "hash", "extra", "duplicate", "policy", "utc"]
)
def test_manifest_rejects_unbounded_or_mismatched_descriptors(mutation):
    value = manifest_for(render()).model_dump(mode="json")
    if mutation == "path":
        value["files"][0]["relative_path"] = "../report.html"
    elif mutation == "storage":
        value["files"][0]["storage"] = "charts"
    elif mutation == "hash":
        value["files"][0]["sha256"] = "not-hash"
    elif mutation == "extra":
        value["files"][0]["extra"] = "ignored?"
    elif mutation == "duplicate":
        value["files"].append(value["files"][0])
    elif mutation == "utc":
        value["created_at"] = "2026-10-26T12:00:00+09:00"
    else:
        value["csv_policy"] = {}
    with pytest.raises(ValidationError):
        PublicationManifest.model_validate(value)


def test_public_verifier_returns_validated_canonical_source():
    result = grouped()
    verified = verify_completed_source(result, scope_for(), digest(result))
    assert verified.answers["s1"] == result["answer"]["sections"][0]["answer"]
    assert verified.source.data_batch.dataset_id == "synthetic-test"
    assert verified.catalog.business_timezone == "Asia/Shanghai"


@pytest.mark.parametrize("value", ["bad", str(uuid4()).upper()])
def test_report_identity_rejects_noncanonical_uuid(value):
    result = grouped()
    with pytest.raises(SemanticError):
        render_report(result, scope_for(), digest(result), report_id=value, created_at=CREATED_AT)
