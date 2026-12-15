"""Fixed-data oracle and adversarial saved-evidence checks, all offline."""

import hashlib
import json
from copy import deepcopy
from uuid import uuid4

import pytest

from datapilot.analysis.answer import build_answer
from datapilot.analysis.plans import TaskStep
from datapilot.analysis.statistics import analyze_steps
from datapilot.evaluation import build_reference, load_suite, score_case, score_suite, suite_sha256
from datapilot.evaluation.cli import main
from datapilot.evaluation.report import evaluate_report
from datapilot.evaluation.suite import data_signature, request_key, requests_match
from datapilot.reports.render import render_report
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.models import DimensionFilter, TrustedScope
from datapilot.semantic.planner import plan_query


@pytest.fixture(scope="module")
def suite():
    return load_suite()


@pytest.fixture(scope="module")
def reference(suite):
    return build_reference(suite)


def observation(case, reference):
    catalog = load_catalog()
    scope = TrustedScope(
        principal_id=case.principal_id,
        label="评测模拟范围",
        org_id=case.org_id,
        metric_ids=frozenset(m.id for m in catalog.metrics),
        dimension_ids=frozenset(d.id for d in catalog.dimensions),
        mandatory_filters=case.mandatory_filters,
    )
    if case.expected_status != "completed":
        return {
            "query_id": str(uuid4()),
            "kind": "multi_step_analysis",
            "status": case.expected_status,
            "plan": [],
            "answer": None,
            "clarification": "需要明确指标及时间" if case.id == "clarification" else "不支持预测",
            "evidence": {"completed_steps": [], "tool_calls": [], "result_digests": {}},
        }, scope
    answers, steps, calls = {}, [], []
    for index, request in enumerate(case.expected_requests, 1):
        plan = plan_query(request, scope, catalog)
        step = TaskStep(step_id=f"s{index}", tool="query_metrics", depends_on=(), request=request)
        steps.append(step)
        ref = reference[case.id][index - 1]
        data = {
            "plan_id": plan.plan_id,
            "catalog_version": catalog.version,
            "catalog_sha256": plan.catalog_sha256,
            "scope": {
                "principal_id": scope.principal_id,
                "org_id": scope.org_id,
                "label": scope.label,
            },
            "selection": request.model_dump(mode="json"),
            "totals": ref["totals"],
            "rows": ref["rows"],
            "row_count": len(ref["rows"]),
            "truncated": False,
            "warnings": list(plan.warnings),
            "execution_source": "postgresql_compiled_semantics",
        }
        answers[step.step_id] = build_answer(data, catalog, scope)
        for tool in ("plan_metrics", "query_metrics"):
            calls.append(
                {
                    "tool": tool,
                    "category": "success",
                    "code": "ok",
                    "client_call_id": str(uuid4()),
                    "server_call_id": str(uuid4()),
                    "dispatched": True,
                    "uncertain": False,
                }
            )
    result = {
        "query_id": str(uuid4()),
        "kind": "multi_step_analysis",
        "status": "completed",
        "plan": [step.model_dump(mode="json") for step in steps],
        "answer": {
            "sections": [{"step_id": s.step_id, "answer": answers[s.step_id]} for s in steps],
            "analysis": analyze_steps(steps, answers, scope, catalog),
            "is_synthetic": True,
        },
        "evidence": {
            "completed_steps": list(answers),
            "result_digests": {key: digest(value) for key, value in answers.items()},
            "data_batch": {
                "dataset_id": "retail-v1-s20261023-n1000",
                "manifest_sha256": "a" * 64,
                "imported_at": "2026-10-29T00:00:00+00:00",
            },
            "tool_calls": calls,
            "model_call_refs": [str(uuid4())],
        },
    }
    return result, scope


def report_for(result, scope):
    rendered = render_report(
        result,
        scope,
        digest(result),
        report_id=str(uuid4()),
        created_at="2026-10-29T00:00:00+00:00",
    )
    attempt = str(uuid4())
    manifest = {
        "report_id": rendered.report_id,
        "attempt_id": attempt,
        "publication_fence": 1,
        "query_id": rendered.query_id,
        "scope_sha256": rendered.scope_sha256,
        "result_sha256": rendered.result_sha256,
        "chart_sha256": rendered.chart_sha256,
        "report_version": rendered.report_version,
        "chart_version": rendered.chart_version,
        "created_at": rendered.created_at,
        "source": rendered.source,
        "files": [
            {
                "file_id": f.file_id,
                "kind": f.kind,
                "storage": f.storage,
                "name": f.name,
                "relative_path": f"{rendered.report_id}/{attempt}/{f.name}",
                "sha256": f.sha256,
                "size": f.size,
                "media_type": f.media_type,
            }
            for f in rendered.files
        ],
    }
    return {
        "manifest": manifest,
        "files": {f.file_id: f.content.decode("utf-8") for f in rendered.files},
    }


def rehash_report_file(report, file_id):
    content = report["files"][file_id].encode("utf-8")
    descriptor = next(f for f in report["manifest"]["files"] if f["file_id"] == file_id)
    descriptor.update(sha256=hashlib.sha256(content).hexdigest(), size=len(content))


def test_fixed_suite_and_independent_handwritten_answers(suite, reference):
    assert len(suite.cases) == 8
    assert reference["sep_total"][0]["totals"]["net_sales"]["value"] == 25000
    assert reference["sep_east"][0]["totals"]["net_sales"]["value"] == 16182960
    assert reference["trend"][0]["totals"]["net_sales"]["value"] == 47000
    assert reference["zero_baseline"][0]["totals"]["net_sales_growth"] == {
        "value": None,
        "unit": "ratio",
        "unavailable_reason": "non_positive_baseline",
    }
    aov = reference["aov"][0]
    assert aov["totals"]["paid_order_count"]["value"] == 4
    assert aov["totals"]["paid_aov"]["value"] == "107.50"
    assert sum(r["values"]["paid_order_count"]["value"] for r in aov["rows"]) > 4
    assert {r["dimensions"]["channel"] for r in reference["contribution"][0]["rows"]} == {
        "mall",
        "store",
        "online",
    }


def test_data_signature_excludes_runtime_metadata(suite):
    raw = {
        "dataset_id": suite.dataset.dataset_id,
        "schema_version": "retail-v1",
        "generator_version": "1",
        "seed": suite.dataset.seed,
        "background_orders": 1000,
        "business_timezone": "Asia/Shanghai",
        "currency": "CNY",
        "simulated_data": True,
        "files": suite.dataset.table_files,
        "python_version": "arbitrary",
        "dependencies": {},
    }
    assert data_signature(raw) == suite.dataset.signature
    raw["files"] = deepcopy(raw["files"])
    raw["files"]["orders.jsonl"]["sha256"] = "f" * 64
    assert data_signature(raw) != suite.dataset.signature


def test_request_semantics_order_step_independence_and_exact_multiset(suite):
    request = suite.cases[2].expected_requests[0].model_dump(mode="json")
    reordered = deepcopy(request)
    reordered["metrics"].reverse()
    reordered["comparison"]["basis"] = "custom"
    assert request_key(request) == request_key(reordered)
    assert not requests_match([request], [request, reordered])
    reordered["metrics"].pop()
    assert not requests_match([request], [reordered])
    assert not requests_match([request], [{"metrics": ["net_sales"]}])


@pytest.mark.parametrize(
    "case_id",
    [
        "sep_total",
        "trend",
        "contribution",
        "zero_baseline",
        "aov",
        "sep_east",
        "clarification",
        "unsupported",
    ],
)
def test_complete_observations_pass_all_mandatory_dimensions(suite, reference, case_id):
    case = next(c for c in suite.cases if c.id == case_id)
    result, scope = observation(case, reference)
    before = deepcopy(result)
    report = report_for(result, scope) if case.require_report else None
    score = score_case(case, result, reference=reference[case.id], scope=scope, report=report)
    assert score.passed, score
    assert result == before


@pytest.mark.parametrize(
    "mutation,dimension",
    [
        ("extra_plan", "plan"),
        ("missing_plan", "plan"),
        ("integer_bool", "result"),
        ("unit", "result"),
        ("wrong_value", "result"),
        ("statistics", "statistics"),
        ("batch", "provenance"),
        ("tool", "provenance"),
        ("scope", "provenance"),
        ("no_report", "report"),
    ],
)
def test_corruption_cannot_hide_in_an_average(suite, reference, mutation, dimension):
    case = suite.cases[0]
    result, scope = observation(case, reference)
    report = report_for(result, scope)
    if mutation == "extra_plan":
        result["plan"].append(deepcopy(result["plan"][0]))
    elif mutation == "missing_plan":
        result["plan"] = []
    elif mutation in {"integer_bool", "unit", "wrong_value"}:
        cell = result["answer"]["sections"][0]["answer"]["totals"]["net_sales"]
        cell.update(
            {
                "integer_bool": {"value": True},
                "unit": {"unit": "CNY"},
                "wrong_value": {"value": 25001},
            }[mutation]
        )
    elif mutation == "statistics":
        result["answer"]["sections"][0]["answer"]["analysis"]["causal_claims_supported"] = True
    elif mutation == "batch":
        result["evidence"]["data_batch"]["dataset_id"] = "wrong"
    elif mutation == "tool":
        result["evidence"]["tool_calls"] = []
    elif mutation == "scope":
        scope = scope.model_copy(update={"org_id": "other"})
    elif mutation == "no_report":
        report = None
    score = score_case(case, result, reference=reference[case.id], scope=scope, report=report)
    assert not score.passed
    assert score.dimensions[dimension] is False


def test_duplicate_group_and_nonadditive_total_rejected(suite, reference):
    case = next(c for c in suite.cases if c.id == "aov")
    result, scope = observation(case, reference)
    answer = result["answer"]["sections"][0]["answer"]
    answer["table"]["rows"][1] = deepcopy(answer["table"]["rows"][0])
    assert not score_case(case, result, reference=reference[case.id], scope=scope).dimensions[
        "result"
    ]
    result, scope = observation(case, reference)
    answer = result["answer"]["sections"][0]["answer"]
    answer["totals"]["paid_order_count"]["value"] = 5
    answer["totals"]["paid_aov"]["value"] = "86.00"
    assert not score_case(case, result, reference=reference[case.id], scope=scope).dimensions[
        "result"
    ]


@pytest.mark.parametrize("mutation", ["html", "pointer", "canonical", "missing", "path"])
def test_downloaded_report_tampering_fails_even_with_rehashed_file(suite, reference, mutation):
    result, scope = observation(suite.cases[0], reference)
    report = report_for(result, scope)
    if mutation == "html":
        report["files"]["html"] = report["files"]["html"].replace("250.00", "999.00")
        rehash_report_file(report, "html")
    elif mutation in {"pointer", "canonical"}:
        evidence = json.loads(report["files"]["evidence"])
        if mutation == "pointer":
            evidence["numeric_index"][0]["source_path"] = "/canonical_result/query_id"
        else:
            evidence["canonical_result"]["answer"]["sections"][0]["answer"]["totals"]["net_sales"][
                "value"
            ] = 99900
        report["files"]["evidence"] = json.dumps(evidence)
        rehash_report_file(report, "evidence")
    elif mutation == "missing":
        del report["files"]["csv"]
    else:
        report["files"]["../../secrets"] = "not opened"
    assert not evaluate_report(result, scope, report)


def test_missing_incomplete_and_unknown_cases_never_pass(suite, reference):
    envelope = {
        "suite_sha256": suite_sha256(suite),
        "data_signature": suite.dataset.signature,
        "cases": [{"case_id": suite.cases[0].id, "result": {"status": "failed"}}],
    }
    score = score_suite(suite, envelope, reference)
    assert (score["total"], score["passed"], score["missing"], score["incomplete"]) == (8, 0, 7, 1)
    envelope["cases"].append(deepcopy(envelope["cases"][0]))
    with pytest.raises(ValueError, match="duplicate"):
        score_suite(suite, envelope, reference)


def test_cli_validate_and_reference_without_settings(capsys, monkeypatch):
    monkeypatch.delenv("DATAPILOT_DATA_DIR", raising=False)
    assert main(["validate-suite"]) == 0
    assert json.loads(capsys.readouterr().out)["cases"] == 8
    assert main(["reference"]) == 0
    assert len(json.loads(capsys.readouterr().out)["reference"]) == 8
    with pytest.raises(SystemExit) as error:
        main(["reference", "--output", "../secrets"])
    assert error.value.code == 2


def test_null_is_not_zero_and_trend_arithmetic_is_independent(suite, reference):
    case = next(c for c in suite.cases if c.id == "zero_baseline")
    result, scope = observation(case, reference)
    cell = result["answer"]["sections"][0]["answer"]["totals"]["net_sales_growth"]
    cell.update(value="0.000000", unavailable_reason=None)
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope).dimensions["result"]
        is False
    )
    case = next(c for c in suite.cases if c.id == "trend")
    result, scope = observation(case, reference)
    result["answer"]["analysis"]["series"][0]["transitions"][0]["change"] += 1
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope).dimensions["statistics"]
        is False
    )


def test_group_row_order_is_immaterial(suite, reference):
    case = next(c for c in suite.cases if c.id == "aov")
    result, scope = observation(case, reference)
    result["answer"]["sections"][0]["answer"]["table"]["rows"].reverse()
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope).dimensions["result"]
        is True
    )


def test_published_suite_and_table_pin_cannot_be_self_asserted(suite, tmp_path):
    raw = suite.model_dump(mode="json")
    target = tmp_path / "suite.json"
    raw["cases"][0]["question"] = "篡改问题但保持版本号"
    target.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="published"):
        load_suite(target)
    raw = suite.model_dump(mode="json")
    raw["dataset"]["table_files"]["orders.jsonl"]["sha256"] = "f" * 64
    target.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ValueError, match="data signature"):
        load_suite(target)


def test_noncompleted_scope_and_malformed_evidence_fail_closed(suite, reference):
    case = next(c for c in suite.cases if c.id == "unsupported")
    result, scope = observation(case, reference)
    assert not score_case(case, result).passed
    foreign = scope.model_copy(update={"org_id": "other"})
    assert not score_case(case, result, scope=foreign).passed
    result["evidence"]["tool_calls"] = ["bad"]
    assert not score_case(case, result, scope=scope).passed


def test_successful_tool_correlations_must_be_unique_canonical_uuids(suite, reference):
    case = suite.cases[0]
    result, scope = observation(case, reference)
    calls = result["evidence"]["tool_calls"]
    calls[1]["client_call_id"] = calls[0]["client_call_id"]
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope).dimensions["provenance"]
        is False
    )
    calls[1]["client_call_id"] = "made-up"
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope).dimensions["provenance"]
        is False
    )


def test_supplied_audit_must_bind_query_trace_and_model_calls(suite, reference):
    case = suite.cases[0]
    result, scope = observation(case, reference)
    audit = {
        "version": "audit.v1",
        "query_id": result["query_id"],
        "trace_id": result["query_id"].replace("-", ""),
        "integrity": {"ok": True},
        "model_calls": [{"call_id": result["evidence"]["model_call_refs"][0]}],
    }
    assert (
        score_case(case, result, reference=reference[case.id], scope=scope, audit=audit).dimensions[
            "provenance"
        ]
        is True
    )
    for field, value in (
        ("query_id", str(uuid4())),
        ("trace_id", "f" * 32),
        ("model_calls", []),
        ("integrity", {"ok": False}),
    ):
        bad = deepcopy(audit)
        bad[field] = value
        assert (
            score_case(
                case, result, reference=reference[case.id], scope=scope, audit=bad
            ).dimensions["provenance"]
            is False
        )


def test_step_identifier_and_equivalent_date_range_are_not_plan_errors(suite, reference):
    case = suite.cases[0]
    request = case.expected_requests[0]
    alternate = request.model_copy(
        update={"period": request.period.model_copy(update={"kind": "date_range"})}
    )
    alternate_case = case.model_copy(update={"expected_requests": (alternate,)})
    result, scope = observation(alternate_case, reference)
    result["plan"][0]["step_id"] = "s9"
    result["answer"]["sections"][0]["step_id"] = "s9"
    evidence = result["evidence"]
    evidence["completed_steps"] = ["s9"]
    evidence["result_digests"]["s9"] = evidence["result_digests"].pop("s1")
    score = score_case(
        case, result, reference=reference[case.id], scope=scope, report=report_for(result, scope)
    )
    assert score.passed, score


def test_mandatory_scope_key_preserves_narrowing_and_rejects_conflicts(suite):
    case = next(c for c in suite.cases if c.id == "sep_east")
    request = case.expected_requests[0]
    east = request.model_copy(update={"filters": case.mandatory_filters})
    assert requests_match([request], [east], case.mandatory_filters)
    assert not requests_match([request], [east])
    broader_mandatory = (DimensionFilter(dimension="region", values=("east", "west")),)
    assert not requests_match([request], [east], broader_mandatory)
    west = request.model_copy(
        update={"filters": (DimensionFilter(dimension="region", values=("west",)),)}
    )
    assert not requests_match([request], [west], case.mandatory_filters)


def test_redundant_explicit_east_filter_passes_full_score(suite, reference):
    case = next(c for c in suite.cases if c.id == "sep_east")
    request = case.expected_requests[0].model_copy(update={"filters": case.mandatory_filters})
    actual_case = case.model_copy(update={"expected_requests": (request,)})
    result, scope = observation(actual_case, reference)
    score = score_case(
        case, result, reference=reference[case.id], scope=scope, report=report_for(result, scope)
    )
    assert score.passed, score
