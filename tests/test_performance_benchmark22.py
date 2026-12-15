"""Pure benchmark utility checks: never connect to or mutate any database."""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
SPEC = importlib.util.spec_from_file_location(
    "benchmark_stage22", ROOT / "scripts/benchmark_stage22.py"
)
BENCH = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(BENCH)


@pytest.mark.parametrize("mode", ["prepare", "run", "resume"])
def test_parser_only_explicit_single_operation(mode):
    assert getattr(BENCH.parser().parse_args([f"--{mode}"]), mode)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--run", "--prepare"],
        ["--run", "--database", "datapilot"],
        ["--run", "--sql", "DROP TABLE retail.orders"],
    ],
)
def test_parser_refuses_implicit_target_override_and_arbitrary_sql(args):
    with pytest.raises(SystemExit):
        BENCH.parser().parse_args(args)


def test_nearest_rank_small_sample_does_not_interpolate():
    observations = [6, 1, 3, 2, 4, 5]
    assert BENCH.percentile(observations, 0.5) == 3
    assert BENCH.percentile(observations, 0.95) == 6
    assert BENCH.distribution(observations)["median_ms"] == 3.5


@pytest.mark.parametrize("values,fraction", [([], 0.5), ([1], 0), ([1], 1.01)])
def test_invalid_percentile_rejected(values, fraction):
    with pytest.raises(ValueError):
        BENCH.percentile(values, fraction)


def test_evidence_path_cannot_escape_data_root(tmp_path):
    root = tmp_path / "data"
    root.mkdir()
    assert BENCH.safe_path(root / "performance" / "result.json", root).is_relative_to(root)
    with pytest.raises(ValueError):
        BENCH.safe_path(root / ".." / "secret.json", root)
    with pytest.raises(ValueError):
        BENCH.safe_path(Path("relative.json"), root)


def test_plan_allowlist_drops_sensitive_expression_and_private_settings():
    raw = [
        {
            "Plan": {
                "Node Type": "Index Scan",
                "Index Name": "ix_perf22_refunds_org_success",
                "Actual Rows": 7,
                "Actual Loops": 1,
                "Shared Hit Blocks": 4,
                "Filter": "delegation PRIVATE_TOKEN",
                "Index Cond": "org_id='PRIVATE_ORG'",
                "Output": ["PRIVATE_SQL"],
                "Plans": [
                    {"Node Type": "Result", "One-Time Filter": "PRIVATE_TOKEN", "Actual Rows": 1}
                ],
            },
            "Execution Time": 4.2,
            "Planning Time": 1.2,
            "Settings": {"datapilot.identity_delegation": "PRIVATE_TOKEN"},
        }
    ]
    cleaned = BENCH.sanitize_plan(raw)
    assert "PRIVATE" not in json.dumps(cleaned)
    assert cleaned[0]["Plan"]["Index Name"] == "ix_perf22_refunds_org_success"
    assert cleaned[0]["Plan"]["Plans"][0] == {"Node Type": "Result", "Actual Rows": 1}
    assert cleaned[0]["Execution Time"] == 4.2


def marker():
    return {
        "version": BENCH.VERSION,
        "database": BENCH.DATABASE,
        "project": str(BENCH.ROOT.resolve()),
        "seed": BENCH.SEED,
        "background_orders": BENCH.BACKGROUND_ORDERS,
        "ownership": "a" * 64,
    }


@pytest.mark.parametrize(
    "value,exists,comment",
    [
        (None, True, None),
        (None, False, None),
        (marker(), True, None),
        (marker(), True, "foreign-owner"),
        (marker() | {"database": "datapilot"}, True, None),
        (marker() | {"ownership": "short"}, False, None),
    ],
)
def test_existing_database_without_matching_owned_marker_refused(value, exists, comment):
    with pytest.raises(ValueError):
        BENCH.validate_marker(value, exists=exists, comment=comment)


def test_owned_intent_and_matching_database_comment_accepted():
    value = marker()
    assert BENCH.validate_marker(value, exists=False) == value
    assert (
        BENCH.validate_marker(value, exists=True, comment=f"{BENCH.VERSION}:{value['ownership']}")
        == value
    )


def test_failure_diagnostic_preserves_stage_and_state_without_driver_secret():
    from sqlalchemy.exc import OperationalError

    class Unavailable(Exception):
        sqlstate = "08006"

    error = OperationalError("private-dsn", {"password": "PRIVATE"}, Unavailable("SECRET"))
    previous = BENCH.ACTIVE_PHASE
    try:
        BENCH.phase("prepare_main_snapshot_before")
        result = BENCH.failure_metadata(error)
    finally:
        BENCH.phase(previous)
    assert result == {
        "stage": "prepare_main_snapshot_before",
        "error_type": "OperationalError",
        "driver_class": "Unavailable",
        "sqlstate": "08006",
    }
    assert "PRIVATE" not in json.dumps(result) and "SECRET" not in json.dumps(result)


def measurement_fixture(monkeypatch):
    from types import SimpleNamespace

    case = (
        "refund_total",
        SimpleNamespace(request=SimpleNamespace(period=None)),
        SimpleNamespace(mandatory_filters=()),
        False,
    )
    monkeypatch.setattr(BENCH, "compile_baseline_query", lambda *a, **k: ("baseline", {}))
    monkeypatch.setattr(BENCH, "compile_query", lambda *a, **k: ("optimized", {}))
    monkeypatch.setattr(BENCH, "expected_rows", lambda *a: [{"refund_cents": 5}])
    return case


def test_measurement_warmup_refusal_is_censored_without_six_fabricated_samples(monkeypatch):
    case = measurement_fixture(monkeypatch)
    calls = []

    def reader(engine, scope, query, parameters, *, explain=False, analyze=True):
        calls.append((query, explain, analyze))
        if query == "baseline" and not explain:
            raise TimeoutError("private-driver-text")
        return ([{"Plan": {"Node Type": "Result"}}] if explain else [{"refund_cents": 5}]), 2.0

    monkeypatch.setattr(BENCH, "reader_call", reader)
    result = BENCH.measure(None, None, [case], [])["refund_total"]
    assert result["statistics"]["baseline"] == {
        "n": 0,
        "median_ms": None,
        "p50_ms": None,
        "p95_ms": None,
    }
    assert result["completion"]["baseline"] == {
        "requested_measurements": 6,
        "observed_measurements": 0,
        "successful_measurements": 0,
        "warmup_attempts": 1,
        "total_observed_attempts": 1,
        "resource_refusals": 1,
        "incomplete": True,
    }
    assert result["statistics"]["optimized"]["n"] == 6
    assert result["plans"]["baseline"]["mode"] == "estimated_only"
    assert result["paired_delta_ms"] == []
    assert len([call for call in calls if call[0] == "baseline" and not call[1]]) == 1


@pytest.mark.parametrize("error", [ValueError("programmer-failure"), PermissionError("denied")])
def test_measurement_unexpected_errors_still_abort(monkeypatch, error):
    case = measurement_fixture(monkeypatch)

    def reader(*a, **k):
        raise error

    monkeypatch.setattr(BENCH, "reader_call", reader)
    with pytest.raises(type(error)):
        BENCH.measure(None, None, [case], [])


def test_measurement_successful_result_must_match_reference(monkeypatch):
    case = measurement_fixture(monkeypatch)
    monkeypatch.setattr(BENCH, "reader_call", lambda *a, **k: ([{"refund_cents": 6}], 1))
    with pytest.raises(ValueError, match="reference mismatch"):
        BENCH.measure(None, None, [case], [])


def test_measurement_checkpoint_skips_passed_case_without_queries(monkeypatch):
    case = measurement_fixture(monkeypatch)

    def reader(*a, **k):
        raise AssertionError("passed checkpoint case must not run")

    monkeypatch.setattr(BENCH, "reader_call", reader)
    saved = {"refund_total": {"completion": "saved-result"}}
    assert BENCH.measure(None, None, [case], [], saved=saved) == saved


def test_measurement_mid_sample_refusal_retains_pairs_without_fabricating_duration(monkeypatch):
    case = measurement_fixture(monkeypatch)
    calls = {"baseline": 0, "optimized": 0}

    def reader(engine, scope, query, parameters, *, explain=False, **kwargs):
        if explain:
            return [{"Plan": {"Node Type": "Result"}}], 1
        calls[query] += 1
        if query == "baseline" and calls[query] == 2:
            raise TimeoutError("not-a-completed-observation")
        return [{"refund_cents": 5}], 2

    monkeypatch.setattr(BENCH, "reader_call", reader)
    result = BENCH.measure(None, None, [case], [])["refund_total"]
    assert result["completion"]["baseline"]["observed_measurements"] == 6
    assert result["completion"]["baseline"]["resource_refusals"] == 1
    assert result["statistics"]["baseline"]["n"] == 5
    assert len(result["paired_delta_ms"]) == 5
    assert all(row["pair"] != 1 for row in result["paired_delta_ms"])


def test_measurement_explain_timeout_falls_back_to_estimated_plan(monkeypatch):
    attempts = []

    def reader(*a, **kwargs):
        attempts.append(kwargs["analyze"] if "analyze" in kwargs else True)
        if kwargs.get("analyze", True):
            raise TimeoutError("raw-driver-text")
        return [{"Plan": {"Node Type": "Result", "Plan Rows": 1}}], 1

    monkeypatch.setattr(BENCH, "reader_call", reader)
    result = BENCH.explain_observation(None, None, ("query", {}), unavailable=False)
    assert result["mode"] == "estimated_only" and len(result["refusals"]) == 1
    assert attempts == [True, False]


@pytest.mark.parametrize("state,recognized", [("57014", True), ("55P03", True), ("42501", False)])
def test_measurement_only_bounded_resource_sqlstates_are_censored(state, recognized):
    from sqlalchemy.exc import OperationalError

    class DriverError(Exception):
        sqlstate = state

    error = OperationalError("PRIVATE_SQL", {}, DriverError("PRIVATE_CREDENTIAL"))
    if recognized:
        result = BENCH.resource_denial(error, 3001)
        assert result["right_censored"] and result["sqlstate"] == state
        assert "PRIVATE" not in json.dumps(result)
    else:
        with pytest.raises(OperationalError):
            BENCH.resource_denial(error, 3001)


def test_checkpoint_requires_exact_sources_dataset_and_main_snapshot(monkeypatch):
    monkeypatch.setattr(BENCH, "sources", lambda: {"source": "hash"})
    before = {"database": "datapilot", "ledger": "unchanged"}
    prepared = {"manifest_sha256": "bundle-hash"}
    value = {
        "version": BENCH.VERSION,
        "method_version": BENCH.METHOD_VERSION,
        "database": BENCH.DATABASE,
        "sources": {"source": "hash"},
        "dataset": prepared,
        "main_before": before,
    }
    assert BENCH.validate_checkpoint(value, prepared, before) == value
    with pytest.raises(ValueError, match="checkpoint"):
        BENCH.validate_checkpoint(value | {"sources": {"source": "different"}}, prepared, before)


def test_pressure_warmup_refusal_leaves_other_workload_measurable(monkeypatch):
    from types import SimpleNamespace

    case = (
        "net_channel_control",
        SimpleNamespace(request=SimpleNamespace(period=None)),
        None,
        True,
    )
    raw = [{"channel": "mall", "paid_cents": 5, "refund_cents": 1}]
    total = [{"paid_cents": 5, "refund_cents": 1}]
    values = {"net_sales": {"value": 4, "unit": "CNY_cent", "unavailable_reason": None}}
    actual = {"totals": values, "rows": [{"dimensions": {"channel": "mall"}, "values": values}]}
    monkeypatch.setattr(BENCH, "compile_query", lambda *a, **k: ("query", {}))
    monkeypatch.setattr(BENCH, "expected_rows", lambda *a: raw if a[-1] else total)

    def reader(*a, **k):
        raise TimeoutError("private-driver-text")

    monkeypatch.setattr(BENCH, "reader_call", reader)
    monkeypatch.setattr(BENCH, "execute_plan", lambda *a, **k: actual)
    result = BENCH.pressure(None, None, case, [])
    assert result["warmups"]["compiled_query"]["status"] == "resource_refused"
    unavailable = result["runs"][:3]
    assert all(
        row["observed_requests"] == 0 and row["throughput_requests_s"] is None
        for row in unavailable
    )
    assert all(row["completed"] == 12 and row["errors"] == 0 for row in result["runs"][3:])


@pytest.mark.parametrize("restricted", [False, True])
def test_explain_expanding_bind_state_keeps_scope_and_parameters_separate(restricted):
    from sqlalchemy.dialects import postgresql

    from datapilot.semantic.catalog import load_catalog
    from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
    from datapilot.semantic.planner import plan_query

    catalog = load_catalog()
    scope = TrustedScope(
        principal_id="compile-only",
        label="纯编译验证",
        org_id="org_background",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
        mandatory_filters=(DimensionFilter(dimension="region", values=("east",)),)
        if restricted
        else (),
    )
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["refund_amount"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        }
    )
    plan = plan_query(request, scope, catalog)
    query, parameters = BENCH.compile_baseline_query(
        plan, scope, catalog, request.period, grouped=False, max_groups=50
    )
    expanded = BENCH.compile_explain(query, parameters, postgresql.dialect())
    assert "__[POSTCOMPILE" not in expanded.statement
    assert "org_background" not in expanded.statement
    assert expanded.parameters["scope_org_id"] == "org_background"
    assert expanded.parameters["period_start"] == parameters["period_start"]
    if restricted:
        assert expanded.parameters["policy_0_1"] == "east"
        assert "east" not in expanded.statement
