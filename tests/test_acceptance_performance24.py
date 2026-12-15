"""Offline acceptance24 measurement boundaries; no Docker/DB/model connections."""

from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

from datapilot.datasets.generate import generate_dataset
from datapilot.datasets.reference import build_events
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from scripts import benchmark_acceptance24 as bench
from scripts import prepare_acceptance24 as setup


def test_timeout_is_censored_and_excluded_from_success_percentiles():
    plan = SimpleNamespace(request=SimpleNamespace(metrics=["net_sales"]))
    operation = Mock(side_effect=SemanticError("query_timeout", "private diagnostic"))
    sample = bench.observe(operation, {"total": 0, "groups": {}}, plan)
    assert sample["status"] == "error" and sample["right_censored"] is True
    assert sample["budget_ms"] == 3000
    assert "private diagnostic" not in str(sample)
    summary = bench.summarize(
        [sample, {"status": "ok", "duration_ms": 10, "right_censored": False}]
    )
    assert summary["success_latency"]["p95_ms"] == 10
    assert summary["success_count"] == summary["error_count"] == 1
    assert summary["right_censored_count"] == 1 and summary["error_rate"] == 0.5
    empty = bench.summarize([sample])
    assert empty["success_latency"]["p50_ms"] is None


def test_wrong_metrics_fail_oracle_without_becoming_a_success_sample():
    plan = SimpleNamespace(request=SimpleNamespace(metrics=["refund_amount"]))
    result = {"totals": {"refund_amount": {"value": 5}}, "rows": []}
    sample = bench.observe(lambda: result, {"total": 6, "groups": {}}, plan)
    assert sample["error_code"] == "oracle_mismatch"
    assert sample["reference_match"] is False and sample["right_censored"] is False


def test_concurrency_batch_records_every_real_call_against_same_oracle():
    plan = SimpleNamespace(request=SimpleNamespace(metrics=["refund_amount"]))
    operation = Mock(return_value={"totals": {"refund_amount": {"value": 0}}, "rows": []})
    samples = bench.measure_batch(operation, {"total": 0, "groups": {}}, plan, 4)
    assert operation.call_count == 4
    assert len(samples) == 4 and all(s["reference_match"] for s in samples)


def test_estimated_reader_plan_resolves_and_passes_committed_delegation_before_snapshot(
    monkeypatch,
):
    order = []
    engine, connector = MagicMock(), MagicMock()
    token = "fixed-offline-delegation-" + "x" * 40
    scope = object()

    def provider(requested_scope):
        assert requested_scope is scope
        order.append("resolve_delegation")
        return token

    def connect():
        order.append("reader_snapshot")
        return connector

    engine._datapilot_delegation = provider
    engine.connect.side_effect = connect
    connection = connector.execution_options.return_value.__enter__.return_value
    connection.exec_driver_sql.return_value.scalar_one.return_value = [
        {"Plan": {"Node Type": "Result"}}
    ]
    bind = Mock()
    monkeypatch.setattr(bench, "bind_reader_scope", bind)
    monkeypatch.setattr(bench, "compile_query", lambda *a, **kw: (object(), {}))
    monkeypatch.setattr(
        bench.base,
        "compile_explain",
        lambda *a: SimpleNamespace(statement="SELECT 1", parameters={}),
    )
    plan = SimpleNamespace(request=SimpleNamespace(period=object(), group_by=[]))
    result = bench.estimated_reader_plan(
        engine, {"plan": plan, "scope": scope, "catalog": object()}
    )
    assert order == ["resolve_delegation", "reader_snapshot"]
    bind.assert_called_once_with(connection, scope, delegation=token)
    assert result["kind"] == "estimated_only_no_analyze"


def test_pilot_controls_bounded_sample_budget_and_errors_cost_full_timeout():
    pilot = {"samples": {"small": {"net": {"duration_ms": 1, "status": "error"}}}}
    budget = bench.sample_budget(pilot, 2, 120)
    assert budget["pilot_service_seconds"] == 3
    assert budget["samples_per_case_by_concurrency"] == {"1": 2, "2": 4, "4": 8}
    segmented = bench.sample_budget(pilot, 6, 20)
    assert segmented["segmented"] is True and segmented["pairs"] == 6
    assert segmented["estimated_wall_seconds"] > 20
    for pairs in (True, 0, 7):
        with pytest.raises(ValueError):
            bench.sample_budget(pilot, pairs, 120)


def test_pressure_timeouts_are_observed_capacity_but_core_and_other_errors_fail():
    import copy

    success = {"status": "ok", "reference_match": True, "duration_ms": 10, "right_censored": False}
    samples = {
        scale: {
            name: {str(c): [dict(success) for _ in range(c)] for c in bench.CONCURRENCIES}
            for name in bench.CASE_NAMES
        }
        for scale in setup.SCALES
    }
    timeout = {
        "status": "error",
        "error_code": "query_timeout",
        "right_censored": True,
        "duration_ms": 3010,
    }
    samples["large"]["paid_count"]["4"][0] = timeout
    verdict = bench.acceptance_verdict(samples, 1)
    assert verdict["passed"] and verdict["status"] == "passed_with_pressure_timeouts"
    summary = bench.summarize(samples["large"]["paid_count"]["4"])
    assert summary["error_count"] == 1 and summary["success_latency"]["p95_ms"] == 10
    bad = copy.deepcopy(samples)
    bad["large"]["paid_count"]["4"][0]["error_code"] = "query_pool_busy"
    assert not bench.acceptance_verdict(bad, 1)["passed"]
    bad = copy.deepcopy(samples)
    bad["large"]["paid_count"]["1"][0] = timeout
    assert not bench.acceptance_verdict(bad, 1)["scales"]["large"]["core_c1_correct_success"]
    bad = copy.deepcopy(samples)
    bad["large"]["paid_count"]["4"].pop()
    assert not bench.acceptance_verdict(bad, 1)["scales"]["large"]["all_planned_requests_observed"]


def test_quiet_recheck_reuses_only_source_equivalent_successes_and_exact_two_failures():
    previous = {
        "prepared_sha256": "dataset",
        "sources": {
            "src/datapilot/semantic/execute.py": "core",
            "scripts/benchmark_acceptance24.py": "old",
        },
        "samples": {
            scale: {name: {"status": "ok", "reference_match": True} for name in bench.CASE_NAMES}
            for scale in setup.SCALES
        },
    }
    for scale, name in bench.QUIET_TARGETS:
        previous["samples"][scale][name] = {"status": "error", "error_code": "query_timeout"}
    current = {
        "src/datapilot/semantic/execute.py": "core",
        "scripts/benchmark_acceptance24.py": "new",
    }
    assert bench.validate_quiet_recheck(previous, current, "dataset") == bench.QUIET_TARGETS
    with pytest.raises(ValueError, match="source changed"):
        bench.validate_quiet_recheck(
            previous, {**current, "src/datapilot/semantic/execute.py": "different"}, "dataset"
        )
    previous["samples"]["small"]["refund_total"]["reference_match"] = False
    with pytest.raises(ValueError, match="oracle"):
        bench.validate_quiet_recheck(previous, current, "dataset")


def test_estimated_grouped_shape_uses_actual_grouped_totals_compiler(monkeypatch):
    engine = MagicMock()
    engine._datapilot_delegation = "x" * 48
    connection = engine.connect.return_value.execution_options.return_value.__enter__.return_value
    connection.exec_driver_sql.return_value.scalar_one.return_value = [
        {"Plan": {"Node Type": "Result"}}
    ]
    grouped = Mock(return_value=(object(), {}))
    monkeypatch.setattr(bench, "compile_grouped_totals", grouped)
    monkeypatch.setattr(
        bench, "compile_query", lambda *a, **kw: pytest.fail("legacy grouped compiler")
    )
    monkeypatch.setattr(bench, "bind_reader_scope", Mock())
    monkeypatch.setattr(
        bench.base,
        "compile_explain",
        lambda *a: SimpleNamespace(statement="SELECT 1", parameters={}),
    )
    case = {
        "plan": SimpleNamespace(request=SimpleNamespace(group_by=["channel"], period=object())),
        "scope": object(),
        "catalog": object(),
    }
    result = bench.estimated_reader_plan(engine, case)
    assert grouped.call_count == 1 and result["compiler"] == "compile_grouped_totals"


def test_segmented_run_checkpoints_all_batches_and_resume_never_repeats_completed_calls(
    monkeypatch, tmp_path
):
    import hashlib
    import json

    output = tmp_path / "performance"
    output.mkdir()
    prepared_raw = b"{}"
    (tmp_path / "prepared24.json").write_bytes(prepared_raw)
    fake_sources = {"source": "frozen"}
    samples = {"small": {name: {"status": "ok", "duration_ms": 1} for name in bench.CASE_NAMES}}
    (output / "quiet-recheck24.json").write_text(
        json.dumps(
            {
                "status": "passed",
                "sources": fake_sources,
                "prepared_sha256": hashlib.sha256(prepared_raw).hexdigest(),
                "effective_pilot_samples": samples,
            }
        ),
        encoding="utf8",
    )
    monkeypatch.setattr(bench, "OUTPUT", output)
    monkeypatch.setattr(setup, "DATA", tmp_path)
    monkeypatch.setattr(setup, "SCALES", {"small": ("datapilot", 1000)})
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    monkeypatch.setattr(bench, "sources", lambda: fake_sources)
    monkeypatch.setattr(bench, "environment", lambda: {})
    monkeypatch.setattr(bench, "legacy_evidence", lambda: [])
    monkeypatch.setattr(bench, "close_runtime", lambda runtime: None)
    request = Mock()
    request.metrics = ["refund_amount"]
    request.model_dump.return_value = {}
    runtime = {
        "engines": {"reader": object()},
        "database_profile": {},
        "visible_scope": {},
        "estimated_reader_plans": {},
        "cases": [
            {
                "name": name,
                "plan": SimpleNamespace(request=request),
                "scope": SimpleNamespace(mandatory_filters=[]),
                "catalog": object(),
                "expected": {"total": 0, "groups": {}},
            }
            for name in bench.CASE_NAMES
        ],
    }
    prepare = Mock(return_value={"small": runtime})
    monkeypatch.setattr(bench, "prepare_runtime", prepare)
    execute = Mock(return_value={"totals": {"refund_amount": {"value": 0}}, "rows": []})
    monkeypatch.setattr(bench, "execute_plan", execute)
    result = bench.segmented_run(pairs=1, max_wall_seconds=120)
    assert result["status"] == "passed" and execute.call_count == 35
    prepare.assert_called_once_with({}, selected_scales={"small"})
    record = json.loads((output / "benchmark24.json").read_bytes())
    assert record["acceptance"]["scales"]["small"]["all_planned_requests_observed"]
    bench.segmented_run(pairs=1, max_wall_seconds=120, resume=True)
    assert execute.call_count == 35 and prepare.call_count == 1


@pytest.mark.parametrize(
    "role,database",
    [
        ("admin", "datapilot_perf22"),
        ("reader", "datapilot_test"),
        ("evil", "datapilot"),
        ("reader", "../datapilot"),
    ],
)
def test_isolated_connections_reject_all_unapproved_targets_before_reading_secrets(
    role, database, monkeypatch
):
    monkeypatch.setattr(setup, "private_record", lambda: pytest.fail("secret read"))
    with pytest.raises(ValueError):
        setup.url(role, database)


def test_fixed_connection_does_not_read_main_env_or_accept_remote_redirect(monkeypatch):
    monkeypatch.setattr(
        setup,
        "private_record",
        lambda: {"port": 55433, "passwords": {role: "x" * 48 for role in setup.ROLES}},
    )
    # URL has no externally supplied host, database, or port even if callers
    # monkeypatch the validated record. Real private_record refuses port 55433.
    url = setup.url("reader", "datapilot_perf24_mid")
    assert url.host == "127.0.0.1" and url.port == 55435
    assert url.username == "datapilot_reader" and url.database == "datapilot_perf24_mid"


def test_settings_explicitly_ignore_main_semantic_access_environment(monkeypatch):
    monkeypatch.setenv("DATAPILOT_SEMANTIC_ACCESS_FILE", str(setup.ROOT / "data/secrets/main.json"))
    monkeypatch.setenv("DATAPILOT_MODEL_ENABLED", "true")
    monkeypatch.setenv("DATAPILOT_QUERY_CACHE_ENABLED", "true")
    monkeypatch.setattr(
        setup,
        "private_record",
        lambda: {"port": setup.PORT, "passwords": {role: "x" * 48 for role in setup.ROLES}},
    )
    config = setup.settings()
    assert config.semantic_access_file is None
    assert not config.model_enabled and not config.query_cache_enabled and not config.queue_enabled
    assert config.data_dir == setup.DATA


def test_output_cannot_overwrite_legacy_or_escape_fixed_acceptance_root(tmp_path):
    with pytest.raises(ValueError):
        setup.safe_path(setup.ROOT / "data/performance/22-benchmark.json")
    with pytest.raises(ValueError):
        setup.safe_path(tmp_path / "evidence.json")
    assert setup.safe_path(setup.DATA / "performance/pilot24.json").is_relative_to(setup.DATA)


def test_migration_requires_explicit_unique_matching_0019_head(monkeypatch):
    script = Mock()
    script.get_heads.return_value = ["0018_deployment_gate"]
    monkeypatch.setattr(setup.ScriptDirectory, "from_config", lambda _: script)
    with pytest.raises(ValueError, match="0019"):
        setup.migration_config("0018_deployment_gate")
    script.get_heads.return_value = ["0019_rls", "0020_unknown"]
    with pytest.raises(ValueError, match="unique"):
        setup.migration_config("0019_rls")


def test_upgrade20_requires_explicit_unique_head_and_exact_frozen_source(monkeypatch):
    script = Mock()
    script.get_heads.return_value = ["0020_parent_tuple_sets"]
    monkeypatch.setattr(setup.ScriptDirectory, "from_config", lambda _: script)
    assert setup.migration_config("0020_parent_tuple_sets")
    monkeypatch.setattr(setup, "REVISION20_SHA", "different")
    with pytest.raises(setup.PreparationError, match="revision20_source"):
        setup.migration_config("0020_parent_tuple_sets")
    script.get_heads.return_value = ["0021_unknown"]
    with pytest.raises(ValueError, match="frozen"):
        setup.migration_config("0021_unknown")


def test_upgrade20_archives_prepared_and_historical_results_without_overwrite(
    monkeypatch, tmp_path
):
    import json

    monkeypatch.setattr(setup, "DATA", tmp_path)
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    performance = tmp_path / "performance"
    performance.mkdir()
    (performance / "pilot24.json").write_bytes(b'{"status":"completed_with_errors"}')
    original = b'{"migration":"0019_dimension_initplans"}'
    archive = setup.archive_revision19(original)
    (performance / "pilot24.json").write_bytes(b'{"status":"different_current_attempt"}')
    assert setup.archive_revision19(original) == archive
    assert (archive / "prepared24.json").read_bytes() == original
    assert (
        json.loads((archive / "performance/pilot24.json").read_bytes())["status"]
        == "completed_with_errors"
    )
    assert json.loads((archive / "archive-manifest.json").read_bytes())[
        "historical_results_remain_0019"
    ]


def test_upgrade20_bundle_validation_rejects_changed_payload(monkeypatch, tmp_path):
    import hashlib
    import json

    monkeypatch.setattr(setup, "SCALES", {"small": ("datapilot", 1000)})
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    payload = bundle / "orders.jsonl"
    payload.write_bytes(b"{}\n")
    manifest = {
        "files": {"orders.jsonl": {"sha256": hashlib.sha256(payload.read_bytes()).hexdigest()}}
    }
    raw = json.dumps(manifest).encode()
    (bundle / "manifest.json").write_bytes(raw)
    prepared = {
        "migration": "0019_dimension_initplans",
        "port": 55435,
        "scales": {
            "small": {
                "database": "datapilot",
                "background_orders": 1000,
                "bundle": bundle,
                "manifest_sha256": hashlib.sha256(raw).hexdigest(),
                "dataset": manifest,
            }
        },
    }
    setup.validate_upgrade_prepared(prepared, "0020_parent_tuple_sets")
    payload.write_bytes(b"changed\n")
    with pytest.raises(setup.PreparationError, match="bundle_file"):
        setup.validate_upgrade_prepared(prepared, "0020_parent_tuple_sets")


def test_upgrade20_pilot_and_formal_gate_cannot_reuse_schema19_observations(monkeypatch, tmp_path):
    import json

    monkeypatch.setattr(setup, "DATA", tmp_path)
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    output = tmp_path / "performance"
    output.mkdir()
    monkeypatch.setattr(bench, "OUTPUT", output)
    (tmp_path / "prepared24.json").write_text(
        json.dumps({"migration": "0020_parent_tuple_sets"}), encoding="utf8"
    )
    (output / "pilot24.json").write_text('{"status":"passed"}', encoding="utf8")
    (output / "quiet-recheck24.json").write_text('{"status":"passed"}', encoding="utf8")
    with pytest.raises(ValueError, match="explicit --pilot-after-upgrade"):
        bench.run(pilot=True)
    with pytest.raises(FileNotFoundError, match="schema20"):
        bench.segmented_run(pairs=2, max_wall_seconds=120)


def test_upgrade21_frozen_head_and_exact20_predecessor_are_required(monkeypatch):
    script = Mock()
    script.get_heads.return_value = ["0021_fullscope_fk_fastpath"]
    monkeypatch.setattr(setup.ScriptDirectory, "from_config", lambda _: script)
    assert setup.migration_config("0021_fullscope_fk_fastpath")
    monkeypatch.setattr(setup, "SCALES", {})
    prepared = {"migration": "0020_parent_tuple_sets", "scales": {}, "port": 55435}
    setup.validate_upgrade_prepared(prepared, "0021_fullscope_fk_fastpath")
    prepared["migration"] = "0019_dimension_initplans"
    with pytest.raises(setup.PreparationError, match="exact_predecessor"):
        setup.validate_upgrade_prepared(prepared, "0021_fullscope_fk_fastpath")
    monkeypatch.setattr(setup, "REVISION21_SHA", "wrong frozen source")
    with pytest.raises(setup.PreparationError, match="revision21_source"):
        setup.migration_config("0021_fullscope_fk_fastpath")


def test_upgrade21_archive_keeps_schema20_failures_immutable(monkeypatch, tmp_path):
    import json

    monkeypatch.setattr(setup, "DATA", tmp_path)
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    directory = tmp_path / "performance/schema20"
    directory.mkdir(parents=True)
    pilot = directory / "pilot24.json"
    pilot.write_bytes(b'{"status":"completed_with_errors","samples":{"large":{"paid":"timeout"}}}')
    old = b'{"migration":"0020_parent_tuple_sets"}'
    archive = setup.archive_revision19(old)
    assert archive.name.startswith("schema20-")
    preserved = (archive / "performance/schema20/pilot24.json").read_bytes()
    pilot.write_bytes(b'{"status":"another attempt"}')
    assert setup.archive_revision19(old) == archive
    assert (archive / "performance/schema20/pilot24.json").read_bytes() == preserved
    manifest = json.loads((archive / "archive-manifest.json").read_bytes())
    assert manifest["historical_revision"] == "0020_parent_tuple_sets"
    assert manifest["historical_results_are_current_acceptance"] is False


def test_upgrade21_pilot_requires_new_schema21_evidence_not_schema20(monkeypatch, tmp_path):
    import json

    monkeypatch.setattr(setup, "DATA", tmp_path)
    monkeypatch.setattr(setup, "safe_path", lambda path: path)
    output = tmp_path / "performance"
    (output / "schema20").mkdir(parents=True)
    monkeypatch.setattr(bench, "OUTPUT", output)
    (tmp_path / "prepared24.json").write_text(
        json.dumps({"migration": "0021_fullscope_fk_fastpath"}), encoding="utf8"
    )
    (output / "schema20/pilot24.json").write_text('{"status":"passed"}', encoding="utf8")
    assert bench.evidence_schema({"migration": "0021_fullscope_fk_fastpath"}) == "schema21"
    with pytest.raises(ValueError, match="explicit --pilot-after-upgrade"):
        bench.run(pilot=True)
    with pytest.raises(FileNotFoundError, match="schema21"):
        bench.segmented_run(pairs=2, max_wall_seconds=120)


def test_post_import_vacuum_is_autocommit_and_records_static_data_condition(monkeypatch):
    engine = MagicMock()
    connection = engine.connect.return_value.execution_options.return_value.__enter__.return_value
    connection.scalar.return_value = "datapilot_perf24_mid"
    connection.execute.return_value.mappings.return_value = []
    monkeypatch.setattr(setup, "RETAIL_TABLES", {"orders": object(), "payments": object()})
    record = setup.maintain_import(engine)
    engine.connect.return_value.execution_options.assert_called_once_with(
        isolation_level="AUTOCOMMIT"
    )
    assert [c.args[0] for c in connection.exec_driver_sql.call_args_list] == [
        "VACUUM (ANALYZE) retail.orders",
        "VACUUM (ANALYZE) retail.payments",
    ]
    assert "static simulated import" in record["data_condition"]


def test_post_import_vacuum_refuses_historical_performance_database_before_sql():
    engine = MagicMock()
    connection = engine.connect.return_value.execution_options.return_value.__enter__.return_value
    connection.scalar.return_value = "datapilot_perf22"
    with pytest.raises(ValueError, match="acceptance database"):
        setup.maintain_import(engine)
    connection.exec_driver_sql.assert_not_called()


def test_fresh_builtin_comment_requires_exact_empty_cluster_and_verified_docker_topology():
    record = {
        "Id": "isolated-test-id",
        "Config": {
            "Labels": {
                "com.docker.compose.project": "datapilot-acceptance24",
                "com.docker.compose.service": "postgres",
                "com.docker.compose.project.config_files": str(
                    setup.ROOT / "deploy/compose.acceptance24.yaml"
                ),
            }
        },
        "Mounts": [
            {
                "Destination": "/var/lib/postgresql",
                "Type": "bind",
                "RW": True,
                "Source": str(setup.DATA / "postgres"),
            }
        ],
        "NetworkSettings": {"Ports": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": "55435"}]}},
        "State": {"Running": True, "Health": {"Status": "healthy"}},
        "HostConfig": {"Memory": 768 * 1024 * 1024, "NanoCpus": 1_000_000_000},
    }
    assert setup.validate_container_topology(record)["port"] == 55435
    setup.validate_fresh_cluster(
        setup.BUILTIN_POSTGRES_COMMENT,
        ["datapilot_admin"],
        ["postgres"],
        False,
        topology_verified=True,
    )
    for comment, roles, databases, relations, topology in (
        (None, ["datapilot_admin"], ["postgres"], False, True),
        ("unknown comment", ["datapilot_admin"], ["postgres"], False, True),
        (setup.BUILTIN_POSTGRES_COMMENT, ["datapilot_admin", "unknown"], ["postgres"], False, True),
        (setup.BUILTIN_POSTGRES_COMMENT, ["datapilot_admin"], ["postgres", "unknown"], False, True),
        (setup.BUILTIN_POSTGRES_COMMENT, ["datapilot_admin"], ["postgres"], True, True),
        (setup.BUILTIN_POSTGRES_COMMENT, ["datapilot_admin"], ["postgres"], False, False),
    ):
        with pytest.raises(setup.PreparationError) as rejected:
            setup.validate_fresh_cluster(
                comment, roles, databases, relations, topology_verified=topology
            )
        assert rejected.value.code == "acceptance_fresh_cluster_rejected"
    record["NetworkSettings"]["Ports"]["5432/tcp"][0]["HostPort"] = "55433"
    with pytest.raises(setup.PreparationError, match="container_topology"):
        setup.validate_container_topology(record)


def test_python_oracle_preserves_paid_dedup_refunds_east_and_zero_groups():
    store = Mock()
    _, cases = bench.base.contexts(store)
    events = build_events(generate_dataset(seed=setup.SEED, background_orders=1000))
    results = {name: bench.oracle(events, plan, scope) for name, plan, scope, _ in cases}
    assert set(results) == {
        "refund_total",
        "paid_count",
        "net_channel_control",
        "east_refund",
        "refund_channel_zero_groups",
    }
    assert results["paid_count"]["total"] > 0
    assert results["east_refund"]["total"] <= results["refund_total"]["total"]
    assert (
        sum(results["net_channel_control"]["groups"].values())
        == results["net_channel_control"]["total"]
    )
    assert results["refund_channel_zero_groups"]["groups"]
    assert set(results["refund_channel_zero_groups"]["groups"].values()) == {0}
    # Independent oracle comes from raw payment/refund events and never calls
    # production SQL evaluation or execute_plan to build its expected values.
    assert load_catalog().version


def test_partial_runtime_initialization_disposes_engines_on_failure(monkeypatch):
    engines = {}
    monkeypatch.setattr(setup, "safe_path", lambda p: p)
    monkeypatch.setattr(
        bench, "load_bundle", lambda p: (_ for _ in ()).throw(ValueError("bad bundle"))
    )
    prepared = {
        "scales": {
            "small": {
                "database": "datapilot",
                "background_orders": 1000,
                "bundle": setup.DATA / "datasets/small",
            }
        }
    }
    monkeypatch.setattr(
        setup, "engine", lambda *args, **kwargs: engines.setdefault(args[0], Mock())
    )
    with pytest.raises(ValueError, match="bad bundle"):
        bench.prepare_runtime(prepared)
    assert not engines
