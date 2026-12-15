"""Changed paths cannot become shell commands or silently bypass an offline gate."""

import importlib.util
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/select_affected_tests.py"
SPEC = importlib.util.spec_from_file_location("affected_selection21", SCRIPT)
selector = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = selector
SPEC.loader.exec_module(selector)


@pytest.fixture
def checkout(tmp_path):
    for path in (*selector.REVIEWED_TESTS, *selector.NODE_TESTS):
        target = tmp_path / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    return tmp_path


def test_query_change_selects_existing_policy_and_security_only(checkout):
    selection = selector.select_tests(["src/datapilot/query/policy.py"], root=checkout)
    assert selection.python_tests == (
        "tests/test_evaluation_security.py",
        "tests/test_query.py",
    )
    assert not selection.mapping_gaps
    assert not selection.node_tests


def test_new_evaluation_and_workflow_select_bounded_evaluation_family(checkout):
    selection = selector.select_tests(
        ["src/datapilot/evaluation/security.py", ".github/workflows/quality.yml"],
        root=checkout,
    )
    assert set(selection.python_tests) == set((*selector.EVALUATION, *selector.SELECTOR))
    assert not selection.mapping_gaps


def test_unmapped_production_and_unreviewed_test_fail_closed(checkout):
    selection = selector.select_tests(
        ["src/datapilot/new_service/transport.py", "tests/test_new_external_service.py"],
        root=checkout,
    )
    assert len(selection.mapping_gaps) == 2
    assert not selection.python_tests


def test_document_only_change_runs_no_application_tests(checkout):
    selection = selector.select_tests(["docs/course/21-质量.md", "README.md"], root=checkout)
    assert selection.python_tests == ()
    assert selection.mapping_gaps == ()


def test_deleted_test_is_not_executed_and_is_reported(checkout):
    (checkout / "tests/test_query.py").unlink()
    selection = selector.select_tests(["tests/test_query.py"], root=checkout)
    assert selection.python_tests == selector.SELECTOR
    assert selection.deleted_paths == ("tests/test_query.py",)
    assert selection.mapping_gaps == ("tests/test_query.py",)


def test_deleting_coverage_cannot_turn_changed_policy_green(checkout):
    (checkout / "tests/test_query.py").unlink()
    selection = selector.select_tests(
        ["tests/test_query.py", "src/datapilot/query/policy.py"], root=checkout
    )
    assert selection.mapping_gaps == ("tests/test_query.py",)
    assert "tests/test_query.py" not in selection.python_tests


@pytest.mark.parametrize("path", ["src/datapilot/tasks/control.py", "src/datapilot/api/tasks.py"])
def test_task_control_and_api_include_offline_cancellation_coverage(checkout, path):
    selection = selector.select_tests([path], root=checkout)
    assert "tests/test_task_cancellation.py" in selection.python_tests
    assert not selection.mapping_gaps


def test_workbench_selects_existing_csp_and_asset_whitelist_coverage(checkout):
    selection = selector.select_tests(["src/datapilot/api/workbench.py"], root=checkout)
    assert "tests/test_interaction_api.py" in selection.python_tests
    assert not selection.mapping_gaps


def test_telemetry_regression_is_reviewed_and_selected_for_observability(checkout):
    selection = selector.select_tests(
        [
            "tests/test_evaluation_telemetry.py",
            "src/datapilot/observability/recorder.py",
            "src/datapilot/observability/logging.py",
        ],
        root=checkout,
    )
    assert "tests/test_evaluation_telemetry.py" in selection.python_tests
    assert "tests/test_evaluation_telemetry.py" in selector.EVALUATION
    assert not selection.mapping_gaps


def test_deleted_source_still_selects_its_reviewed_family(checkout):
    selection = selector.select_tests(["src/datapilot/query/policy.py"], root=checkout)
    assert "tests/test_query.py" in selection.python_tests
    assert "src/datapilot/query/policy.py" in selection.deleted_paths
    assert selection.lint_paths == ()


@pytest.mark.parametrize(
    "path", ["../private.py", "C:/outside.py", "/tmp/outside.py", "-shell.py", "a\n.py"]
)
def test_unsafe_changed_paths_cannot_be_used_as_arguments(checkout, path):
    with pytest.raises(ValueError, match="invalid_changed_path"):
        selector.select_tests([path], root=checkout)


def test_windows_separators_normalize_to_repository_paths(checkout):
    selection = selector.select_tests(["src\\datapilot\\query\\policy.py"], root=checkout)
    assert "tests/test_query.py" in selection.python_tests


def test_rename_diff_keeps_both_old_and_new_paths(monkeypatch):
    calls = []

    def run(command, **kwargs):
        calls.append((command, kwargs))
        return SimpleNamespace(stdout=b"src/datapilot/query/old.py\0src/datapilot/new/new.py\0")

    monkeypatch.setattr(selector.subprocess, "run", run)
    paths = selector.changed_paths("1" * 40, "2" * 40)
    assert paths == ("src/datapilot/query/old.py", "src/datapilot/new/new.py")
    assert "--no-renames" in calls[0][0]
    assert calls[0][0][-1] == "--"
    assert "shell" not in calls[0][1]
    selection = selector.select_tests(paths)
    assert "src/datapilot/new/new.py" in selection.mapping_gaps


@pytest.mark.parametrize("base", ["HEAD~1", "--help", "0" * 40])
def test_git_diff_rejects_ambiguous_or_option_shaped_base(base):
    with pytest.raises(ValueError):
        selector.changed_paths(base, "2" * 40)


def test_missing_mapped_test_is_a_gap_instead_of_empty_success(checkout):
    (checkout / "tests/test_evaluation_security.py").unlink()
    selection = selector.select_tests(["src/datapilot/query/policy.py"], root=checkout)
    assert selection.mapping_gaps == ("tests/test_evaluation_security.py",)


def test_runner_uses_explicit_argv_and_excludes_postgres(monkeypatch, checkout):
    calls = []
    monkeypatch.setattr(selector, "ROOT", checkout)
    monkeypatch.setattr(selector, "changed_paths", lambda *_: ("src/datapilot/query/policy.py",))
    monkeypatch.setattr(
        selector.subprocess,
        "run",
        lambda command, **_: calls.append(command) or SimpleNamespace(returncode=0),
    )
    output = checkout / "data/verification/21-selection.json"
    assert selector.main(["--run", "--output", str(output)]) == 0
    assert len(calls) == 1
    assert calls[0][:6] == [sys.executable, "-m", "pytest", "-q", "-m", "not postgres"]
    assert "tests" not in calls[0]
    assert calls[0][-2:] == ["tests/test_evaluation_security.py", "tests/test_query.py"]


def test_mapping_gap_returns_nonzero_before_running_any_test(monkeypatch, checkout):
    monkeypatch.setattr(selector, "ROOT", checkout)
    monkeypatch.setattr(selector, "changed_paths", lambda *_: ("src/datapilot/unmapped.py",))
    monkeypatch.setattr(
        selector.subprocess, "run", lambda *_args, **_kwargs: pytest.fail("must not run")
    )
    assert (
        selector.main(["--run", "--output", str(checkout / "data/verification/21-gap.json")]) == 2
    )


def test_stage22_production_seams_select_reviewed_offline_coverage(checkout):
    expected = {
        "src/datapilot/query_cache/service.py": {"query_cache22", "cache_benchmark22"},
        "src/datapilot/governance/rate.py": {"governance22", "performance_api22"},
        "src/datapilot/runtime_resources.py": {"runtime_resources22", "runtime_protection22"},
        "src/datapilot/semantic/execute.py": {"query_performance22", "evaluation_security"},
        "src/datapilot/model/budget.py": {"governance22", "governance_pg22"},
        "src/datapilot/model/provider.py": {"runtime_protection22"},
        "src/datapilot/recovery/crypto.py": {"runtime_protection22"},
        "src/datapilot/recovery/runtime.py": {"governance22"},
        "src/datapilot/recovery/store.py": {"governance22", "governance_pg22"},
        "src/datapilot/tasks/store.py": {"governance22", "governance_pg22"},
        "src/datapilot/tasks/worker.py": {"governance22"},
        "src/datapilot/app.py": {"performance_api22", "runtime_protection22"},
        "src/datapilot/config.py": {"performance_api22", "runtime_resources22"},
        "src/datapilot/persistence/runtime.py": {"performance_api22"},
        "src/datapilot/api/model.py": {"performance_api22", "runtime_protection22"},
        "src/datapilot/api/queries.py": {"performance_api22", "runtime_protection22"},
        "src/datapilot/api/tools.py": {"performance_api22", "runtime_protection22"},
        "src/datapilot/mcp_client/factory.py": {"query_cache22", "runtime_resources22"},
        "src/datapilot/mcp_server/__main__.py": {"query_cache22", "runtime_resources22"},
        "src/datapilot/mcp_server/server.py": {"query_cache22"},
        "src/datapilot/mcp_server/settings.py": {"query_cache22", "runtime_resources22"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert {f"tests/test_{name}.py" for name in names} <= set(selected.python_tests), path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path


def test_stage22_tools_resources_and_test_files_have_explicit_offline_mapping(checkout):
    expected = {
        "compose.yaml": {
            "runtime_resources22", "deployment_runtime23",
            "deployment_image23", "release_version24",
        },
        "infra/redis-runtime.conf": {"runtime_resources22"},
        "migrations/versions/0016_query_cache_source.py": {
            "query_cache22",
            "performance_benchmark22",
            "cache_benchmark22",
        },
        "scripts/prepare_runtime22.py": {"runtime_resources22"},
        "scripts/benchmark_stage22.py": {"performance_benchmark22", "query_performance22"},
        "scripts/benchmark_cache22.py": {"cache_benchmark22"},
        "scripts/perf_sql_helpers22.py": {"query_performance22", "performance_benchmark22"},
        "scripts/verify_stage22.py": {"performance_verifier22"},
        "scripts/verify_stage15.py": {"performance_verifier22"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
    for name in (
        "query_cache22",
        "query_performance22",
        "governance22",
        "governance_pg22",
        "performance_api22",
        "runtime_protection22",
        "runtime_resources22",
        "performance_benchmark22",
        "cache_benchmark22",
        "performance_verifier22",
    ):
        path = f"tests/test_{name}.py"
        selected = selector.select_tests([path], root=checkout)
        assert selected.python_tests == (path,)
        assert not selected.mapping_gaps


def test_stage22_mapping_keeps_unknown_paths_and_deleted_coverage_closed(checkout):
    unknown = (
        "scripts/benchmark_unknown22.py",
        "migrations/versions/0017_unknown.py",
        "infra/redis-unknown.conf",
        "src/datapilot/unknown22/service.py",
        "tests/test_unreviewed22.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert set(selected.mapping_gaps) == set(unknown)
    assert not selected.python_tests
    (checkout / "tests/test_query_cache22.py").unlink()
    selected = selector.select_tests(
        ["src/datapilot/query_cache/service.py", "tests/test_query_cache22.py"], root=checkout
    )
    assert selected.mapping_gaps == ("tests/test_query_cache22.py",)
    assert "tests/test_query_cache22.py" not in selected.python_tests
    assert "tests/test_affected_test_selection.py" in selected.python_tests


def test_stage22_rls_experiments_and_refund_index_keep_exact_offline_boundaries(checkout):
    expected = {
        "scripts/verify_rls_performance22.py": {"rls_performance22"},
        "migrations/experiments/0017_rls_scope_sets.py": {"rls_performance22"},
        "migrations/experiments/0018_cache_policy_epoch.py": {"rls_performance22"},
        "migrations/versions/0017_refund_time_index.py": {
            "rls_performance22",
            "query_performance22",
        },
        "tests/test_rls_performance22.py": {"rls_performance22"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
    unknown = (
        "migrations/experiments/0019_unknown.py",
        "migrations/versions/0018_unknown.py",
        "scripts/verify_unknown22.py",
        "scripts/benchmark_rls_profile22.py",
        "tests/test_rls_profile22.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert set(selected.mapping_gaps) == set(unknown)
    assert not selected.python_tests
    (checkout / "tests/test_rls_performance22.py").unlink()
    selected = selector.select_tests(
        ["migrations/versions/0017_refund_time_index.py"], root=checkout
    )
    assert selected.mapping_gaps == ("tests/test_rls_performance22.py",)


def test_stage23_runtime_seams_preserve_existing_and_add_offline_contracts(checkout):
    paths = (
        "src/datapilot/app.py",
        "src/datapilot/config.py",
        "src/datapilot/persistence/local.py",
        "src/datapilot/persistence/runtime.py",
        "src/datapilot/mcp_client/factory.py",
        "src/datapilot/mcp_server/settings.py",
        "src/datapilot/mcp_server/__main__.py",
        "src/datapilot/runtime_resources.py",
        "src/datapilot/tasks/broker.py",
    )
    for path in paths:
        selected = selector.select_tests([path], root=checkout)
        assert "tests/test_deployment_runtime23.py" in selected.python_tests, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    selected = selector.select_tests(["src/datapilot/tasks/broker.py"], root=checkout)
    assert "tests/test_task_broker.py" in selected.python_tests
    selected = selector.select_tests(["src/datapilot/runtime_resources.py"], root=checkout)
    assert "tests/test_runtime_resources22.py" in selected.python_tests
    assert "tests/test_runtime_protection22.py" in selected.python_tests


def test_stage23_new_modules_tools_and_reviewed_tests_have_exact_offline_mapping(checkout):
    expected = {
        "src/datapilot/deployment/__init__.py": {"deployment_runtime23"},
        "src/datapilot/deployment/network.py": {"deployment_runtime23"},
        "src/datapilot/deployment/bootstrap.py": {"deployment_runtime23", "release_version24"},
        "src/datapilot/deployment/health.py": {"deployment_runtime23"},
        "src/datapilot/deployment/quarantine.py": {"deployment_runtime23"},
        "src/datapilot/deployment/__main__.py": {"deployment_runtime23"},
        "src/datapilot/backup/__init__.py": {"backup23"},
        "src/datapilot/backup/files.py": {"backup23"},
        "src/datapilot/backup/database.py": {"backup23"},
        "src/datapilot/backup/service.py": {"backup23", "release_version24"},
        "src/datapilot/backup/cli.py": {"backup23"},
        "deploy/Dockerfile": {"deployment_image23"},
        "deploy/compose.restore23.yaml": {"deployment_image23", "release_version24"},
        ".dockerignore": {"deployment_image23"},
        "scripts/prepare_deployment23.py": {"deployment_image23"},
        "scripts/backup_stage23.py": {"backup23"},
        "scripts/verify_stage23.py": {"deployment_verifier23"},
        "compose.yaml": {
            "runtime_resources22", "deployment_runtime23",
            "deployment_image23", "release_version24",
        },
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
    for name in ("deployment_runtime23", "deployment_image23", "backup23", "deployment_verifier23"):
        path = f"tests/test_{name}.py"
        selected = selector.select_tests([path], root=checkout)
        assert selected.python_tests == (path,)
        assert not selected.mapping_gaps


def test_stage23_unknown_siblings_and_missing_backup_coverage_stay_closed(checkout):
    unknown = (
        "src/datapilot/deployment/unreviewed.py",
        "src/datapilot/backup/unreviewed.py",
        "deploy/unreviewed-entrypoint.sh",
        "scripts/restore_unknown23.py",
        "tests/test_unreviewed23.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert set(selected.mapping_gaps) == set(unknown)
    assert not selected.python_tests
    (checkout / "tests/test_backup23.py").unlink()
    selected = selector.select_tests(
        ["scripts/backup_stage23.py", "tests/test_backup23.py"], root=checkout
    )
    assert selected.mapping_gaps == ("tests/test_backup23.py",)
    assert "tests/test_backup23.py" not in selected.python_tests
    assert selected.python_tests == selector.SELECTOR


def test_stage23_runner_never_executes_deployment_backup_or_live_verifier(monkeypatch, checkout):
    paths = (
        "deploy/Dockerfile",
        "compose.yaml",
        "scripts/prepare_deployment23.py",
        "scripts/backup_stage23.py",
        "scripts/verify_stage23.py",
    )
    for path in paths:
        target = checkout / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    calls = []
    monkeypatch.setattr(selector, "ROOT", checkout)
    monkeypatch.setattr(selector, "changed_paths", lambda *_: paths)
    monkeypatch.setattr(
        selector.subprocess,
        "run",
        lambda command, **_: calls.append(command) or SimpleNamespace(returncode=0),
    )
    output = checkout / "data/verification/23-selection.json"
    assert selector.main(["--run", "--output", str(output)]) == 0
    assert len(calls) == 2
    assert calls[0][:4] == [sys.executable, "-m", "ruff", "check"]
    assert calls[0][4:] == sorted(path for path in paths if path.endswith(".py"))
    assert calls[1][:6] == [sys.executable, "-m", "pytest", "-q", "-m", "not postgres"]
    assert set(calls[1][7:]) == {
        "tests/test_runtime_resources22.py",
        "tests/test_deployment_runtime23.py",
        "tests/test_deployment_image23.py",
        "tests/test_backup23.py",
        "tests/test_deployment_verifier23.py",
        "tests/test_release_version24.py",
    }


def test_stage23_schema_gate_and_health_worker_select_only_offline_runtime_contract(checkout):
    reviewed = (
        "src/datapilot/deployment/worker.py",
        "src/datapilot/deployment/__main__.py",
        "migrations/versions/0018_deployment_schema_gate.py",
    )
    for path in reviewed:
        selected = selector.select_tests([path], root=checkout)
        assert selected.python_tests == ("tests/test_deployment_runtime23.py",), path
        assert not selected.mapping_gaps, path
    unknown = (
        "src/datapilot/deployment/unreviewed_worker.py",
        "migrations/versions/0019_unknown_gate.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests


def test_stage24_reviewed_paths_select_exact_offline_contracts(checkout):
    expected = {
        "src/datapilot/acceptance/__init__.py": {"acceptance_cases24", "acceptance_runner24"},
        "src/datapilot/acceptance/models.py": {"acceptance_cases24"},
        "src/datapilot/acceptance/cases.py": {"acceptance_cases24", "acceptance_runner24"},
        "src/datapilot/acceptance/manifest.py": {
            "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
        },
        "evals/retail-acceptance-v24.json": {
            "acceptance_cases24", "acceptance_runner24", "acceptance_manifest24",
        },
        "scripts/verify_stage24.py": {
            "acceptance_runner24", "acceptance_preflight24", "acceptance_runner_cohort24",
            "acceptance_predispatch24", "acceptance_sideeffects24",
        },
        "scripts/verify_query_performance24.py": {"query_performance24"},
        "scripts/verify_partial_report24.py": {"partial_report24"},
        "scripts/benchmark_acceptance24.py": {"acceptance_performance24"},
        "scripts/prepare_acceptance24.py": {"acceptance_performance24"},
        "scripts/collect_acceptance24.py": {
            "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
        },
        "deploy/compose.acceptance24.yaml": {"acceptance_performance24"},
        "migrations/versions/0019_dimension_initplans.py": {
            "query_performance24", "grouping_query24", "acceptance_performance24",
        },
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    for name in (
        "acceptance_cases24", "acceptance_runner24", "acceptance_manifest24",
        "acceptance_performance24", "query_performance24", "partial_report24", "grouping_query24",
    ):
        path = f"tests/test_{name}.py"
        selected = selector.select_tests([path], root=checkout)
        assert selected.python_tests == (path,)
        assert not selected.mapping_gaps


    historical = selector.select_tests(["evals/retail-v1.json"], root=checkout)
    assert set(historical.python_tests) == set(selector.EVALUATION)
    assert not historical.mapping_gaps


def test_stage24_executor_keeps_existing_security_and_adds_grouping_contracts(checkout):
    selected = selector.select_tests(["src/datapilot/semantic/execute.py"], root=checkout)
    assert set(selected.python_tests) == {
        "tests/test_semantic.py", "tests/test_query.py", "tests/test_planning.py",
        "tests/test_evaluation_security.py", "tests/test_query_performance22.py",
        "tests/test_query_performance24.py", "tests/test_grouping_query24.py",
    }
    assert not selected.mapping_gaps
    assert not selected.node_tests


def test_stage24_unknown_siblings_are_mapping_gaps(checkout):
    unknown = (
        "src/datapilot/acceptance/unreviewed.py", "scripts/verify_unknown24.py",
        "deploy/compose.unreviewed24.yaml", "tests/test_unreviewed24.py",
        "migrations/versions/0019_unreviewed24.py",
        "evals/retail-acceptance-unreviewed24.json",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests
    assert not selected.node_tests


def test_stage24_missing_contract_cannot_silently_pass(checkout):
    missing = "tests/test_acceptance_manifest24.py"
    (checkout / missing).unlink()
    selected = selector.select_tests(
        ["scripts/collect_acceptance24.py", missing], root=checkout
    )
    assert selected.mapping_gaps == (missing,)
    assert selected.deleted_paths == ("scripts/collect_acceptance24.py", missing)
    assert set(selected.python_tests) == {
        *selector.SELECTOR, "tests/test_acceptance_cohort24.py",
        "tests/test_acceptance_predispatch24.py",
    }


def test_stage24_runner_builds_only_offline_argv_without_running_live_tools(monkeypatch, checkout):
    paths = (
        "scripts/verify_stage24.py", "scripts/verify_query_performance24.py",
        "scripts/verify_partial_report24.py", "scripts/benchmark_acceptance24.py",
        "scripts/prepare_acceptance24.py", "scripts/collect_acceptance24.py",
        "deploy/compose.acceptance24.yaml",
    )
    for path in paths:
        target = checkout / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("", encoding="utf-8")
    calls = []
    monkeypatch.setattr(selector, "ROOT", checkout)
    monkeypatch.setattr(selector, "changed_paths", lambda *_: paths)
    monkeypatch.setattr(
        selector.subprocess, "run",
        lambda command, **_: calls.append(command) or SimpleNamespace(returncode=0),
    )
    assert selector.main([
        "--run", "--output", str(checkout / "data/verification/24-selection.json")
    ]) == 0
    assert len(calls) == 2
    assert calls[0][:4] == [sys.executable, "-m", "ruff", "check"]
    assert calls[0][4:] == sorted(path for path in paths if path.endswith(".py"))
    assert calls[1][:6] == [sys.executable, "-m", "pytest", "-q", "-m", "not postgres"]
    assert set(calls[1][7:]) == {
        "tests/test_acceptance_runner24.py", "tests/test_query_performance24.py",
        "tests/test_partial_report24.py", "tests/test_acceptance_performance24.py",
        "tests/test_acceptance_manifest24.py",
        "tests/test_acceptance_preflight24.py",
        "tests/test_acceptance_cohort24.py",
        "tests/test_acceptance_runner_cohort24.py", "tests/test_acceptance_predispatch24.py",
        "tests/test_acceptance_sideeffects24.py",
    }


def test_stage24_release_version_paths_preserve_existing_exact_offline_contracts(checkout):
    expected = {
        "src/datapilot/backup/service.py": {"backup23", "release_version24"},
        "src/datapilot/deployment/bootstrap.py": {"deployment_runtime23", "release_version24"},
        "compose.yaml": {
            "runtime_resources22", "deployment_runtime23",
            "deployment_image23", "release_version24",
        },
        "deploy/compose.restore23.yaml": {"deployment_image23", "release_version24"},
        "tests/test_release_version24.py": {"release_version24"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unreviewed = "tests/test_release_unreviewed24.py"
    assert selector.select_tests([unreviewed], root=checkout).mapping_gaps == (unreviewed,)


def test_stage24_parent_tuple_paths_require_exact_available_offline_coverage(checkout):
    reviewed = {
        "scripts/verify_parent_sets24.py": {"parent_sets24", "fullscope_fk24"},
        "migrations/versions/0020_parent_tuple_sets.py": {"parent_sets24"},
        "tests/test_parent_sets24.py": {"parent_sets24"},
    }
    for path, names in reviewed.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unknown = (
        "scripts/verify_parent_unknown24.py", "migrations/versions/0020_parent_unknown.py",
        "tests/test_parent_unknown24.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests
    (checkout / "tests/test_parent_sets24.py").unlink()
    selected = selector.select_tests(reviewed, root=checkout)
    assert selected.mapping_gaps == ("tests/test_parent_sets24.py",)
    assert set(selected.python_tests) == {*selector.SELECTOR, "tests/test_fullscope_fk24.py"}


def test_stage24_fullscope_paths_require_exact_available_offline_coverage(checkout):
    reviewed = {
        "scripts/verify_fullscope_fk24.py": {"fullscope_fk24"},
        "migrations/versions/0021_fullscope_fk_fastpath.py": {"fullscope_fk24"},
        "tests/test_fullscope_fk24.py": {"fullscope_fk24"},
        "scripts/verify_parent_sets24.py": {"parent_sets24", "fullscope_fk24"},
        "scripts/diagnose_prepared24.py": {"acceptance_performance24", "query_performance24"},
    }
    for path, names in reviewed.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unknown = (
        "scripts/verify_fullscope_unknown24.py", "migrations/versions/0021_unreviewed_scope.py",
        "tests/test_fullscope_unreviewed24.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests
    missing = "tests/test_fullscope_fk24.py"
    (checkout / missing).unlink()
    selected = selector.select_tests(
        ["scripts/verify_fullscope_fk24.py",
         "migrations/versions/0021_fullscope_fk_fastpath.py", missing],
        root=checkout,
    )
    assert selected.mapping_gaps == (missing,)
    assert selected.python_tests == selector.SELECTOR


def test_stage24_pending_preflight_paths_keep_exact_offline_coverage(checkout):
    expected = {
        "scripts/verify_stage24.py": {
            "acceptance_runner24", "acceptance_preflight24", "acceptance_runner_cohort24",
            "acceptance_predispatch24", "acceptance_sideeffects24",
        },
        "tests/test_acceptance_preflight24.py": {"acceptance_preflight24"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unknown = "tests/test_acceptance_preflight_unreviewed24.py"
    assert selector.select_tests([unknown], root=checkout).mapping_gaps == (unknown,)
    missing = "tests/test_acceptance_preflight24.py"
    (checkout / missing).unlink()
    selected = selector.select_tests(["scripts/verify_stage24.py", missing], root=checkout)
    assert selected.mapping_gaps == (missing,)
    assert set(selected.python_tests) == {
        *selector.SELECTOR, "tests/test_acceptance_runner24.py",
        "tests/test_acceptance_runner_cohort24.py", "tests/test_acceptance_predispatch24.py",
        "tests/test_acceptance_sideeffects24.py",
    }


def test_stage24_telemetry_store_adds_only_reviewed_compose_tls_coverage(checkout):
    source = "src/datapilot/observability/store.py"
    test = "tests/test_observability_compose24.py"
    original = {
        "tests/test_observability_api.py", "tests/test_observability_calls.py",
        "tests/test_observability_core.py", "tests/test_observability_graph.py",
        "tests/test_observability_logging.py", "tests/test_observability_reader.py",
        "tests/test_evaluation_telemetry.py",
    }
    selected = selector.select_tests([source], root=checkout)
    assert set(selected.python_tests) == {*original, test}
    assert not selected.mapping_gaps
    assert not selected.node_tests
    selected = selector.select_tests([test], root=checkout)
    assert selected.python_tests == (test,)
    assert not selected.mapping_gaps
    unknown = "tests/test_observability_compose_unreviewed24.py"
    assert selector.select_tests([unknown], root=checkout).mapping_gaps == (unknown,)
    (checkout / test).unlink()
    selected = selector.select_tests([source, test], root=checkout)
    assert selected.mapping_gaps == (test,)
    assert set(selected.python_tests) == {*original, *selector.SELECTOR}


def test_stage24_dimension_registry_and_distinct_cohorts_keep_exact_offline_coverage(checkout):
    dimensions = {"dimension_values24", "dimension_prompt24"}
    semantic = {"semantic", "query", "planning", "evaluation_security"}
    model = {"model_api", "model_budget", "model_provider", "planning_model_api"}
    expected = {
        "src/datapilot/semantic/dimension_values.py": dimensions,
        "src/datapilot/semantic/dimension_values/retail-dimension-values-1.0.0.json": dimensions,
        "src/datapilot/semantic/catalog.py": semantic | dimensions,
        "src/datapilot/semantic/planner.py": semantic | dimensions,
        "src/datapilot/model/contracts.py": model | {"dimension_prompt24"},
        "src/datapilot/model/planning.py": model | {
            "dimension_prompt24", "redundant_plan24", "redundant_recovery24",
            "comparison_prompt24", "temporal_prompt24", "review_context24",
        },
        "src/datapilot/acceptance/manifest.py": {
            "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
        },
        "scripts/collect_acceptance24.py": {
            "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
        },
        "scripts/verify_stage24.py": {
            "acceptance_runner24", "acceptance_preflight24", "acceptance_runner_cohort24",
            "acceptance_predispatch24", "acceptance_sideeffects24",
        },
    }
    for name in (
        "dimension_values24", "dimension_prompt24",
        "acceptance_cohort24", "acceptance_runner_cohort24",
    ):
        expected[f"tests/test_{name}.py"] = {name}
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unknown = (
        "src/datapilot/semantic/dimension_values/unreviewed.json",
        "tests/test_dimension_unreviewed24.py", "tests/test_acceptance_cohort_unreviewed24.py",
    )
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests
    missing = ("tests/test_dimension_values24.py", "tests/test_acceptance_runner_cohort24.py")
    for path in missing:
        (checkout / path).unlink()
    selected = selector.select_tests(
        ["src/datapilot/semantic/dimension_values.py", "scripts/verify_stage24.py", *missing],
        root=checkout,
    )
    assert selected.mapping_gaps == tuple(sorted(missing))
    assert set(selected.python_tests) == {
        *selector.SELECTOR, "tests/test_dimension_prompt24.py",
        "tests/test_acceptance_runner24.py", "tests/test_acceptance_preflight24.py",
        "tests/test_acceptance_predispatch24.py", "tests/test_acceptance_sideeffects24.py",
    }


def test_stage24_redundant_plan_and_recovery_paths_keep_exact_offline_coverage(checkout):
    analysis = {
        "analysis_answer", "analysis_graph", "analysis_service", "analysis_tracing",
        "planning", "statistics", "analysis_api", "analysis_workflow_api", "evaluation_security",
    }
    recovery = {
        "recovery_api", "recovery_crypto", "recovery_model", "recovery_store",
        "checkpoint_saver", "governance22",
    }
    model = {"model_api", "model_budget", "model_provider", "planning_model_api"}
    expected = {
        "src/datapilot/analysis/plans.py": analysis | {"redundant_plan24"},
        "src/datapilot/analysis/dynamic.py": analysis | {"redundant_plan24"},
        "src/datapilot/recovery/runtime.py": recovery | {"redundant_recovery24"},
        "src/datapilot/model/planning.py": model | {
            "dimension_prompt24", "redundant_plan24", "redundant_recovery24",
            "comparison_prompt24", "temporal_prompt24", "review_context24",
        },
        "tests/test_redundant_plan24.py": {"redundant_plan24"},
        "tests/test_redundant_recovery24.py": {"redundant_recovery24"},
    }
    for path, names in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path
    unknown = ("tests/test_redundant_unknown24.py", "tests/test_recovery_unreviewed24.py")
    selected = selector.select_tests(unknown, root=checkout)
    assert selected.mapping_gaps == tuple(sorted(unknown))
    assert not selected.python_tests
    missing = ("tests/test_redundant_plan24.py", "tests/test_redundant_recovery24.py")
    for path in missing:
        (checkout / path).unlink()
    selected = selector.select_tests(["src/datapilot/model/planning.py", *missing], root=checkout)
    assert selected.mapping_gaps == tuple(sorted(missing))
    assert set(selected.python_tests) == {
        *selector.SELECTOR, "tests/test_dimension_prompt24.py",
        *(f"tests/test_{name}.py" for name in model),
        "tests/test_comparison_prompt24.py", "tests/test_temporal_prompt24.py",
        "tests/test_review_context24.py",
    }


def test_stage24_comparison_prompt_is_reviewed_and_selected_for_planning(checkout):
    path = "tests/test_comparison_prompt24.py"
    selected = selector.select_tests([path], root=checkout)
    assert selected.python_tests == (path,)
    assert not selected.mapping_gaps
    selected = selector.select_tests(["src/datapilot/model/planning.py"], root=checkout)
    assert set(selected.python_tests) == {
        "tests/test_model_api.py", "tests/test_model_budget.py", "tests/test_model_provider.py",
        "tests/test_planning_model_api.py", "tests/test_dimension_prompt24.py",
        "tests/test_redundant_plan24.py", "tests/test_redundant_recovery24.py", path,
        "tests/test_temporal_prompt24.py", "tests/test_review_context24.py",
    }
    assert not selected.mapping_gaps
    assert not selected.node_tests


def test_stage24_temporal_prompt_and_period_schema_preserve_existing_coverage(checkout):
    temporal = "tests/test_temporal_prompt24.py"
    expected = {
        "src/datapilot/semantic/models.py": {
            "tests/test_semantic.py", "tests/test_query.py", "tests/test_planning.py",
            "tests/test_evaluation_security.py", temporal,
        },
        "src/datapilot/model/planning.py": {
            "tests/test_model_api.py", "tests/test_model_budget.py", "tests/test_model_provider.py",
            "tests/test_planning_model_api.py", "tests/test_dimension_prompt24.py",
            "tests/test_redundant_plan24.py", "tests/test_redundant_recovery24.py",
            "tests/test_comparison_prompt24.py", temporal, "tests/test_review_context24.py",
        },
        temporal: {temporal},
    }
    for path, tests in expected.items():
        selected = selector.select_tests([path], root=checkout)
        assert set(selected.python_tests) == tests, path
        assert not selected.mapping_gaps, path
        assert not selected.node_tests, path


def test_stage24_resume_contracts_are_exact_and_missing_or_unknown_tests_fail_closed(checkout):
    expected = {
        "src/datapilot/recovery/result_code.py": {"task_terminal_code24"},
        "src/datapilot/recovery/store.py": {
            "recovery_api", "recovery_crypto", "recovery_model", "recovery_store",
            "checkpoint_saver", "governance22", "governance_pg22", "task_terminal_code24",
        },
        "src/datapilot/tasks/service.py": {
            "task_api", "task_broker", "task_cancellation", "task_config",
            "task_events", "task_store", "task_worker", "task_terminal_code24",
        },
        "src/datapilot/acceptance/ledger.py": {"acceptance_predispatch24"},
        "src/datapilot/acceptance/manifest.py": {
            "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
        },
        "scripts/verify_stage24.py": {
            "acceptance_runner24", "acceptance_preflight24", "acceptance_runner_cohort24",
            "acceptance_predispatch24", "acceptance_sideeffects24",
        },
        "src/datapilot/model/planning.py": {
            "model_api", "model_budget", "model_provider", "planning_model_api",
            "dimension_prompt24", "redundant_plan24", "redundant_recovery24",
            "comparison_prompt24", "temporal_prompt24", "review_context24",
        },
    }
    for name in ("task_terminal_code24", "acceptance_predispatch24", "review_context24"):
        expected[f"tests/test_{name}.py"] = {name}
    for path, names in expected.items():
        result = selector.select_tests([path], root=checkout)
        assert set(result.python_tests) == {f"tests/test_{name}.py" for name in names}, path
        assert not result.mapping_gaps
        assert not result.node_tests
    unknown = "tests/test_acceptance_predispatch_unreviewed24.py"
    assert selector.select_tests([unknown], root=checkout).mapping_gaps == (unknown,)
    missing = "tests/test_acceptance_predispatch24.py"
    (checkout / missing).unlink()
    result = selector.select_tests(["src/datapilot/acceptance/ledger.py", missing], root=checkout)
    assert result.mapping_gaps == (missing,)
    assert result.python_tests == selector.SELECTOR


def test_stage24_attributed_closure_sideeffects_are_offline_and_fail_closed(checkout):
    path = "tests/test_acceptance_sideeffects24.py"
    assert selector.select_tests([path], root=checkout).python_tests == (path,)
    selection = selector.select_tests(["scripts/verify_stage24.py"], root=checkout)
    assert set(selection.python_tests) == {
        "tests/test_acceptance_runner24.py", "tests/test_acceptance_preflight24.py",
        "tests/test_acceptance_runner_cohort24.py", "tests/test_acceptance_predispatch24.py", path,
    }
    assert not selection.mapping_gaps
    assert not selection.node_tests
    unknown = "tests/test_acceptance_sideeffects_unreviewed24.py"
    assert selector.select_tests([unknown], root=checkout).mapping_gaps == (unknown,)
    (checkout / path).unlink()
    missing = selector.select_tests(["scripts/verify_stage24.py", path], root=checkout)
    assert missing.mapping_gaps == (path,)
    assert path not in missing.python_tests
    assert set(missing.python_tests) == {
        *selector.SELECTOR, "tests/test_acceptance_runner24.py",
        "tests/test_acceptance_preflight24.py", "tests/test_acceptance_runner_cohort24.py",
        "tests/test_acceptance_predispatch24.py",
    }
