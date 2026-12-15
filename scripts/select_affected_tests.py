"""Select reviewed offline test families from a NUL-delimited Git path diff.

New production paths fail with mapping_gap until their mapping is reviewed. Test
commands are argv lists selected here, never shell strings from changed filenames.
PostgreSQL cases are excluded, and CI does not provision models/databases/Redis.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
SECURITY = ("tests/test_evaluation_security.py",)
EVALUATION = (
    *SECURITY,
    "tests/test_evaluation_core.py",
    "tests/test_evaluation_runner.py",
    "tests/test_evaluation_telemetry.py",
)
SELECTOR = ("tests/test_affected_test_selection.py",)
FAMILIES = {
    "analysis": (
        "analysis_answer",
        "analysis_graph",
        "analysis_service",
        "analysis_tracing",
        "planning",
        "statistics",
        "analysis_api",
        "analysis_workflow_api",
    ),
    "charts": ("charts", "charts_api"),
    "datasets": ("datasets",),
    "identity": (
        "identity_api",
        "identity_passwords",
        "identity_rls",
        "identity_runtime",
        "identity_store",
    ),
    "mcp_client": ("mcp_client", "mcp_discovery", "query_journal"),
    "mcp_server": ("mcp", "mcp_discovery", "mcp_client"),
    "model": ("model_api", "model_budget", "model_provider", "planning_model_api"),
    "observability": (
        "observability_api",
        "observability_calls",
        "observability_core",
        "observability_graph",
        "observability_logging",
        "observability_reader",
        "evaluation_telemetry",
    ),
    "persistence": (
        "database_config",
        "pending_write_order",
        "checkpoint_saver",
        "query_journal",
        "task_store",
        "report_store",
        "observability_core",
    ),
    "query": ("query",),
    "query_cache": ("query_cache22", "cache_benchmark22"),
    "governance": ("governance22", "governance_pg22", "performance_api22"),
    "recovery": (
        "recovery_api",
        "recovery_crypto",
        "recovery_model",
        "recovery_store",
        "checkpoint_saver",
    ),
    "reports": ("report_api", "report_files", "report_render", "report_store"),
    "semantic": ("semantic", "query", "planning"),
    "tasks": (
        "task_api",
        "task_broker",
        "task_cancellation",
        "task_config",
        "task_events",
        "task_store",
        "task_worker",
    ),
}
API_TESTS = {
    "analyses": ("analysis_api", "analysis_workflow_api"),
    "auth": ("identity_api", "analysis_api"),
    "charts": ("charts_api",),
    "events": ("task_events",),
    "health": ("health", "database_config"),
    "model": ("model_api", "planning_model_api"),
    "observability": ("observability_api",),
    "queries": ("analysis_api", "query"),
    "recovery": ("recovery_api", "interaction_api"),
    "reports": ("report_api",),
    "semantic": ("semantic",),
    "tasks": ("task_api", "task_cancellation"),
    "tools": ("mcp", "analysis_api"),
    "workbench": ("health", "interaction_api"),
    "__init__": ("health",),
}
NODE_TESTS = (
    "src/datapilot/web/app-identity.test.mjs",
    "src/datapilot/web/audit.test.mjs",
    "src/datapilot/web/charts.test.mjs",
    "src/datapilot/web/event-stream.test.mjs",
    "src/datapilot/web/identity.test.mjs",
    "src/datapilot/web/reports.test.mjs",
    "src/datapilot/web/submission.test.mjs",
    "src/datapilot/web/task-state.test.mjs",
)
# These exact paths add offline coverage to the existing family mapping. The PG
# acceptance file collects only its pure database-name guard; its ordinary
# verify_governance_postgres helper is never called by pytest or this selector.
STAGE22_EXTRA_TESTS = {
    "src/datapilot/semantic/execute.py": ("query_performance22",),
    "src/datapilot/model/budget.py": ("governance22", "governance_pg22"),
    "src/datapilot/model/provider.py": ("runtime_protection22",),
    "src/datapilot/recovery/crypto.py": ("runtime_protection22",),
    "src/datapilot/recovery/runtime.py": ("governance22",),
    "src/datapilot/recovery/store.py": ("governance22", "governance_pg22"),
    "src/datapilot/tasks/store.py": ("governance22", "governance_pg22"),
    "src/datapilot/tasks/worker.py": ("governance22",),
    "src/datapilot/app.py": ("performance_api22", "runtime_protection22"),
    "src/datapilot/config.py": ("performance_api22", "runtime_resources22"),
    "src/datapilot/api/model.py": ("performance_api22", "runtime_protection22"),
    "src/datapilot/api/queries.py": ("performance_api22", "runtime_protection22"),
    "src/datapilot/api/tools.py": ("performance_api22", "runtime_protection22"),
    "src/datapilot/persistence/runtime.py": ("performance_api22",),
    "src/datapilot/mcp_client/factory.py": ("query_cache22", "runtime_resources22"),
    "src/datapilot/mcp_server/__main__.py": ("query_cache22", "runtime_resources22"),
    "src/datapilot/mcp_server/server.py": ("query_cache22",),
    "src/datapilot/mcp_server/settings.py": ("query_cache22", "runtime_resources22"),
    "tests/conftest.py": ("performance_api22", "runtime_resources22"),
}
# Operational scripts and migration changes select reviewed *offline* boundaries,
# never their live commands. Other scripts/migrations still require review.
STAGE22_EXACT_TESTS = {
    "src/datapilot/runtime_resources.py": ("runtime_resources22", "runtime_protection22"),
    "compose.yaml": ("runtime_resources22",),
    "infra/redis-runtime.conf": ("runtime_resources22",),
    "migrations/versions/0016_query_cache_source.py": (
        "query_cache22",
        "performance_benchmark22",
        "cache_benchmark22",
    ),
    "scripts/prepare_runtime22.py": ("runtime_resources22",),
    "scripts/benchmark_stage22.py": ("performance_benchmark22", "query_performance22"),
    "scripts/benchmark_cache22.py": ("cache_benchmark22",),
    "scripts/perf_sql_helpers22.py": ("query_performance22", "performance_benchmark22"),
    "scripts/verify_stage22.py": ("performance_verifier22",),
    "scripts/verify_stage15.py": ("performance_verifier22",),
    "scripts/verify_rls_performance22.py": ("rls_performance22",),
    # Unadopted RLS candidates stay outside Alembic's production graph. Only
    # their mocked/offline guards are selected; never execute the experiment.
    "migrations/experiments/0017_rls_scope_sets.py": ("rls_performance22",),
    "migrations/experiments/0018_cache_policy_epoch.py": ("rls_performance22",),
    "migrations/versions/0017_refund_time_index.py": ("rls_performance22", "query_performance22"),
}
# Deployment changes keep existing seam coverage and add only reviewed offline
# contracts. Selecting a Compose/backup script never executes Docker or restores data.
STAGE23_EXTRA_TESTS = {
    "compose.yaml": ("deployment_runtime23", "deployment_image23"),
    "src/datapilot/app.py": ("deployment_runtime23",),
    "src/datapilot/config.py": ("deployment_runtime23",),
    "src/datapilot/persistence/local.py": ("deployment_runtime23",),
    "src/datapilot/persistence/runtime.py": ("deployment_runtime23",),
    "src/datapilot/mcp_client/factory.py": ("deployment_runtime23",),
    "src/datapilot/mcp_server/settings.py": ("deployment_runtime23",),
    "src/datapilot/mcp_server/__main__.py": ("deployment_runtime23",),
    "src/datapilot/runtime_resources.py": ("deployment_runtime23",),
    "src/datapilot/tasks/broker.py": ("deployment_runtime23",),
}
STAGE23_EXACT_TESTS = {
    "src/datapilot/deployment/__init__.py": ("deployment_runtime23",),
    "src/datapilot/deployment/network.py": ("deployment_runtime23",),
    "src/datapilot/deployment/bootstrap.py": ("deployment_runtime23",),
    "src/datapilot/deployment/health.py": ("deployment_runtime23",),
    "src/datapilot/deployment/quarantine.py": ("deployment_runtime23",),
    "src/datapilot/deployment/worker.py": ("deployment_runtime23",),
    "src/datapilot/deployment/__main__.py": ("deployment_runtime23",),
    "src/datapilot/backup/__init__.py": ("backup23",),
    "src/datapilot/backup/files.py": ("backup23",),
    "src/datapilot/backup/database.py": ("backup23",),
    "src/datapilot/backup/service.py": ("backup23",),
    "src/datapilot/backup/cli.py": ("backup23",),
    "deploy/Dockerfile": ("deployment_image23",),
    "deploy/compose.restore23.yaml": ("deployment_image23",),
    ".dockerignore": ("deployment_image23",),
    "scripts/prepare_deployment23.py": ("deployment_image23",),
    "scripts/backup_stage23.py": ("backup23",),
    "scripts/verify_stage23.py": ("deployment_verifier23",),
    "migrations/versions/0018_deployment_schema_gate.py": ("deployment_runtime23",),
}
# Acceptance paths are reviewed individually. These select only offline contracts;
# neither the paid runner nor a Compose, PostgreSQL or benchmark command is invoked.
STAGE24_EXTRA_TESTS = {
    "src/datapilot/semantic/execute.py": ("query_performance24", "grouping_query24"),
    "src/datapilot/backup/service.py": ("release_version24",),
    "src/datapilot/deployment/bootstrap.py": ("release_version24",),
    "compose.yaml": ("release_version24",),
    "deploy/compose.restore23.yaml": ("release_version24",),
    "src/datapilot/observability/store.py": ("observability_compose24",),
    "src/datapilot/semantic/catalog.py": ("dimension_values24", "dimension_prompt24"),
    "src/datapilot/semantic/planner.py": ("dimension_values24", "dimension_prompt24"),
    "src/datapilot/model/contracts.py": ("dimension_prompt24",),
    "src/datapilot/model/planning.py": (
        "dimension_prompt24", "redundant_plan24", "redundant_recovery24",
        "comparison_prompt24", "temporal_prompt24", "review_context24",
    ),
    "src/datapilot/recovery/store.py": ("task_terminal_code24",),
    "src/datapilot/tasks/service.py": ("task_terminal_code24",),
    "src/datapilot/semantic/models.py": ("temporal_prompt24",),
    "src/datapilot/analysis/plans.py": ("redundant_plan24",),
    "src/datapilot/analysis/dynamic.py": ("redundant_plan24",),
    "src/datapilot/recovery/runtime.py": ("redundant_recovery24",),
}
STAGE24_EXACT_TESTS = {
    "src/datapilot/recovery/result_code.py": ("task_terminal_code24",),
    "src/datapilot/acceptance/ledger.py": ("acceptance_predispatch24",),
    "src/datapilot/acceptance/__init__.py": ("acceptance_cases24", "acceptance_runner24"),
    "src/datapilot/acceptance/models.py": ("acceptance_cases24",),
    "src/datapilot/acceptance/cases.py": ("acceptance_cases24", "acceptance_runner24"),
    "src/datapilot/acceptance/manifest.py": (
        "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
    ),
    "src/datapilot/semantic/dimension_values.py": ("dimension_values24", "dimension_prompt24"),
    "src/datapilot/semantic/dimension_values/retail-dimension-values-1.0.0.json": (
        "dimension_values24", "dimension_prompt24",
    ),
    "evals/retail-acceptance-v24.json": (
        "acceptance_cases24",
        "acceptance_runner24",
        "acceptance_manifest24",
    ),
    "scripts/verify_stage24.py": (
        "acceptance_runner24", "acceptance_preflight24", "acceptance_runner_cohort24",
        "acceptance_predispatch24", "acceptance_sideeffects24",
    ),
    "scripts/verify_query_performance24.py": ("query_performance24",),
    "scripts/verify_partial_report24.py": ("partial_report24",),
    "scripts/benchmark_acceptance24.py": ("acceptance_performance24",),
    "scripts/prepare_acceptance24.py": ("acceptance_performance24",),
    "scripts/collect_acceptance24.py": (
        "acceptance_manifest24", "acceptance_cohort24", "acceptance_predispatch24",
    ),
    "deploy/compose.acceptance24.yaml": ("acceptance_performance24",),
    "migrations/versions/0019_dimension_initplans.py": (
        "query_performance24",
        "grouping_query24",
        "acceptance_performance24",
    ),
    "scripts/verify_parent_sets24.py": ("parent_sets24", "fullscope_fk24"),
    "migrations/versions/0020_parent_tuple_sets.py": ("parent_sets24",),
    "scripts/verify_fullscope_fk24.py": ("fullscope_fk24",),
    "migrations/versions/0021_fullscope_fk_fastpath.py": ("fullscope_fk24",),
    # Reused oracle/isolation/evidence seams, not dedicated diagnostic coverage.
    "scripts/diagnose_prepared24.py": ("acceptance_performance24", "query_performance24"),
}
# Explicit transport/PG tests are selected for inspection but deselected by -m.
# The selector does not infer that a new test with a similar name is offline.
REVIEWED_TESTS = frozenset(
    {f"tests/test_{name}.py" for names in FAMILIES.values() for name in names}
    | {f"tests/test_{name}.py" for names in API_TESTS.values() for name in names}
    | set(EVALUATION)
    | set(SELECTOR)
    | {
        f"tests/test_{name}.py"
        for names in (
            *STAGE22_EXTRA_TESTS.values(),
            *STAGE22_EXACT_TESTS.values(),
            *STAGE23_EXTRA_TESTS.values(),
            *STAGE23_EXACT_TESTS.values(),
            *STAGE24_EXTRA_TESTS.values(),
            *STAGE24_EXACT_TESTS.values(),
        )
        for name in names
    }
    | {"tests/test_config.py", "tests/test_health.py", "tests/test_analysis_api.py"}
)


@dataclass(frozen=True)
class Selection:
    python_tests: tuple[str, ...]
    node_tests: tuple[str, ...]
    lint_paths: tuple[str, ...]
    mapping_gaps: tuple[str, ...]
    deleted_paths: tuple[str, ...]


def _safe_path(value: str) -> str:
    path = value.replace("\\", "/")
    if (
        not path
        or path.startswith("-")
        or PurePosixPath(path).is_absolute()
        or any(part in {".", "..", ""} for part in path.split("/"))
        or ":" in path
        or any(ord(char) < 32 for char in path)
    ):
        raise ValueError("invalid_changed_path")
    return path


def select_tests(changed_paths, *, root: Path = ROOT) -> Selection:
    python, node, lint, gaps, deleted = set(), set(), set(), set(), set()

    def add(names):
        python.update(f"tests/test_{name}.py" for name in names)

    for raw in changed_paths:
        path = _safe_path(raw)
        exists = (root / path).is_file()
        if exists and not (root / path).resolve().is_relative_to(root.resolve()):
            gaps.add(path)
            continue
        if not exists:
            deleted.add(path)
        if exists and path.endswith(".py"):
            lint.add(path)
        parts = path.split("/")
        add(STAGE22_EXTRA_TESTS.get(path, ()))
        add(STAGE23_EXTRA_TESTS.get(path, ()))
        add(STAGE24_EXTRA_TESTS.get(path, ()))
        if path.startswith("docs/") or path in {"README.md", "AGENTS.md", ".gitignore"}:
            continue
        if path in STAGE24_EXACT_TESTS:
            add(STAGE24_EXACT_TESTS[path])
        elif path in STAGE23_EXACT_TESTS:
            add(STAGE23_EXACT_TESTS[path])
        elif path in STAGE22_EXACT_TESTS:
            add(STAGE22_EXACT_TESTS[path])
        elif path == "scripts/verify_stage21.py":
            python.update(EVALUATION)
        elif path == "scripts/select_affected_tests.py" or path == ".github/workflows/quality.yml":
            python.update((*SELECTOR, *EVALUATION))
        elif path in {"pyproject.toml", "uv.lock", ".python-version", ".env.example"}:
            python.update((*EVALUATION, *SELECTOR, "tests/test_config.py", "tests/test_health.py"))
        elif path == "evals/retail-v1.json":
            python.update(EVALUATION)
        elif path in REVIEWED_TESTS:
            if exists:
                python.add(path)
            else:
                gaps.add(path)
                python.update(SELECTOR)
        elif path in {"tests/conftest.py", "tests/mcp_fault_server.py"}:
            python.update((*SELECTOR, *EVALUATION, "tests/test_mcp_client.py"))
        elif path.startswith("src/datapilot/semantic/dimension_values/"):
            gaps.add(path)
        elif len(parts) >= 4 and parts[:2] == ["src", "datapilot"]:
            family = parts[2]
            if family == "evaluation":
                python.update(EVALUATION)
            elif family == "web":
                node.update(NODE_TESTS)
            elif family == "api" and Path(path).stem in API_TESTS:
                add(API_TESTS[Path(path).stem])
            elif family in FAMILIES:
                add(FAMILIES[family])
                if family in {"query", "semantic", "analysis"}:
                    python.update(SECURITY)
            else:
                gaps.add(path)
        elif path in {
            "src/datapilot/app.py",
            "src/datapilot/config.py",
            "src/datapilot/storage.py",
            "src/datapilot/logging_config.py",
            "src/datapilot/cli.py",
            "src/datapilot/__init__.py",
        }:
            add(("config", "health", "analysis_api", "observability_logging"))
            python.update(EVALUATION)
        else:
            gaps.add(path)
    # Never execute deleted test files, symlinks, or test paths escaping the checkout.
    for candidates in (python, node):
        for path in tuple(candidates):
            target = root / path
            if not target.is_file():
                candidates.remove(path)
                gaps.add(path)
            elif target.is_symlink() or not target.resolve().is_relative_to(root.resolve()):
                candidates.remove(path)
                gaps.add(path)
    lint = {path for path in lint if not (root / path).is_symlink()}
    return Selection(*(tuple(sorted(values)) for values in (python, node, lint, gaps, deleted)))


def changed_paths(base: str, head: str) -> tuple[str, ...]:
    if not all(re.fullmatch(r"[0-9a-f]{40}", value or "") for value in (base, head)):
        raise ValueError("diff_requires_full_commit_sha")
    if base == "0" * 40:
        raise ValueError("initial_push_requires_reviewed_base_commit")
    # --no-renames lists old+new sides as D+A, so both paths receive a mapping.
    result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "-z", base, head, "--"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return tuple(
        item.decode("utf-8", errors="strict") for item in result.stdout.split(b"\0") if item
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", default=os.environ.get("DIFF_BASE"))
    parser.add_argument("--head", default=os.environ.get("DIFF_HEAD"))
    parser.add_argument(
        "--output", type=Path, default=ROOT / "data/verification/21-affected-tests.json"
    )
    parser.add_argument("--run", action="store_true")
    args = parser.parse_args(argv)
    try:
        selection = select_tests(changed_paths(args.base, args.head), root=ROOT)
    except (ValueError, UnicodeError, subprocess.CalledProcessError):
        print(json.dumps({"error": "diff_selection_failed"}))
        return 2
    output = args.output.resolve()
    if not output.is_relative_to((ROOT / "data/verification").resolve()):
        parser.error("output must stay under the project's data/verification directory")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(asdict(selection), indent=2) + "\n", encoding="utf-8")
    print(json.dumps(asdict(selection), indent=2))
    if selection.mapping_gaps:
        return 2
    if args.run:
        commands = []
        if selection.lint_paths:
            commands.append([sys.executable, "-m", "ruff", "check", *selection.lint_paths])
        if selection.python_tests:
            commands.append(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "-m",
                    "not postgres",
                    "--junitxml=data/verification/21-ci-tests.xml",
                    *selection.python_tests,
                ]
            )
        if selection.node_tests:
            commands.append(["node", "--test", *selection.node_tests])
        for command in commands:
            if subprocess.run(command, cwd=ROOT, check=False).returncode:
                return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
