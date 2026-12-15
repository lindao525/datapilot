"""Three-scale cold-cache execute_plan acceptance, with no model or Redis calls.

--pilot measures one real attempt for each case/scale before --run can consume a
bounded sample budget. Cold means bypass Redis, not flushing PostgreSQL/OS cache.
Evidence lives only in acceptance24; historical lesson22 files are read-only.
"""

import argparse
import hashlib
import json
import os
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from importlib.metadata import version
from threading import Barrier
from time import perf_counter

import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.database import bind_reader_scope, prepare_reader_delegation
from datapilot.identity.store import IdentityStore
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import compile_grouped_totals, compile_query, execute_plan

try:
    from scripts import benchmark_stage22 as base
    from scripts import prepare_acceptance24 as setup
except ImportError:
    import benchmark_stage22 as base
    import prepare_acceptance24 as setup

OUTPUT = setup.DATA / "performance"
METHOD = "acceptance24-three-scale-execute-plan-v1"
CONCURRENCIES = (1, 2, 4)
TIMEOUT_CODES = {"query_timeout", "query_lock_timeout", "query_pool_busy"}
CASE_NAMES = frozenset(
    {
        "refund_total",
        "paid_count",
        "net_channel_control",
        "east_refund",
        "refund_channel_zero_groups",
    }
)
QUIET_TARGETS = frozenset({("large", "paid_count"), ("large", "net_channel_control")})


def sources():
    names = [
        "scripts/benchmark_acceptance24.py",
        "scripts/prepare_acceptance24.py",
        "scripts/benchmark_stage22.py",
        "src/datapilot/semantic/execute.py",
        "src/datapilot/identity/database.py",
        "src/datapilot/datasets/reference.py",
    ]
    names.extend(
        str(p.relative_to(setup.ROOT)).replace("\\", "/")
        for p in sorted((setup.ROOT / "migrations/versions").glob("*.py"))
    )
    return {name: hashlib.sha256((setup.ROOT / name).read_bytes()).hexdigest() for name in names}


def legacy_evidence():
    # Preserve unavailable/failed flags as historical facts. Never copy a new
    # success into old records or claim these workloads were measured by a model.
    result = []
    for name in ("22-benchmark.json", "22-cache-benchmark.json", "22-rls-candidate.json"):
        path = setup.ROOT / "data/performance" / name
        if path.exists():
            raw = path.read_bytes()
            old = json.loads(raw)
            result.append(
                {
                    "file": str(path),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "status": old.get("status"),
                    "retained_unchanged": True,
                }
            )
    return result


def environment():
    record = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "dependencies": {
            name: version(name) for name in ("SQLAlchemy", "psycopg", "sqlglot", "langgraph")
        },
    }
    try:
        record["postgres_container"] = json.loads(
            subprocess.run(
                [
                    "docker",
                    "inspect",
                    "datapilot-acceptance24-postgres-1",
                    "--format",
                    '{"image":{{json .Config.Image}},"image_id":{{json .Image}},'
                    '"memory":{{json .HostConfig.Memory}},'
                    '"nano_cpus":{{json .HostConfig.NanoCpus}},'
                    '"mounts":{{json .Mounts}}}',
                ],
                capture_output=True,
                check=True,
                text=True,
                timeout=10,
            ).stdout
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        record["postgres_container"] = {"available": False}
    return record


def result_values(result, plan):
    metric = plan.request.metrics[0]
    return {
        "total": result["totals"][metric]["value"],
        "groups": {
            row["dimensions"]["channel"]: row["values"][metric]["value"] for row in result["rows"]
        },
    }


def oracle(events, plan, scope):
    metric = plan.request.metrics[0]

    def value(row):
        if metric == "net_sales":
            return row["paid_cents"] - row["refund_cents"]
        return row[
            {"refund_amount": "refund_cents", "paid_order_count": "paid_order_count"}[metric]
        ]

    total = value(base.expected_rows(events, plan, scope, False)[0])
    groups = (
        {row["channel"]: value(row) for row in base.expected_rows(events, plan, scope, True)}
        if plan.request.group_by
        else {}
    )
    return {"total": total, "groups": groups}


def error_code(error):
    if isinstance(error, SemanticError):
        return error.code
    if isinstance(error, PoolTimeoutError):
        return "query_pool_busy"
    if isinstance(error, DBAPIError):
        return {"57014": "query_timeout", "55P03": "query_lock_timeout"}.get(
            getattr(error.orig, "sqlstate", None), "database_error"
        )
    return "query_timeout" if isinstance(error, TimeoutError) else "unexpected_error"


def observe(operation, expected, plan):
    started = perf_counter()
    try:
        actual = result_values(operation(), plan)
        if actual != expected:
            return {
                "status": "error",
                "error_code": "oracle_mismatch",
                "duration_ms": (perf_counter() - started) * 1000,
                "right_censored": False,
                "reference_match": False,
            }
    except Exception as error:
        code = error_code(error)
        return {
            "status": "error",
            "error_code": code,
            "duration_ms": (perf_counter() - started) * 1000,
            "right_censored": code in TIMEOUT_CODES,
            "budget_ms": 3000,
            "error_type": type(error).__name__,
        }
    return {
        "status": "ok",
        "duration_ms": (perf_counter() - started) * 1000,
        "right_censored": False,
        "reference_match": True,
        "result_sha256": base.sha(actual),
        "budget_ms": 3000,
    }


def summarize(samples):
    success = [s["duration_ms"] for s in samples if s["status"] == "ok"]
    errors = [s for s in samples if s["status"] != "ok"]
    codes = [s["error_code"] for s in errors]
    return {
        "attempted": len(samples),
        "success_count": len(success),
        "error_count": len(errors),
        "error_rate": len(errors) / len(samples) if samples else None,
        "error_codes": {code: codes.count(code) for code in sorted(set(codes))},
        "right_censored_count": sum(s["right_censored"] for s in errors),
        "success_latency": base.distribution(success),
        "samples": samples,
    }


def measure_batch(operation, expected, plan, concurrency):
    barrier = Barrier(concurrency)

    def worker():
        barrier.wait(timeout=10)
        return observe(operation, expected, plan)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(worker) for _ in range(concurrency)]
        return [future.result() for future in futures]


def sample_budget(pilot, pairs, max_wall_seconds):
    if type(pairs) is not int or not 1 <= pairs <= 6:
        raise ValueError("pairs must be an explicit integer from 1 to 6")
    # A concurrency batch can queue at a one-CPU DB. Conservative estimate sums
    # pilot service times; failures retain their full three-second query budget.
    service_seconds = (
        sum(
            max(s["duration_ms"], 3000 if s["status"] != "ok" else 1)
            for cases in pilot["samples"].values()
            for s in cases.values()
        )
        / 1000
    )
    estimate = service_seconds * sum(CONCURRENCIES) * pairs * 1.5 + 10
    if not 10 <= max_wall_seconds <= 240:
        raise ValueError("per-scale segment wall budget must be between 10 and 240 seconds")
    return {
        "pairs": pairs,
        "estimated_wall_seconds": estimate,
        "max_wall_seconds": max_wall_seconds,
        "wall_budget_scope": "per-scale; batch checkpoints; fresh scale delegations",
        "segmented": True,
        "pilot_service_seconds": service_seconds,
        "samples_per_case_by_concurrency": {str(c): pairs * c for c in CONCURRENCIES},
        "estimation": "sum pilot service cost * 7 * pairs * 1.5 + 10s; not a performance claim",
    }


def estimated_reader_plan(engine, case):
    """Planner shape only: no ANALYZE and no claim about measured heap fetches."""
    plan, scope = case["plan"], case["scope"]
    if plan.request.group_by:
        query, parameters = compile_grouped_totals(
            plan, scope, case["catalog"], plan.request.period, max_groups=50
        )
        compiler = "compile_grouped_totals"
    else:
        query, parameters = compile_query(
            plan, scope, case["catalog"], plan.request.period, grouped=False, max_groups=50
        )
        compiler = "compile_query_total"
    # Resolve callable providers before opening a reader snapshot, exactly as
    # execute_plan does. bind_reader_scope accepts the committed opaque token,
    # never the provider callable stored on the parent engine.
    delegation = prepare_reader_delegation(engine, scope)
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        with connection.begin():
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            bind_reader_scope(connection, scope, delegation=delegation)
            compiled = base.compile_explain(query, parameters, connection.dialect)
            raw = connection.exec_driver_sql(
                "EXPLAIN (FORMAT JSON) " + compiled.statement, compiled.parameters
            ).scalar_one()
    return {
        "kind": "estimated_only_no_analyze",
        "plan": base.sanitize_plan(raw),
        "heap_fetches_measured": False,
        "compiler": compiler,
        "comparison": "current period only; fixed benchmark cases have no comparison",
    }


def prepare_runtime(prepared, *, selected_scales=None, selected_names=None):
    runtimes = {}
    try:
        for scale, (database, orders) in setup.SCALES.items():
            if selected_scales is not None and scale not in selected_scales:
                continue
            item = prepared["scales"][scale]
            if item["database"] != database or item["background_orders"] != orders:
                raise ValueError("prepared fixed scale mismatch")
            bundle = setup.safe_path(item["bundle"])
            dataset, manifest = load_bundle(bundle)
            if (
                manifest.seed != setup.SEED
                or manifest.background_orders != orders
                or hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
                != item["manifest_sha256"]
            ):
                raise ValueError("prepared dataset manifest mismatch")
            engines = {
                role: setup.engine(role, database, concurrency=4)
                for role in ("owner", "app", "reader")
            }
            store = IdentityStore(engines["app"])
            runtimes[scale] = {"engines": engines, "store": store, "cases": [], "users": []}
            with engines["owner"].connect() as connection:
                revision = connection.scalar(
                    sa.text("SELECT version_num FROM platform.alembic_version")
                )
                counts = {
                    table: connection.scalar(sa.text(f"SELECT count(*) FROM retail.{table}"))
                    for table in RETAIL_TABLES
                }
                if revision != prepared["migration"] or counts != item["actual_table_counts"]:
                    raise ValueError("live dataset or migration differs from preparation")
                runtimes[scale]["database_profile"] = {
                    "revision": revision,
                    "actual_table_counts": counts,
                    "server_version": connection.scalar(sa.text("SHOW server_version")),
                    "shared_buffers": connection.scalar(sa.text("SHOW shared_buffers")),
                    "work_mem": connection.scalar(sa.text("SHOW work_mem")),
                    "max_connections": connection.scalar(sa.text("SHOW max_connections")),
                }
            with engines["reader"].connect() as connection:
                reader_profile = {
                    "current_user": connection.scalar(sa.text("SELECT current_user")),
                    "default_transaction_read_only": connection.scalar(
                        sa.text("SHOW default_transaction_read_only")
                    ),
                    "statement_timeout": connection.scalar(sa.text("SHOW statement_timeout")),
                    "lock_timeout": connection.scalar(sa.text("SHOW lock_timeout")),
                }
                if reader_profile != {
                    "current_user": "datapilot_reader",
                    "default_transaction_read_only": "on",
                    "statement_timeout": "3s",
                    "lock_timeout": "1s",
                }:
                    raise ValueError("formal reader safety deadlines changed")
                runtimes[scale]["database_profile"]["reader"] = reader_profile
            catalog, cases = base.contexts(store)
            scopes = {scope.principal_id: scope for _, _, scope, _ in cases}
            runtimes[scale]["users"] = list(scopes)
            tokens = {key: store.delegate(scope) for key, scope in scopes.items()}
            engines["reader"]._datapilot_delegation = lambda scope, tokens=tokens: tokens[
                scope.principal_id
            ]
            events = build_events(dataset)
            for name, plan, scope, _ in cases:
                if selected_names is not None and name not in selected_names:
                    continue
                expected = oracle(events, plan, scope)
                runtimes[scale]["cases"].append(
                    {
                        "name": name,
                        "plan": plan,
                        "scope": scope,
                        "catalog": catalog,
                        "expected": expected,
                    }
                )
            runtimes[scale]["estimated_reader_plans"] = {
                case["name"]: estimated_reader_plan(engines["reader"], case)
                for case in runtimes[scale]["cases"]
            }
            runtimes[scale]["visible_scope"] = {
                "full": {"org_id": "org_background", "mandatory_filters": []},
                "east": {
                    "org_id": "org_background",
                    "mandatory_filters": [{"dimension": "region", "values": ["east"]}],
                },
                "counts_are_full_import_not_scope_counts": True,
            }
        return runtimes
    except Exception:
        close_runtime(runtimes)
        raise


def close_runtime(runtimes):
    for runtime in runtimes.values():
        try:
            for username in runtime["users"]:
                runtime["store"].disable_user(username)
        finally:
            for engine in runtime["engines"].values():
                engine.dispose()


def validate_quiet_recheck(previous, current_sources, prepared_sha256):
    if previous.get("prepared_sha256") != prepared_sha256:
        raise ValueError("quiet recheck dataset changed")
    for name, digest in previous["sources"].items():
        if name != "scripts/benchmark_acceptance24.py" and current_sources.get(name) != digest:
            raise ValueError(
                "query/oracle/schema source changed; cannot reuse previous successful cases"
            )
    actual_targets = set()
    for scale in setup.SCALES:
        cases = previous.get("samples", {}).get(scale, {})
        if set(cases) != CASE_NAMES:
            raise ValueError("quiet recheck requires the complete first 15 observations")
        for name, sample in cases.items():
            if sample.get("status") != "ok":
                if sample.get("error_code") != "query_timeout":
                    raise ValueError("quiet mode only rechecks the two observed query timeouts")
                actual_targets.add((scale, name))
            elif sample.get("reference_match") is not True:
                raise ValueError("prior success lacks oracle evidence")
    if actual_targets != QUIET_TARGETS:
        raise ValueError("quiet recheck targets must be exactly the two large-scale failed cases")
    return actual_targets


def quiet_recheck(background_label):
    if not background_label or len(background_label) > 200:
        raise ValueError("quiet recheck requires an explicit bounded background label")
    output = OUTPUT / "quiet-recheck24.json"
    if output.exists():
        raise ValueError("quiet recheck evidence exists; never overwrite observations")
    original_path = setup.safe_path(OUTPUT / "pilot24.json")
    original_raw = original_path.read_bytes()
    previous = json.loads(original_raw)
    prepared_raw = (setup.DATA / "prepared24.json").read_bytes()
    prepared_sha = hashlib.sha256(prepared_raw).hexdigest()
    current_sources = sources()
    targets = validate_quiet_recheck(previous, current_sources, prepared_sha)
    digest = hashlib.sha256(original_raw).hexdigest()
    archive = setup.safe_path(OUTPUT / "pilot-failures" / ("observed-" + digest[:16]))
    if hashlib.sha256((archive / "pilot24.json").read_bytes()).hexdigest() != digest:
        raise ValueError("original observed pilot must be archived before quiet recheck")
    for name, expected in previous["sources"].items():
        if (
            hashlib.sha256((archive / "source-snapshot" / name).read_bytes()).hexdigest()
            != expected
        ):
            raise ValueError("original observed pilot source archive mismatch")
    record = {
        "method": METHOD,
        "status": "running",
        "sources": current_sources,
        "prepared_sha256": prepared_sha,
        "background_label": background_label,
        "started_at": datetime.now(UTC).isoformat(),
        "samples": {},
        "original_pilot": {
            "path": str(original_path),
            "sha256": digest,
            "archive": str(archive),
            "started_at": previous["started_at"],
            "finished_at": previous["finished_at"],
        },
        "reused_successes": 13,
        "observed_requests_planned": 2,
        "original_explain_shape": "legacy grouped-only; does not represent current grouped_totals",
        "model_calls": 0,
        "redis_cache": "bypassed",
    }
    runtimes = {}
    try:
        runtimes = prepare_runtime(
            json.loads(prepared_raw),
            selected_scales={"large"},
            selected_names={name for _, name in targets},
        )
        runtime = runtimes["large"]
        record["estimated_reader_plans"] = runtime["estimated_reader_plans"]
        for case in runtime["cases"]:
            sample = observe(
                lambda case=case: execute_plan(
                    runtime["engines"]["reader"], case["plan"], case["scope"], case["catalog"]
                ),
                case["expected"],
                case["plan"],
            )
            record["samples"][case["name"]] = sample
            setup.write_record(output, record)
            print(
                json.dumps(
                    {"phase": "quiet_recheck", "scale": "large", "case": case["name"], **sample}
                ),
                flush=True,
            )
        effective = json.loads(json.dumps(previous["samples"]))
        for name, sample in record["samples"].items():
            effective["large"][name] = sample
        record["effective_pilot_samples"] = effective
        record["status"] = (
            "passed"
            if all(s["status"] == "ok" for s in record["samples"].values())
            and len(record["samples"]) == 2
            else "core_c1_unmet"
        )
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = {"error_type": type(error).__name__, "code": error_code(error)}
        raise
    finally:
        close_runtime(runtimes)
        record["finished_at"] = datetime.now(UTC).isoformat()
        setup.write_record(output, record)
    return {"status": record["status"], "evidence": str(output)}


def acceptance_verdict(samples, pairs):
    scales = {}
    for scale in setup.SCALES:
        complete, core_ok, pressure_ok, timeout_count = True, True, True, 0
        for case in CASE_NAMES:
            levels = samples.get(scale, {}).get(case, {})
            for concurrency in CONCURRENCIES:
                observed = levels.get(str(concurrency), [])
                complete &= len(observed) == pairs * concurrency
                if concurrency == 1:
                    core_ok &= len(observed) == pairs
                for sample in observed:
                    success = sample.get("status") == "ok" and sample.get("reference_match") is True
                    if concurrency == 1:
                        core_ok &= success
                    else:
                        legitimate_timeout = (
                            sample.get("status") == "error"
                            and sample.get("error_code") == "query_timeout"
                            and sample.get("right_censored") is True
                        )
                        pressure_ok &= success or legitimate_timeout
                        timeout_count += int(legitimate_timeout)
        scales[scale] = {
            "passed": bool(complete and core_ok and pressure_ok),
            "all_planned_requests_observed": bool(complete),
            "core_c1_correct_success": bool(core_ok),
            "pressure_only_success_or_query_timeout": bool(pressure_ok),
            "pressure_query_timeouts": timeout_count,
        }
    passed = all(v["passed"] for v in scales.values())
    timeouts = sum(v["pressure_query_timeouts"] for v in scales.values())
    return {
        "passed": passed,
        "scales": scales,
        "status": ("passed_with_pressure_timeouts" if timeouts else "passed")
        if passed
        else "acceptance_failed",
        "production_admission": {"global": 2, "per_principal": 1},
        "c2_c4_scope": "reader SQL bypasses platform admission; no API concurrency claim",
    }


def retry_empty_pilot(output, prepared_sha256):
    """Reuse the canonical pilot filename only after preserving its empty failure."""
    original = output.read_bytes()
    previous = json.loads(original)
    if (
        previous.get("method") != METHOD
        or previous.get("pilot") is not True
        or previous.get("status") != "failed"
        or previous.get("samples") != {}
        or previous.get("prepared_sha256") != prepared_sha256
    ):
        raise ValueError(
            "retry-pilot requires an unchanged dataset and zero completed measurements"
        )
    digest = hashlib.sha256(original).hexdigest()
    archive = setup.safe_path(OUTPUT / "pilot-failures" / ("first-empty-" + digest[:16]))
    manifest = json.loads((archive / "archive-manifest.json").read_bytes())
    if (
        hashlib.sha256((archive / "pilot24.json").read_bytes()).hexdigest() != digest
        or manifest.get("pilot_sha256") != digest
        or manifest.get("completed_measurements") != 0
    ):
        raise ValueError("retry-pilot requires the preserved original failure archive")
    if hashlib.sha256(
        (archive / "24-performance-pilot.log").read_bytes()
    ).hexdigest() != manifest.get("log_sha256"):
        raise ValueError("original failure log does not match its archived SHA")
    for name, expected in previous["sources"].items():
        path = setup.safe_path(archive / "source-snapshot" / name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("original failure source snapshot does not match its recorded SHA")
    return {
        "archive": str(archive),
        "pilot_sha256": digest,
        "completed_measurements": 0,
        "original_sources": previous["sources"],
        "reason": "explicit_retry_of_empty_pilot",
    }


def checkpoint(output, record):
    temporary = output.with_suffix(".pending.json")
    setup.write_record(temporary, record)
    os.replace(temporary, output)


def evidence_schema(prepared):
    revision = prepared.get("migration")
    if revision in (None, "0019_dimension_initplans"):
        return None
    names = {"0020_parent_tuple_sets": "schema20", "0021_fullscope_fk_fastpath": "schema21"}
    if revision not in names:
        raise ValueError("unsupported performance schema revision")
    return names[revision]


def segmented_run(*, pairs, max_wall_seconds, resume=False, background_label="unspecified"):
    prepared_raw = (setup.DATA / "prepared24.json").read_bytes()
    prepared_sha = hashlib.sha256(prepared_raw).hexdigest()
    current_sources = sources()
    schema = evidence_schema(json.loads(prepared_raw))
    quiet_path = setup.safe_path(
        OUTPUT / (schema + "/pilot24.json" if schema else "quiet-recheck24.json")
    )
    quiet_raw = quiet_path.read_bytes()
    quiet = json.loads(quiet_raw)
    if (
        quiet.get("status") != "passed"
        or quiet.get("sources") != current_sources
        or quiet.get("prepared_sha256") != prepared_sha
    ):
        raise ValueError(
            "formal run requires source-bound quiet C1 acceptance before pressure tests"
        )
    pilot_samples = quiet["samples"] if schema else quiet["effective_pilot_samples"]
    budget = sample_budget({"samples": pilot_samples}, pairs, max_wall_seconds)
    output = OUTPUT / (schema + "/benchmark24.json" if schema else "benchmark24.json")
    if output.exists():
        if not resume:
            raise ValueError(
                "formal evidence exists; use explicit --resume-run for unfinished batches"
            )
        record = json.loads(output.read_bytes())
        if (
            record["sources"] != current_sources
            or record["prepared_sha256"] != prepared_sha
            or record["sample_budget"]["pairs"] != pairs
        ):
            raise ValueError("source/data/sample plan changed; cannot resume formal observations")
    else:
        if resume:
            raise ValueError("no formal checkpoint to resume")
        record = {
            "method": METHOD,
            "sources": current_sources,
            "prepared_sha256": prepared_sha,
            "dataset": json.loads(prepared_raw),
            "sample_budget": budget,
            "samples": {},
            "started_at": datetime.now(UTC).isoformat(),
            "status": "running",
            "background_label": background_label,
            "quiet_recheck": {
                "path": str(quiet_path),
                "sha256": hashlib.sha256(quiet_raw).hexdigest(),
            },
            "legacy_evidence": legacy_evidence(),
            "segments": [],
            "method_details": {
                "model_calls": 0,
                "redis_cache": "bypassed",
                "postgres_os_cache": "not flushed",
                "transaction_budget_ms": 3000,
                "percentile": "nearest-rank successful only; small samples",
                "concurrencies": list(CONCURRENCIES),
                "reader_role": "datapilot_reader",
                "production_admission": {"global": 2, "per_principal": 1},
                "pressure": "C2/C4 direct reader SQL bypass platform admission; not API support",
                "data_condition": "static simulated import; vacuumed; not continuous-write SLA",
                "model_e2e": "separate official main API-worker records, not three-scale models",
            },
        }
    prepared = json.loads(prepared_raw)
    runtimes = {}
    try:
        for scale in setup.SCALES:
            verdict = acceptance_verdict(record["samples"], pairs)["scales"][scale]
            if verdict["all_planned_requests_observed"]:
                continue
            segment = {
                "scale": scale,
                "started_at": datetime.now(UTC).isoformat(),
                "environment": environment(),
                "fresh_delegations": True,
                "wall_budget_seconds": max_wall_seconds,
            }
            record["segments"].append(segment)
            runtimes = prepare_runtime(prepared, selected_scales={scale})
            runtime = runtimes[scale]
            record.setdefault("database_profiles", {})[scale] = runtime["database_profile"]
            record.setdefault("visible_scopes", {})[scale] = runtime["visible_scope"]
            record.setdefault("estimated_reader_plans", {})[scale] = runtime[
                "estimated_reader_plans"
            ]
            record.setdefault("oracles", {})[scale] = {
                c["name"]: {
                    "expected": c["expected"],
                    "selection": c["plan"].request.model_dump(mode="json"),
                    "mandatory_filters": [
                        f.model_dump(mode="json") for f in c["scope"].mandatory_filters
                    ],
                }
                for c in runtime["cases"]
            }
            started = perf_counter()
            try:
                for concurrency in CONCURRENCIES:
                    for pair in range(pairs):
                        for case in runtime["cases"]:
                            target = (
                                record["samples"]
                                .setdefault(scale, {})
                                .setdefault(case["name"], {})
                                .setdefault(str(concurrency), [])
                            )
                            existing = [s for s in target if s.get("pair") == pair]
                            if len(existing) == concurrency:
                                continue
                            if existing:
                                raise ValueError(
                                    "checkpoint contains an incomplete concurrent batch"
                                )
                            if perf_counter() - started >= max_wall_seconds:
                                raise TimeoutError(
                                    "per-scale wall budget reached; resume remaining batches"
                                )

                            def call(case=case, runtime=runtime):
                                return execute_plan(
                                    runtime["engines"]["reader"],
                                    case["plan"],
                                    case["scope"],
                                    case["catalog"],
                                )

                            samples = measure_batch(
                                call, case["expected"], case["plan"], concurrency
                            )
                            target.extend({**s, "pair": pair} for s in samples)
                            checkpoint(output, record)
                            print(
                                json.dumps(
                                    {
                                        "scale": scale,
                                        "case": case["name"],
                                        "pair": pair,
                                        "concurrency": concurrency,
                                        "successes": sum(s["status"] == "ok" for s in samples),
                                        "errors": sum(s["status"] != "ok" for s in samples),
                                    }
                                ),
                                flush=True,
                            )
            finally:
                segment["elapsed_seconds"] = perf_counter() - started
                segment["finished_at"] = datetime.now(UTC).isoformat()
                close_runtime(runtimes)
                runtimes = {}
        record["acceptance"] = acceptance_verdict(record["samples"], pairs)
        record["status"] = record["acceptance"]["status"]
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = {"error_type": type(error).__name__, "code": error_code(error)}
        raise
    finally:
        close_runtime(runtimes)
        record["acceptance"] = acceptance_verdict(record["samples"], pairs)
        record["summaries"] = {
            scale: {
                case: {c: summarize(samples) for c, samples in levels.items()}
                for case, levels in cases.items()
            }
            for scale, cases in record["samples"].items()
        }
        record["finished_at"] = datetime.now(UTC).isoformat()
        checkpoint(output, record)
    return {"status": record["status"], "evidence": str(output)}


def run(
    *,
    pilot=False,
    retry_pilot=False,
    pairs=2,
    max_wall_seconds=120,
    resume=False,
    background_label="unspecified",
    pilot_after_upgrade=False,
):
    if not pilot:
        return segmented_run(
            pairs=pairs,
            max_wall_seconds=max_wall_seconds,
            resume=resume,
            background_label=background_label,
        )
    prepared_path = setup.safe_path(setup.DATA / "prepared24.json")
    prepared_raw = prepared_path.read_bytes()
    prepared = json.loads(prepared_raw)
    schema = evidence_schema(prepared)
    if pilot_after_upgrade and schema is None:
        raise ValueError("pilot-after-upgrade requires explicitly prepared schema20/schema21")
    if schema and not pilot_after_upgrade:
        raise ValueError(
            "current schema requires explicit --pilot-after-upgrade; old C1 results cannot transfer"
        )
    output = OUTPUT / (schema + "/pilot24.json" if pilot_after_upgrade else "pilot24.json")
    if retry_pilot and not pilot:
        raise ValueError("retry-pilot is only valid for pilot measurement")
    if output.exists() and not retry_pilot:
        raise ValueError(
            "acceptance evidence exists; use a reviewed new invocation, never overwrite"
        )
    provenance = {"sources": sources(), "prepared_sha256": hashlib.sha256(prepared_raw).hexdigest()}
    retry_of = retry_empty_pilot(output, provenance["prepared_sha256"]) if retry_pilot else None
    budget = None
    if not pilot:
        previous = json.loads(setup.safe_path(OUTPUT / "pilot24.json").read_bytes())
        if any(previous.get(key) != value for key, value in provenance.items()):
            raise ValueError("pilot source/dataset changed; fresh pilot required")
        if previous.get("status") != "passed":
            raise ValueError("pilot must finish all oracle-checked cases before paired run")
        budget = sample_budget(previous, pairs, max_wall_seconds)
    record = {
        "method": METHOD,
        **provenance,
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "pilot": pilot,
        "pilot_after_upgrade": pilot_after_upgrade,
        "background_label": background_label,
        "required_current_revision": prepared.get("migration"),
        "retry_of": retry_of,
        "dataset": prepared,
        "environment": environment(),
        "sample_budget": budget,
        "legacy_evidence": legacy_evidence(),
        "samples": {},
        "method_details": {
            "execution": "real reader RLS execute_plan, Python event oracle",
            "model_calls": 0,
            "redis_cache": "bypassed; no Redis client",
            "postgres_os_cache": "not flushed; shared-buffer/OS warm state uncontrolled",
            "transaction_budget_ms": 3000,
            "reader_role": "datapilot_reader",
            "concurrencies": list(CONCURRENCIES),
            "percentile": "nearest-rank, successful only",
            "comparison": "same fixed case and metric/scope at each scale; alternating scale order",
            "model_e2e": "separate main API-worker evidence; not three-scale model measurement",
        },
    }
    runtimes = {}
    measured_started = None
    try:
        runtimes = prepare_runtime(prepared)
        record["database_profiles"] = {k: v["database_profile"] for k, v in runtimes.items()}
        record["visible_scopes"] = {k: v["visible_scope"] for k, v in runtimes.items()}
        record["estimated_reader_plans"] = {
            k: v["estimated_reader_plans"] for k, v in runtimes.items()
        }
        record["oracles"] = {
            scale: {
                c["name"]: {
                    "expected": c["expected"],
                    "selection": c["plan"].request.model_dump(mode="json"),
                    "mandatory_filters": [
                        f.model_dump(mode="json") for f in c["scope"].mandatory_filters
                    ],
                }
                for c in runtime["cases"]
            }
            for scale, runtime in runtimes.items()
        }
        measured_started = perf_counter()
        for concurrency in (1,) if pilot else CONCURRENCIES:
            for pair in range(1 if pilot else pairs):
                scales = list(setup.SCALES) if pair % 2 == 0 else list(reversed(setup.SCALES))
                for scale in scales:
                    runtime = runtimes[scale]
                    for case in runtime["cases"]:
                        if not pilot and perf_counter() - measured_started >= max_wall_seconds:
                            raise TimeoutError("bounded acceptance wall budget reached")

                        def call(case=case, runtime=runtime):
                            return execute_plan(
                                runtime["engines"]["reader"],
                                case["plan"],
                                case["scope"],
                                case["catalog"],
                            )

                        samples = measure_batch(call, case["expected"], case["plan"], concurrency)
                        if pilot:
                            record["samples"].setdefault(scale, {})[case["name"]] = samples[0]
                        else:
                            target = (
                                record["samples"]
                                .setdefault(scale, {})
                                .setdefault(case["name"], {})
                                .setdefault(str(concurrency), [])
                            )
                            target.extend({**sample, "pair": pair} for sample in samples)
                        setup.write_record(output, record)
                        print(
                            json.dumps(
                                {
                                    "scale": scale,
                                    "case": case["name"],
                                    "concurrency": concurrency,
                                    "pair": pair,
                                    "success": sum(s["status"] == "ok" for s in samples),
                                    "errors": sum(s["status"] != "ok" for s in samples),
                                }
                            ),
                            flush=True,
                        )
        if pilot:
            samples = [s for cases in record["samples"].values() for s in cases.values()]
        else:
            record["summaries"] = {
                scale: {
                    case: {c: summarize(samples) for c, samples in levels.items()}
                    for case, levels in cases.items()
                }
                for scale, cases in record["samples"].items()
            }
            samples = [
                s
                for cases in record["samples"].values()
                for levels in cases.values()
                for values in levels.values()
                for s in values
            ]
        record["status"] = (
            "passed" if all(s["status"] == "ok" for s in samples) else "completed_with_errors"
        )
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = {"error_type": type(error).__name__, "code": error_code(error)}
        raise
    finally:
        close_runtime(runtimes)
        record["measured_wall_seconds"] = (
            perf_counter() - measured_started if measured_started else None
        )
        record["finished_at"] = datetime.now(UTC).isoformat()
        setup.write_record(output, record)
    return {"status": record["status"], "evidence": str(output)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--pilot", action="store_true")
    modes.add_argument("--retry-pilot", action="store_true")
    modes.add_argument("--quiet-recheck", action="store_true")
    modes.add_argument("--pilot-after-upgrade", action="store_true")
    modes.add_argument("--run", action="store_true")
    modes.add_argument("--resume-run", action="store_true")
    parser.add_argument("--pairs", type=int, default=2)
    parser.add_argument("--max-wall-seconds", type=int, default=120)
    parser.add_argument("--background-label", default="")
    args = parser.parse_args()
    if args.quiet_recheck:
        print(json.dumps(quiet_recheck(args.background_label), ensure_ascii=False))
        return
    print(
        json.dumps(
            run(
                pilot=args.pilot or args.retry_pilot or args.pilot_after_upgrade,
                retry_pilot=args.retry_pilot,
                pairs=args.pairs,
                max_wall_seconds=args.max_wall_seconds,
                resume=args.resume_run,
                background_label=args.background_label or "unspecified",
                pilot_after_upgrade=args.pilot_after_upgrade,
            ),
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    main()
