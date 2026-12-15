"""Explicit, isolated lesson-22 measurements; never accepts a DSN or arbitrary SQL.

--prepare creates only datapilot_perf22. --run measures it, retaining completed
cases for source-bound continuation; --resume verifies saved evidence without
connecting to PostgreSQL. Credentials stay in memory.
"""

import argparse
import hashlib
import json
import math
import platform
import secrets
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from statistics import median
from time import perf_counter

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from datapilot.config import Settings
from datapilot.datasets.bundle import canonical_json, load_bundle, publish_bundle
from datapilot.datasets.reference import build_events, summarize
from datapilot.identity.database import (
    bind_reader_scope,
    prepare_reader_delegation,
    verify_reader_scope,
)
from datapilot.identity.store import IdentityStore
from datapilot.persistence.importer import import_bundle
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import compile_query, execute_plan
from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query, utc_bounds

try:
    from scripts.perf_sql_helpers22 import compile_baseline_query
except ModuleNotFoundError:
    from perf_sql_helpers22 import compile_baseline_query

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
OUTPUT = DATA / "performance"
DATABASE = "datapilot_perf22"
SEED, BACKGROUND_ORDERS, PAIRS = 20261023, 10000, 6
VERSION = "stage22-benchmark-v1"
MARKER_NAME = "22-perf-db-ownership.json"
PREPARED_NAME = "22-perf-prepared.json"
RESULT_NAME = "22-benchmark.json"
CHECKPOINT_NAME = "22-benchmark-checkpoint.json"
METHOD_VERSION = "stage22-censored-v2"
INDEXES = {
    "ix_perf22_payments_org_success": "payments",
    "ix_perf22_refunds_org_success": "refunds",
}
ACTIVE_PHASE = "startup"


def phase(name):
    global ACTIVE_PHASE
    ACTIVE_PHASE = name


def failure_metadata(error):
    """Keep bounded diagnostic categories, never driver text or parameters."""
    original = getattr(error, "orig", None)
    state = getattr(original, "sqlstate", None)
    if (
        not isinstance(state, str)
        or len(state) != 5
        or any(character not in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ" for character in state)
    ):
        state = None
    return {
        "stage": ACTIVE_PHASE,
        "error_type": type(error).__name__,
        "driver_class": type(original).__name__ if original is not None else None,
        "sqlstate": state,
    }


def sha(value):
    return hashlib.sha256(canonical_json(value)).hexdigest()


def safe_path(path, parent=DATA):
    path, parent = Path(path), Path(parent).resolve()
    if not path.is_absolute() or not path.resolve().is_relative_to(parent):
        raise ValueError("benchmark path must remain inside project D-drive data")
    if path.is_symlink():
        raise ValueError("benchmark evidence cannot be a symlink")
    return path.resolve()


def write_json(path, value, *, exclusive=False):
    path = safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb" if exclusive else "wb") as output:
        output.write(canonical_json(value))


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    modes = result.add_mutually_exclusive_group(required=True)
    for mode in ("prepare", "run", "resume", "adopt-checkpoint-source"):
        modes.add_argument(f"--{mode}", action="store_true")
    return result


def percentile(values, fraction):
    """Nearest-rank percentile, explicitly suitable only as a small-sample summary."""
    if not values or not 0 < fraction <= 1:
        raise ValueError("nonempty observations and 0 < percentile <= 1 required")
    return sorted(values)[math.ceil(len(values) * fraction) - 1]


def distribution(values):
    return {
        "n": len(values),
        "median_ms": median(values) if values else None,
        "p50_ms": percentile(values, 0.5) if values else None,
        "p95_ms": percentile(values, 0.95) if values else None,
    }


def sanitize_plan(value):
    """Allowlist plan structure; never persist filters, expressions, SQL or capabilities."""
    allowed = {
        "Node Type",
        "Relation Name",
        "Index Name",
        "Actual Rows",
        "Actual Loops",
        "Actual Startup Time",
        "Actual Total Time",
        "Planning Time",
        "Execution Time",
        "Shared Hit Blocks",
        "Shared Read Blocks",
        "Shared Dirtied Blocks",
        "Shared Written Blocks",
        "Temp Read Blocks",
        "Temp Written Blocks",
        "Local Hit Blocks",
        "Local Read Blocks",
        "Rows Removed by Filter",
        "Plan Rows",
        "Plan Width",
        "Startup Cost",
        "Total Cost",
    }
    if isinstance(value, list):
        return [sanitize_plan(item) for item in value]
    if isinstance(value, dict):
        return {
            key: sanitize_plan(item) if key in {"Plan", "Plans"} else item
            for key, item in value.items()
            if key in allowed | {"Plan", "Plans"}
        }
    raise ValueError("unexpected explain structure")


def validate_marker(marker, *, exists, comment=None):
    expected = {
        "version": VERSION,
        "database": DATABASE,
        "project": str(ROOT.resolve()),
        "seed": SEED,
        "background_orders": BACKGROUND_ORDERS,
    }
    if marker is None or any(marker.get(key) != value for key, value in expected.items()):
        raise ValueError("isolated database requires its matching ownership intent")
    nonce = marker.get("ownership")
    if (
        not isinstance(nonce, str)
        or len(nonce) != 64
        or any(character not in "0123456789abcdef" for character in nonce)
    ):
        raise ValueError("invalid database ownership marker")
    if exists and comment != f"{VERSION}:{nonce}":
        raise ValueError("database already exists without the owned marker; refusing reuse")
    return marker


def perf_engine(settings, role):
    # Keep local_url's production/test allowlist unchanged. This constant is the
    # only extra database target admitted by this standalone operator script.
    if DATABASE != "datapilot_perf22":
        raise ValueError("unexpected benchmark database")
    return engine_for(
        local_url(settings, role).set(database=DATABASE),
        pool_size=4,
        max_overflow=0,
        connection_attempts=1,
    )


def check_database(connection):
    if connection.scalar(sa.text("SELECT current_database()")) != DATABASE:
        raise ValueError("benchmark connection escaped the isolated database")


def owned_database(settings, *, create=False):
    marker_path = safe_path(OUTPUT / MARKER_NAME)
    marker = json.loads(marker_path.read_bytes()) if marker_path.exists() else None
    admin = engine_for(local_url(settings, "admin", "postgres"), connection_attempts=1)
    try:
        with admin.connect().execution_options(isolation_level="AUTOCOMMIT") as connection:
            existing = (
                connection.execute(
                    sa.text(
                        "SELECT shobj_description(oid, 'pg_database') AS comment "
                        "FROM pg_database WHERE datname=:name"
                    ),
                    {"name": DATABASE},
                )
                .mappings()
                .first()
            )
            if marker is None and not existing and create:
                marker = {
                    "version": VERSION,
                    "database": DATABASE,
                    "project": str(ROOT.resolve()),
                    "seed": SEED,
                    "background_orders": BACKGROUND_ORDERS,
                    "ownership": secrets.token_hex(32),
                }
                write_json(marker_path, marker, exclusive=True)  # Intent precedes CREATE.
            validate_marker(
                marker,
                exists=existing is not None,
                comment=existing["comment"] if existing else None,
            )
            if existing is None:
                if not create:
                    raise ValueError("prepare the owned isolated database first")
                connection.execute(
                    sa.text("CREATE DATABASE datapilot_perf22 OWNER datapilot_owner")
                )
                # Generated hexadecimal nonce cannot contain SQL punctuation.
                comment = f"{VERSION}:{marker['ownership']}"
                connection.exec_driver_sql(f"COMMENT ON DATABASE datapilot_perf22 IS '{comment}'")
    finally:
        admin.dispose()
    return marker


def main_facts(settings):
    """Read only: hash complete ordered retail rows, retain only digests and counts."""
    engine = engine_for(local_url(settings, "owner"), connection_attempts=1)
    try:
        with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
            with connection.begin():
                connection.execute(sa.text("SET TRANSACTION READ ONLY"))
                result = {"database": connection.scalar(sa.text("SELECT current_database()"))}
                for name, table in RETAIL_TABLES.items():
                    digest, count = hashlib.sha256(), 0
                    query = sa.select(sa.func.row_to_json(table.table_valued())).order_by(
                        *table.primary_key.columns
                    )
                    for row in connection.execute(query):
                        digest.update(canonical_json(row[0]))
                        count += 1
                    result[name] = {"rows": count, "sha256": digest.hexdigest()}
                result["model_ledger"] = dict(
                    connection.execute(
                        sa.text(
                            "SELECT count(*) AS calls, coalesce(sum(actual_micro),0) AS cost_micro "
                            "FROM platform.model_calls"
                        )
                    )
                    .mappings()
                    .one()
                )
                # PostgreSQL SUM(bigint) returns NUMERIC. Preserve exact integral
                # counters as JSON-compatible Python integers.
                result["model_ledger"] = {
                    key: int(value) for key, value in result["model_ledger"].items()
                }
                return result
    finally:
        engine.dispose()


def prepare(settings):
    phase("prepare_main_snapshot_before")
    before = main_facts(settings)
    phase("prepare_ownership_and_create")
    marker = owned_database(settings, create=True)
    engines = {role: perf_engine(settings, role) for role in ("admin", "owner", "ingest")}
    try:
        phase("prepare_isolated_schema_privileges")
        with engines["admin"].begin() as connection:
            check_database(connection)
            valid = connection.scalar(
                sa.text(
                    "SELECT pg_has_role('datapilot_owner','datapilot_rls_view','MEMBER') "
                    "AND NOT (SELECT rolcanlogin OR rolsuper OR rolbypassrls FROM pg_roles "
                    "WHERE rolname='datapilot_rls_view')"
                )
            )
            if not valid:
                raise ValueError(
                    "existing isolated RLS view role is not prepared; no global changes"
                )
            connection.execute(sa.text("REVOKE ALL ON DATABASE datapilot_perf22 FROM PUBLIC"))
            connection.execute(
                sa.text(
                    "GRANT CONNECT ON DATABASE datapilot_perf22 TO datapilot_owner, "
                    "datapilot_ingest, datapilot_reader, datapilot_app"
                )
            )
            connection.execute(sa.text("REVOKE ALL ON SCHEMA public FROM PUBLIC"))
            for schema in ("retail", "platform"):
                connection.execute(
                    sa.text(f"CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION datapilot_owner")
                )
            connection.execute(sa.text("GRANT CREATE ON SCHEMA retail TO datapilot_rls_view"))
        try:
            phase("prepare_isolated_migrations")
            config = Config(str(ROOT / "alembic.ini"))
            with engines["owner"].begin() as connection:
                check_database(connection)
                config.attributes["connection"] = connection
                command.upgrade(config, "head")
        finally:
            with engines["admin"].begin() as connection:
                connection.execute(
                    sa.text("REVOKE CREATE ON SCHEMA retail FROM datapilot_rls_view")
                )
        phase("prepare_publish_bundle")
        bundle, manifest = publish_bundle(
            safe_path(DATA / "datasets" / "perf22"), SEED, BACKGROUND_ORDERS
        )
        phase("prepare_import_bundle")
        imported = import_bundle(engines["ingest"], bundle)
        with engines["owner"].begin() as connection:
            for table in RETAIL_TABLES:
                connection.execute(sa.text(f"ANALYZE retail.{table}"))
            revision = connection.scalar(
                sa.text("SELECT version_num FROM platform.alembic_version")
            )
        phase("prepare_main_snapshot_after")
        after = main_facts(settings)
        if before != after:
            raise ValueError("main database changed during preparation")
        record = {
            "version": VERSION,
            "database": DATABASE,
            "ownership_sha256": sha(marker),
            "bundle": str(bundle),
            "manifest_sha256": hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest(),
            "dataset": manifest.model_dump(mode="json"),
            "import": imported,
            "migration": revision,
            "main_before": before,
            "main_after": after,
        }
        phase("prepare_save_evidence")
        write_json(OUTPUT / PREPARED_NAME, record)
        return {"status": "prepared", "database": DATABASE, "rows": imported["row_counts"]}
    finally:
        for engine in engines.values():
            engine.dispose()


def contexts(store):
    catalog = load_catalog()
    scopes = []
    for name, filters in (
        ("full", ()),
        ("east", (DimensionFilter(dimension="region", values=("east",)),)),
    ):
        # Each run creates only isolated application identity rows, never a DB role.
        username = f"perf22-{name}-{secrets.token_hex(6)}"
        scope = TrustedScope(
            principal_id=username,
            label="第22课模拟性能验证",
            org_id="org_background",
            metric_ids=frozenset(m.id for m in catalog.metrics),
            dimension_ids=frozenset(d.id for d in catalog.dimensions),
            mandatory_filters=filters,
        )
        store.create_organization(scope.org_id, "规模样本零售企业（模拟）")
        store.create_user(username, secrets.token_urlsafe(36))
        store.grant(username, scope, "analyst")
        scopes.append(scope)
    cases = []
    for name, metric, grouped, scope in (
        ("refund_total", "refund_amount", False, scopes[0]),
        ("paid_count", "paid_order_count", False, scopes[0]),
        ("net_channel_control", "net_sales", True, scopes[0]),
        ("east_refund", "refund_amount", False, scopes[1]),
        ("refund_channel_zero_groups", "refund_amount", True, scopes[0]),
    ):
        # The generator never refunds on its first day (minimum lag: one day).
        # This is a guaranteed payment-only grouped domain with zero refunds.
        zero_case = name == "refund_channel_zero_groups"
        request = QueryRequest.model_validate(
            {
                "catalog_version": catalog.version,
                "metrics": [metric],
                "period": (
                    {"kind": "date_range", "start": "2026-08-01", "end": "2026-08-02"}
                    if zero_case
                    else {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"}
                ),
                "group_by": ["channel"] if grouped else [],
            }
        )
        cases.append((name, plan_query(request, scope, catalog), scope, grouped))
    return catalog, cases


def expected_rows(events, plan, scope, grouped):
    start, end = utc_bounds(plan.request.period, load_catalog())
    selected = [
        event
        for event in events
        if event.org_id == scope.org_id
        and start <= event.occurred_at < end
        and all(
            getattr(
                event,
                {"region": "region_id", "channel": "channel_id", "category": "category"}[
                    f.dimension
                ],
            )
            in f.values
            for f in scope.mandatory_filters
        )
    ]
    metric = plan.request.metrics[0]
    keys = {
        "refund_amount": ("refund_cents",),
        "paid_order_count": ("paid_order_count",),
        "net_sales": ("paid_cents", "refund_cents"),
    }[metric]

    def values(rows):
        totals = summarize(rows)
        return {key: totals[key] for key in sorted(keys)}

    if not grouped:
        return [values(selected)]
    return [
        {"channel": channel, **values([e for e in selected if e.channel_id == channel])}
        for channel in sorted({e.channel_id for e in selected})
    ]


def compile_explain(query, parameters, dialect):
    """Expand binds once; SQLAlchemy 2.1 forbids rereading rendered compiler.params."""
    return query.compile(dialect=dialect).construct_expanded_state(parameters)


def reader_call(engine, scope, query, parameters, *, explain=False, analyze=True):
    delegation = prepare_reader_delegation(engine, scope)
    started = perf_counter()

    def remaining_timeout(connection):
        budget = 3000 - int((perf_counter() - started) * 1000)
        if budget < 1:
            raise TimeoutError("benchmark transaction exceeded three-second budget")
        connection.execute(sa.text(f"SET LOCAL statement_timeout = {budget}"))

    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        with connection.begin():
            connection.execute(sa.text("SET TRANSACTION READ ONLY"))
            connection.execute(sa.text("SET LOCAL statement_timeout = '3s'"))
            connection.execute(sa.text("SET LOCAL lock_timeout = '1s'"))
            remaining_timeout(connection)
            bind_reader_scope(connection, scope, delegation=delegation)
            remaining_timeout(connection)
            if explain:
                # SQL is generated only from the reviewed compiler AST; driver-bound
                # expanding parameters stay separate and never enter the public plan.
                compiled = compile_explain(query, parameters, engine.dialect)
                result = connection.exec_driver_sql(
                    (
                        "EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) "
                        if analyze
                        else "EXPLAIN (FORMAT JSON) "
                    )
                    + compiled.statement,
                    compiled.parameters,
                ).scalar_one()
                result = sanitize_plan(result)
            else:
                result = [dict(row) for row in connection.execute(query, parameters).mappings()]
            remaining_timeout(connection)
            verify_reader_scope(connection, scope)
    elapsed = (perf_counter() - started) * 1000
    if elapsed > 3000:
        raise TimeoutError("benchmark transaction exceeded three-second budget")
    return result, elapsed


def resource_denial(error, elapsed_ms):
    state = getattr(getattr(error, "orig", None), "sqlstate", None)
    recognized = (
        state in {"57014", "55P03"}
        or isinstance(error, TimeoutError)
        or isinstance(error, SemanticError)
        and error.code == "query_timeout"
    )
    if not recognized:
        raise error
    return {
        "status": "resource_refused",
        "sqlstate": state,
        "error_type": type(error).__name__,
        "elapsed_ms": elapsed_ms,
        "budget_ms": 3000,
        "right_censored": True,
    }


def observed_call(operation):
    started = perf_counter()
    try:
        result, elapsed_ms = operation()
        return {"status": "succeeded", "elapsed_ms": elapsed_ms}, result
    except Exception as error:
        return resource_denial(error, (perf_counter() - started) * 1000), None


def explain_observation(engine, scope, compiled, *, unavailable):
    refusals = []
    if not unavailable:
        observation, result = observed_call(
            lambda: reader_call(engine, scope, *compiled, explain=True)
        )
        if observation["status"] == "succeeded":
            return {"mode": "analyze", "plan": result, "refusals": []}
        refusals.append(observation)
    observation, result = observed_call(
        lambda: reader_call(engine, scope, *compiled, explain=True, analyze=False)
    )
    if observation["status"] != "succeeded":
        refusals.append(observation)
        return {"mode": "unavailable", "plan": None, "refusals": refusals}
    return {
        "mode": "estimated_only",
        "plan": result,
        "refusals": refusals,
        "analyze_skipped_after_warmup_denial": unavailable,
    }


def measure(engine, catalog, cases, events, *, saved=None, on_update=None, phase_name="measure"):
    results = dict(saved or {})
    for name, plan, scope, grouped in cases:
        if name in results:
            continue  # A source-bound checkpoint already owns this completed case.
        pair = {
            "baseline": compile_baseline_query(
                plan, scope, catalog, plan.request.period, grouped=grouped, max_groups=50
            ),
            "optimized": compile_query(
                plan, scope, catalog, plan.request.period, grouped=grouped, max_groups=50
            ),
        }
        expected = expected_rows(events, plan, scope, grouped)
        if name == "refund_channel_zero_groups" and (
            not expected or any(row["refund_cents"] != 0 for row in expected)
        ):
            raise ValueError("explicit zero-group benchmark fixture is not payment-only")
        observations = {key: [] for key in pair}
        attempts = {key: [] for key in pair}
        unavailable = set()
        matched = {key: 0 for key in pair}
        for key, compiled in pair.items():
            phase(f"{phase_name}:{name}:{key}:warmup")
            observation, actual = observed_call(
                lambda scope=scope, compiled=compiled: reader_call(engine, scope, *compiled)
            )
            attempts[key].append({"kind": "warmup", **observation})
            if observation["status"] != "succeeded":
                unavailable.add(key)
            else:
                if actual != expected:
                    raise ValueError(f"independent reference mismatch: {name}/{key}")
                matched[key] += 1
        paired = []
        for iteration in range(PAIRS):
            durations = {}
            for key in (
                ("baseline", "optimized") if iteration % 2 == 0 else ("optimized", "baseline")
            ):
                if key in unavailable:
                    continue
                phase(f"{phase_name}:{name}:{key}:measurement_{iteration + 1}")
                observation, actual = observed_call(
                    lambda key=key, scope=scope, pair=pair: reader_call(engine, scope, *pair[key])
                )
                attempts[key].append({"kind": "measurement", "pair": iteration + 1, **observation})
                if observation["status"] == "succeeded":
                    if actual != expected:
                        raise ValueError(f"paired result mismatch: {name}/{key}")
                    matched[key] += 1
                    observations[key].append(observation["elapsed_ms"])
                    durations[key] = observation["elapsed_ms"]
            if set(durations) == set(pair):
                paired.append(
                    {
                        "pair": iteration + 1,
                        "baseline_minus_optimized_ms": durations["baseline"]
                        - durations["optimized"],
                    }
                )
        plans = {}
        for key, compiled in pair.items():
            phase(f"{phase_name}:{name}:{key}:explain")
            plans[key] = explain_observation(
                engine, scope, compiled, unavailable=key in unavailable
            )
        results[name] = {
            "source_closure": sources(),
            "grouped": grouped,
            "mandatory_east": bool(scope.mandatory_filters),
            "oracle_result": expected,
            "oracle_result_sha256": sha(expected),
            "successful_results_all_match_reference": True if sum(matched.values()) else None,
            "successful_reference_checks": matched,
            "observations_ms": observations,
            "attempts": attempts,
            "statistics": {key: distribution(value) for key, value in observations.items()},
            "completion": {
                key: {
                    "requested_measurements": PAIRS,
                    "observed_measurements": sum(a["kind"] == "measurement" for a in attempts[key]),
                    "successful_measurements": len(observations[key]),
                    "warmup_attempts": sum(a["kind"] == "warmup" for a in attempts[key]),
                    "total_observed_attempts": len(attempts[key]),
                    "resource_refusals": sum(
                        a["status"] == "resource_refused" for a in attempts[key]
                    ),
                    "incomplete": len(observations[key]) != PAIRS,
                }
                for key in pair
            },
            "paired_delta_ms": paired,
            "plans": plans,
        }
        if on_update:
            on_update(results)
    return results


def pressure_reference(result, mode, expected_compiled, expected_total):
    if mode == "compiled_query":
        if result != expected_compiled:
            raise ValueError("pressure independent reference mismatch")
        return

    def values(row):
        return {
            "net_sales": {
                "value": row["paid_cents"] - row["refund_cents"],
                "unit": "CNY_cent",
                "unavailable_reason": None,
            }
        }

    groups = [
        {"dimensions": {"channel": row["channel"]}, "values": values(row)}
        for row in expected_compiled
    ]
    if result["totals"] != values(expected_total[0]) or result["rows"] != groups:
        raise ValueError("pressure plan independent reference mismatch")


def pressure(engine, catalog, case, events):
    _, plan, scope, grouped = case
    query, parameters = compile_query(
        plan, scope, catalog, plan.request.period, grouped=grouped, max_groups=50
    )
    expected_compiled = expected_rows(events, plan, scope, grouped)
    expected_total = expected_rows(events, plan, scope, False)
    deadline = perf_counter() + 60
    reports, warmups = [], {}
    for mode in ("compiled_query", "execute_plan"):

        def operation(mode=mode):
            if mode == "compiled_query":
                return reader_call(engine, scope, query, parameters)
            started = perf_counter()
            return execute_plan(engine, plan, scope, catalog), (perf_counter() - started) * 1000

        phase(f"run_pressure:{mode}:warmup")
        warmup, expected = observed_call(operation)
        warmups[mode] = warmup
        if warmup["status"] == "succeeded":
            pressure_reference(expected, mode, expected_compiled, expected_total)
        for concurrency in (1, 2, 4):
            if warmup["status"] != "succeeded":
                reports.append(
                    {
                        "workload": mode,
                        "concurrency": concurrency,
                        "requested_requests": 12,
                        "observed_requests": 0,
                        "status": "unavailable_after_warmup_refusal",
                        "completed": 0,
                        "errors": 0,
                        "incomplete": True,
                        "statistics": distribution([]),
                        "throughput_requests_s": None,
                        "expected_result_sha256": None,
                        "observations": [],
                    }
                )
                continue
            phase(f"run_pressure:{mode}:concurrency_{concurrency}")

            def request(_, operation=operation, expected=expected, mode=mode):
                if perf_counter() >= deadline - 3:
                    return {"status": "not_started_overall_deadline"}
                observation, result = observed_call(operation)
                if observation["status"] == "succeeded":
                    pressure_reference(result, mode, expected_compiled, expected_total)
                    if result != expected:
                        raise ValueError("pressure_result_mismatch")
                    observation["result_sha256"] = sha(result)
                return observation

            started = perf_counter()
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                observations = list(pool.map(request, range(12)))
            elapsed = perf_counter() - started
            completed = [row for row in observations if row["status"] == "succeeded"]
            attempted = [row for row in observations if "elapsed_ms" in row]
            reports.append(
                {
                    "workload": mode,
                    "concurrency": concurrency,
                    "requested_requests": 12,
                    "observed_requests": len(attempted),
                    "completed": len(completed),
                    "errors": sum(row["status"] == "resource_refused" for row in observations),
                    "elapsed_s": elapsed,
                    "throughput_requests_s": len(completed) / elapsed,
                    "incomplete": len(completed) != 12,
                    "statistics": distribution([row["elapsed_ms"] for row in completed]),
                    "observations": observations,
                    "expected_result_sha256": sha(expected),
                }
            )
    return {
        "uncached_only": True,
        "overall_budget_s": 60,
        "retries": 0,
        "warmups": warmups,
        "runs": reports,
    }


def hardware():
    result = {"os": platform.platform(), "python": platform.python_version()}
    probes = {
        "host": [
            "powershell",
            "-NoProfile",
            "-Command",
            "$c=Get-CimInstance Win32_Processor; $m=Get-CimInstance Win32_ComputerSystem; "
            "@{cpu=@($c|Select-Object Name,NumberOfCores,NumberOfLogicalProcessors); "
            "ram_bytes=$m.TotalPhysicalMemory}|ConvertTo-Json -Depth 4 -Compress",
        ],
        "docker_limits": ["docker", "info", "--format", "{{json .NCPU}} {{json .MemTotal}}"],
        "postgres": [
            "docker",
            "inspect",
            "datapilot-postgres-1",
            "--format",
            '{"memory":{{json .HostConfig.Memory}},"nano_cpus":'
            '{{json .HostConfig.NanoCpus}},"mounts":{{json .Mounts}}}',
        ],
    }
    for key, args in probes.items():
        try:
            value = subprocess.run(
                args, check=True, capture_output=True, text=True, timeout=10
            ).stdout.strip()
            result[key] = json.loads(value) if key != "docker_limits" else value
        except (OSError, ValueError, subprocess.SubprocessError):
            result[key] = {"available": False}
    return result


def sources():
    files = [
        "scripts/benchmark_stage22.py",
        "scripts/perf_sql_helpers22.py",
        "tests/test_performance_benchmark22.py",
        "src/datapilot/semantic/execute.py",
    ]
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in files}


def markdown(record):
    lines = [
        "# 第22课隔离性能实测",
        "",
        f"- 数据库：`{DATABASE}`；模拟背景订单：10000；种子：20261023。",
        "- 仅未缓存 SQL；无模型调用。计划每变体预热1次，6组观测按 AB/BA 交替。",
        "- 资源拒绝单独记录为右删失；预热即被拒绝的变体停止重复请求，标为未完成。",
        "- p50/p95 使用 nearest-rank；完整样本n=6时p95是最大值，仅描述本机小样本。",
        "- 时间包含只读事务、授权绑定与最终复核；EXPLAIN 单独采样，不混入耗时样本。",
        "- 候选索引仅在隔离库创建，未强制关闭顺序扫描；主库未增加索引。",
        "",
        "| 索引阶段 | 查询 | 基线中位数 ms | 优化中位数 ms | 基线/优化拒绝数 |",
        "|---|---|---:|---:|---:|",
    ]
    for phase in ("before_indexes", "after_indexes"):
        for name, values in record[phase].items():
            stats = values["statistics"]

            def display(value):
                return "未完成" if value is None else f"{value:.3f}"

            lines.append(
                f"| {phase} | {name} | {display(stats['baseline']['median_ms'])} | "
                f"{display(stats['optimized']['median_ms'])} | "
                f"{values['completion']['baseline']['resource_refusals']}/"
                f"{values['completion']['optimized']['resource_refusals']} |"
            )
    lines += [
        "",
        "每次成功结果逐次与独立 Python 事实计算精确比对；被拒绝请求没有结果可用于正确性断言。"
        "完整脱敏计划、缓冲区、"
        "原始观测、并发1/2/4错误数与吞吐量见同名 JSON。",
        "",
        "索引是否被使用，以 JSON 中 Index Name 为准；不能仅凭创建成功宣称收益。",
        "主库前后完整零售表 SHA/行数、模型账本数量与成本一致。",
    ]
    return "\n".join(lines) + "\n"


def validate_checkpoint(checkpoint, prepared, before):
    if (
        checkpoint.get("version") != VERSION
        or checkpoint.get("method_version") != METHOD_VERSION
        or checkpoint.get("database") != DATABASE
        or checkpoint.get("sources") != sources()
        or checkpoint.get("dataset", {}).get("manifest_sha256") != prepared["manifest_sha256"]
        or checkpoint.get("main_before") != before
    ):
        raise ValueError("checkpoint source, dataset or main database identity changed")
    return checkpoint


def adopt_checkpoint_source(settings):
    """Explicitly adopt the observer-only bind-render fix, retaining old attribution."""
    phase("adopt_checkpoint_verify_saved_sources")
    path = safe_path(OUTPUT / CHECKPOINT_NAME)
    original_bytes = path.read_bytes()
    checkpoint = json.loads(original_bytes)
    previous, current = checkpoint["sources"], sources()
    allowed_old = "47fbc4d85c8b3704c4468b5e10d17e19ffc1b492fb3380d8f173cdb42647de46"
    if previous.get("scripts/benchmark_stage22.py") != allowed_old:
        raise ValueError("only the archived observer-render defect may be explicitly adopted")
    for name in ("scripts/perf_sql_helpers22.py", "src/datapilot/semantic/execute.py"):
        if previous[name] != current[name]:
            raise ValueError("query compiler changed; observer-only adoption refused")
    archived_script = safe_path(OUTPUT / "archive" / f"benchmark_stage22-{allowed_old[:16]}.py")
    if hashlib.sha256(archived_script.read_bytes()).hexdigest() != allowed_old:
        raise ValueError("old observer source archive is missing or changed")
    prepared = json.loads(safe_path(OUTPUT / PREPARED_NAME).read_bytes())
    marker = owned_database(settings)
    bundle = safe_path(Path(prepared["bundle"]), DATA / "datasets" / "perf22")
    # Validate payload file hashes too; a matching manifest alone is insufficient.
    load_bundle(bundle)
    if (
        prepared.get("ownership_sha256") != sha(marker)
        or checkpoint["dataset"]["manifest_sha256"] != prepared["manifest_sha256"]
        or hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
        != prepared["manifest_sha256"]
        or checkpoint.get("method_version") != METHOD_VERSION
        or checkpoint.get("database") != DATABASE
    ):
        raise ValueError("observer adoption dataset or ownership identity changed")
    phase("adopt_checkpoint_verify_main_snapshot")
    if main_facts(settings) != checkpoint["main_before"]:
        raise ValueError("main facts changed before observer adoption")
    phase("adopt_checkpoint_verify_physical_policy_index_set")
    engine = perf_engine(settings, "owner")
    try:
        with engine.begin() as connection:
            check_database(connection)
            connection.execute(sa.text("SET TRANSACTION READ ONLY"))
            connection.execute(sa.text("SET LOCAL statement_timeout = '3s'"))
            revision = connection.scalar(
                sa.text("SELECT version_num FROM platform.alembic_version")
            )
            policies = [
                dict(row)
                for row in connection.execute(
                    sa.text(
                        "SELECT tablename,policyname,roles::text[] AS roles,cmd,qual,with_check "
                        "FROM pg_policies "
                        "WHERE schemaname='retail' ORDER BY tablename,policyname"
                    )
                ).mappings()
            ]
            expected = {
                (table, policy)
                for table in RETAIL_TABLES
                for policy in ("reader_delegation", "trusted_ingest")
            }
            actual = {(row["tablename"], row["policyname"]) for row in policies}
            valid_roles = all(
                (row["roles"] == ["datapilot_rls_view"] and row["cmd"] == "SELECT")
                if row["policyname"] == "reader_delegation"
                else (row["roles"] == ["datapilot_ingest"] and row["cmd"] == "ALL")
                for row in policies
            )
            indexes = [
                dict(row)
                for row in connection.execute(
                    sa.text(
                        "SELECT tablename,indexname,indexdef FROM pg_indexes "
                        "WHERE schemaname='retail' "
                        "ORDER BY tablename,indexname"
                    )
                ).mappings()
            ]
            candidates = {
                row["indexname"] for row in indexes if row["indexname"].startswith("ix_perf22_")
            }
            if (
                actual != expected
                or not valid_roles
                or revision != checkpoint["migration"]
                or candidates not in (set(), set(INDEXES))
                or candidates
                and "before_indexes" not in checkpoint["completed_phases"]
            ):
                raise ValueError("physical policy, revision or candidate-index set changed")
            physical = {
                "revision": revision,
                "policies_sha256": sha(policies),
                "policy_set": [
                    {key: row[key] for key in ("tablename", "policyname", "roles", "cmd")}
                    for row in policies
                ],
                "indexes_sha256": sha(indexes),
                "index_names": [row["indexname"] for row in indexes],
                "candidate_indexes": sorted(candidates),
                "definition_history_note": (
                    "Adoption-time definition digests; no earlier definition digest existed. "
                    "Names, roles and revision match baseline."
                ),
            }
    finally:
        engine.dispose()
    original_sha = hashlib.sha256(original_bytes).hexdigest()
    archive = safe_path(OUTPUT / "archive" / f"22-benchmark-checkpoint-{original_sha[:16]}.json")
    if not archive.exists():
        write_json(archive, json.loads(original_bytes), exclusive=True)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != original_sha:
        raise ValueError("previous checkpoint archive differs")
    preserved = {}
    for name in ("before_indexes", "after_indexes"):
        preserved[name] = sorted(checkpoint.get(name, {}))
        for result in checkpoint.get(name, {}).values():
            result.setdefault("source_closure", previous)
    checkpoint.setdefault("source_adoptions", []).append(
        {
            "adopted_at": datetime.now(UTC).isoformat(),
            "reason": "Explicit observer-only SQLAlchemy expanded-bind rendering repair",
            "previous_sources": previous,
            "new_sources": current,
            "previous_checkpoint_sha256": original_sha,
            "archive": str(archive),
            "preserved_cases": preserved,
            "physical_state_verified": physical,
            "main_snapshot_unchanged": True,
            "manifest_sha256": prepared["manifest_sha256"],
        }
    )
    checkpoint["sources"] = current
    checkpoint["previous_failure_files"] = {
        failed.name: hashlib.sha256(failed.read_bytes()).hexdigest()
        for failed in OUTPUT.glob("22-benchmark-failure-*.json")
    }
    write_json(path, checkpoint)
    return {
        "status": "observer_source_adopted",
        "preserved_cases": preserved,
        "next_operation": "--run",
        "remeasured_cases": 0,
    }


def run(settings):
    phase("run_verify_prepared_evidence")
    if (OUTPUT / RESULT_NAME).exists():
        raise ValueError("saved run already exists; use --resume without new measurements")
    owned_database(settings)
    prepared = json.loads(safe_path(OUTPUT / PREPARED_NAME).read_bytes())
    marker = json.loads(safe_path(OUTPUT / MARKER_NAME).read_bytes())
    if (
        prepared.get("database") != DATABASE
        or prepared.get("version") != VERSION
        or prepared.get("ownership_sha256") != sha(marker)
    ):
        raise ValueError("prepared evidence does not match the owned database")
    bundle = safe_path(Path(prepared["bundle"]), DATA / "datasets" / "perf22")
    dataset, manifest = load_bundle(bundle)
    if hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest() != prepared.get(
        "manifest_sha256"
    ):
        raise ValueError("prepared bundle manifest changed")
    if manifest.seed != SEED or manifest.background_orders != BACKGROUND_ORDERS:
        raise ValueError("prepared dataset parameters differ")
    phase("run_main_snapshot_before")
    before = main_facts(settings)
    checkpoint_path = safe_path(OUTPUT / CHECKPOINT_NAME)
    checkpoint = (
        validate_checkpoint(json.loads(checkpoint_path.read_bytes()), prepared, before)
        if checkpoint_path.exists()
        else None
    )
    engines = {role: perf_engine(settings, role) for role in ("owner", "reader", "app")}
    try:
        with engines["owner"].connect() as connection:
            check_database(connection)
            existing = (
                connection.execute(
                    sa.text(
                        "SELECT indexname FROM pg_indexes WHERE schemaname='retail' "
                        "AND indexname LIKE 'ix_perf22_%'"
                    )
                )
                .scalars()
                .all()
            )
            if existing and (
                set(existing) != set(INDEXES)
                or checkpoint is None
                or "before_indexes" not in checkpoint.get("completed_phases", [])
            ):
                raise ValueError("candidate indexes lack a completed baseline checkpoint")
        phase("run_create_isolated_identities")
        store = IdentityStore(engines["app"])
        engines["reader"]._datapilot_delegation = store.delegate
        catalog, cases = contexts(store)
        events = build_events(dataset)
        record = checkpoint or {
            "version": VERSION,
            "method_version": METHOD_VERSION,
            "database": DATABASE,
            "created_at": datetime.now(UTC).isoformat(),
            "dataset": {
                "id": manifest.dataset_id,
                "seed": SEED,
                "background_orders": BACKGROUND_ORDERS,
                "row_counts": prepared["import"]["row_counts"],
                "manifest_sha256": prepared["manifest_sha256"],
            },
            "uncached_only": True,
            "hardware": hardware(),
            "sources": sources(),
            "migration": prepared["migration"],
            "dependencies": {
                name: version(name) for name in ("sqlalchemy", "psycopg", "alembic", "pydantic")
            },
            "method": {
                "pairs": PAIRS,
                "warmups_each": 1,
                "order": "AB/BA",
                "percentile": "nearest-rank",
                "small_sample": True,
                "transaction_budget_ms": 3000,
                "planner_forced": False,
            },
            "main_before": before,
            "completed_phases": [],
            "previous_failure_files": {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in OUTPUT.glob("22-benchmark-failure-*.json")
            },
        }

        def save_measurement(name, results):
            record[name] = results
            write_json(checkpoint_path, record)

        def checkpoint_complete(name):
            if name not in record["completed_phases"]:
                record["completed_phases"].append(name)
            write_json(checkpoint_path, record)

        if "before_indexes" not in record["completed_phases"]:
            phase("run_measure_before_indexes")
            record["before_indexes"] = measure(
                engines["reader"],
                catalog,
                cases,
                events,
                saved=record.get("before_indexes"),
                on_update=lambda result: save_measurement("before_indexes", result),
                phase_name="before_indexes",
            )
            checkpoint_complete("before_indexes")
        phase("run_create_candidate_indexes")
        if not existing:
            with engines["owner"].begin() as connection:
                check_database(connection)
                for index, table in INDEXES.items():
                    connection.execute(
                        sa.text(
                            f"CREATE INDEX {index} ON retail.{table} (org_id,succeeded_at) "
                            "WHERE status='succeeded'"
                        )
                    )
                    connection.execute(sa.text(f"ANALYZE retail.{table}"))
        record["candidate_indexes"] = INDEXES
        checkpoint_complete("candidate_indexes")
        if "after_indexes" not in record["completed_phases"]:
            phase("run_measure_after_indexes")
            record["after_indexes"] = measure(
                engines["reader"],
                catalog,
                cases,
                events,
                saved=record.get("after_indexes"),
                on_update=lambda result: save_measurement("after_indexes", result),
                phase_name="after_indexes",
            )
            checkpoint_complete("after_indexes")
        if "pressure" not in record["completed_phases"]:
            phase("run_pressure")
            record["pressure"] = pressure(engines["reader"], catalog, cases[2], events)
            checkpoint_complete("pressure")
        phase("run_main_snapshot_after")
        record["main_after"] = main_facts(settings)
        if record["main_after"] != before:
            raise ValueError("main facts or model ledger changed during measurement")
        record["incomplete_variants"] = sum(
            completion["incomplete"]
            for name in ("before_indexes", "after_indexes")
            for result in record[name].values()
            for completion in result["completion"].values()
        )
        record["complete_successful_matrix"] = record["incomplete_variants"] == 0 and all(
            not result["incomplete"] for result in record["pressure"]["runs"]
        )
        phase("run_save_evidence")
        write_json(OUTPUT / RESULT_NAME, record, exclusive=True)
        md = safe_path(OUTPUT / "22-benchmark.md")
        md.write_text(markdown(record), encoding="utf-8")
        proof = {
            "version": VERSION,
            "files": {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in (OUTPUT / RESULT_NAME, md)
            },
            "sources": sources(),
        }
        write_json(OUTPUT / "22-benchmark-proof.json", proof, exclusive=True)
        return {
            "status": "measurements_recorded",
            "database": DATABASE,
            "complete_successful_matrix": record["complete_successful_matrix"],
            "incomplete_variants": record["incomplete_variants"],
            "evidence": str(OUTPUT / RESULT_NAME),
        }
    finally:
        for engine in engines.values():
            engine.dispose()


def resume():
    phase("resume_verify_saved_files")
    proof = json.loads(safe_path(OUTPUT / "22-benchmark-proof.json").read_bytes())
    if proof.get("version") != VERSION or set(proof.get("files", {})) != {
        RESULT_NAME,
        "22-benchmark.md",
    }:
        raise ValueError("unexpected saved evidence version or file names")
    for name, expected in proof["files"].items():
        if hashlib.sha256(safe_path(OUTPUT / name).read_bytes()).hexdigest() != expected:
            raise ValueError("saved evidence integrity mismatch")
    if proof["sources"] != sources():
        raise ValueError("benchmark sources changed since measurement")
    record = json.loads((OUTPUT / RESULT_NAME).read_bytes())
    if record["version"] != VERSION or record["database"] != DATABASE:
        raise ValueError("saved benchmark identity mismatch")
    if record["main_before"] != record["main_after"]:
        raise ValueError("saved main database protection check failed")
    return {
        "status": "verified_saved_files_only",
        "database": DATABASE,
        "sha256": proof["files"][RESULT_NAME],
    }


def main():
    args = parser().parse_args()
    try:
        if args.resume:
            result = resume()  # No Settings, credentials, subprocesses or DB connections.
        else:
            phase("validate_project_settings")
            if ROOT.drive.lower() != "d:" or Path.cwd().resolve() != ROOT:
                raise ValueError("run from the D-drive DataPilot root")
            settings = Settings()
            if settings.data_dir.resolve() != DATA.resolve():
                raise ValueError("benchmark requires the exact project data directory")
            result = (
                adopt_checkpoint_source(settings)
                if args.adopt_checkpoint_source
                else prepare(settings)
                if args.prepare
                else run(settings)
            )
    except Exception as error:
        # Driver exceptions can include SQL and parameters; never print them.
        failure = {
            "status": "failed",
            **failure_metadata(error),
            "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "message": "隔离性能验证未完成；检查阶段诊断与已保存证据，禁止重置主库",
        }
        # Unique failure records preserve attempts without overwriting a success.
        try:
            filename = "22-benchmark-failure-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
            write_json(OUTPUT / f"{filename}.json", failure, exclusive=True)
        except (OSError, ValueError):
            pass
        print(json.dumps(failure, ensure_ascii=False))
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
