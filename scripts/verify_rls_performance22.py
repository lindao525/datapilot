"""Trial the fixed RLS candidate only in the owned datapilot_perf22 database.

No DSN, SQL, database override, service call or model call is accepted. The trial
uses one rollback-only DDL transaction, so connection loss also restores policies.
It does not update Alembic's version. The candidate was not adopted after measured
regressions. --resume verifies saved evidence using exact historical source bytes
without connecting to any service. --run is an explicit isolated experiment.
"""

import argparse
import hashlib
import importlib.util
import json
import re
import secrets
from contextlib import contextmanager
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from time import perf_counter

import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.datasets.bundle import canonical_json, load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.database import verify_reader_scope
from datapilot.identity.passwords import token_hash
from datapilot.identity.store import IdentityStore
from datapilot.persistence.schema_identity import delegations
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import compile_query
from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

try:
    from scripts import benchmark_stage22 as bench
except ImportError:
    import benchmark_stage22 as bench

ROOT = Path(__file__).resolve().parents[1]
METHOD = "stage22-rls-scope-sets-v1"
RESULT = bench.OUTPUT / "22-rls-candidate.json"
CHECKPOINT = bench.OUTPUT / "22-rls-candidate-checkpoint.json"
MIGRATION = ROOT / "migrations" / "experiments" / "0017_rls_scope_sets.py"
SOURCE_ARCHIVE = bench.OUTPUT / "22-source-archive"
SOURCE_ALIASES = {
    "migrations/versions/0017_rls_scope_sets.py": "migrations/experiments/0017_rls_scope_sets.py",
    "migrations/versions/0018_cache_policy_epoch.py": (
        "migrations/experiments/0018_cache_policy_epoch.py"
    ),
}


def load_migration():
    spec = importlib.util.spec_from_file_location("datapilot_rls_scope_sets22", MIGRATION)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def source_signature():
    paths = (
        Path(__file__),
        MIGRATION,
        ROOT / "scripts" / "benchmark_stage22.py",
        ROOT / "migrations" / "versions" / "0013_retail_row_security.py",
        ROOT / "src" / "datapilot" / "identity" / "database.py",
        ROOT / "src" / "datapilot" / "datasets" / "reference.py",
    )
    return {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths
    }


def verify_saved_sources(record):
    """Resolve historical names without treating changed code as measured code.

    An archive entry is accepted only when both its recorded digest and actual
    bytes match the measurement. Paths must remain in the fixed source archive.
    No historical source file is imported or executed.
    """
    sources = record.get("method_sources")
    if not isinstance(sources, dict) or not sources:
        raise ValueError("saved candidate has no measured source signatures")
    archive_root = bench.safe_path(SOURCE_ARCHIVE)
    manifest_path = bench.safe_path(archive_root / "sources.json", parent=archive_root)
    manifest = json.loads(manifest_path.read_bytes()) if manifest_path.exists() else {}
    allowed = {name.replace("\\", "/") for name in source_signature()} | set(SOURCE_ALIASES)
    resolved = {}
    for original, expected in sources.items():
        if (
            not isinstance(original, str)
            or not isinstance(expected, str)
            or not re.fullmatch(r"[0-9a-f]{64}", expected)
        ):
            raise ValueError("invalid measured source signature")
        name = original.replace("\\", "/")
        if name not in allowed and name not in manifest:
            raise ValueError("unrecognized historical source alias")
        relative = Path(SOURCE_ALIASES.get(name, name))
        current = ROOT / relative
        if relative.is_absolute() or not current.resolve().is_relative_to(ROOT.resolve()):
            raise ValueError("source alias escapes project")
        if current.is_file() and hashlib.sha256(current.read_bytes()).hexdigest() == expected:
            resolved[name] = {"source": "current_or_moved", "sha256": expected}
            continue
        archived = manifest.get(name)
        if not isinstance(archived, dict) or archived.get("sha256") != expected:
            raise ValueError("measured source changed without matching archived bytes")
        path = bench.safe_path(Path(archived["path"]), parent=archive_root)
        if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
            raise ValueError("archived measured source digest mismatch")
        resolved[name] = {"source": "verified_historical_archive", "sha256": expected}
    return resolved


def resume():
    """Files only: preserve original measured JSON and its interpretation."""
    record = json.loads(bench.safe_path(RESULT).read_bytes())
    if record.get("method") != METHOD or record.get("database") != bench.DATABASE:
        raise ValueError("saved evidence does not identify this isolated candidate")
    sources = verify_saved_sources(record)
    return {
        "status": "verified_saved_evidence",
        "measured_status": record.get("status"),
        "adoption": "not_adopted_performance_regression",
        "sampled_equivalence": record.get("sampled_equivalence"),
        "restoration": record.get("restoration", {}).get("security_state_exact"),
        "verified_source_count": len(sources),
        "archived_source_count": sum(
            item["source"] == "verified_historical_archive" for item in sources.values()
        ),
        "evidence": str(RESULT),
    }


def selected_scope(row, scope, *, category=False):
    """Independent reference decision; values in repeated filters intersect."""
    dimensions = (
        {"category": "category_snapshot"}
        if category
        else {"region": "region_id", "channel": "channel_id"}
    )
    return row.org_id == scope.org_id and all(
        getattr(row, dimensions[item.dimension]) in item.values
        for item in scope.mandatory_filters
        if item.dimension in dimensions
    )


def reference_visible(dataset, scope):
    orders = {
        (row.org_id, row.id) for row in dataset.tables["orders"] if selected_scope(row, scope)
    }
    items = {
        (row.org_id, row.id, row.order_id)
        for row in dataset.tables["order_items"]
        if selected_scope(row, scope, category=True) and (row.org_id, row.order_id) in orders
    }
    result = {}
    item_index = dataset.index("order_items")
    for table in load_migration().TABLES:
        result[table] = {
            (row.org_id, row.id)
            for row in dataset.tables[table]
            if (
                (row.org_id, row.id, row.order_id) in items
                if table == "order_items"
                else (row.org_id, row.order_id) in orders
                if table == "payments"
                else (
                    row.org_id,
                    row.order_item_id,
                    item_index[(row.org_id, row.order_item_id)].order_id
                    if table == "payment_allocations"
                    else row.order_id,
                )
                in items
            )
        }
    return result


def sampled_keys(dataset):
    """All reference rows plus fixed, spread background keys, shared by both policies."""
    result = {}
    for table in load_migration().TABLES:
        rows = dataset.tables[table]
        reference = {(row.org_id, row.id) for row in rows if row.org_id == "org_reference"}
        background = sorted((row.org_id, row.id) for row in rows if row.org_id == "org_background")
        # Sixteen deterministic keys spread across the complete source, not LIMIT
        # over an RLS scan (the old policy can exhaust the budget before LIMIT).
        selected = (
            {background[index * (len(background) - 1) // 15] for index in range(16)}
            if background
            else set()
        )
        result[table] = reference | selected
    return result


def facts(connection):
    bench.check_database(connection)
    result = {}
    for name, table in RETAIL_TABLES.items():
        digest, count = hashlib.sha256(), 0
        query = sa.select(sa.func.row_to_json(table.table_valued())).order_by(
            *table.primary_key.columns
        )
        for row in connection.execute(query):
            digest.update(canonical_json(row[0]))
            count += 1
        result[name] = {"rows": count, "sha256": digest.hexdigest()}
    result["source"] = [
        dict(row)
        for row in connection.execute(
            sa.text(
                "SELECT dataset_id,manifest_sha256,row_counts,imported_at::text "
                "FROM platform.import_batches ORDER BY dataset_id"
            )
        ).mappings()
    ]
    result["epoch"] = connection.scalar(sa.text("SELECT version FROM platform.data_epoch"))
    return result


def security_state(connection):
    """Full ACL/policy/function/view state is hashed; SQL and ACL text stay in memory."""
    result = {}
    for name, query in {
        "policies": "SELECT n.nspname,c.relname,p.polname,p.polcmd,p.polpermissive,"
        "p.polroles::text,pg_get_expr(p.polqual,p.polrelid),"
        "pg_get_expr(p.polwithcheck,p.polrelid) FROM pg_policy p "
        "JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='retail' ORDER BY c.relname,p.polname",
        "relations": "SELECT c.relname,c.relowner::regrole::text,c.relacl::text,"
        "c.relrowsecurity,c.relforcerowsecurity,c.reloptions::text "
        "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='retail' AND c.relname NOT LIKE '_rls22_%' ORDER BY c.relname",
        "schemas": "SELECT nspname,nspacl::text FROM pg_namespace "
        "WHERE nspname IN ('retail','platform') ORDER BY nspname",
        "functions": "SELECT p.proname,pg_get_functiondef(p.oid),p.proacl::text "
        "FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
        "WHERE n.nspname='platform' AND p.proname IN "
        "('reader_scope','reader_dimension_allowed','resolve_identity_delegation') "
        "ORDER BY p.proname",
        "revision": "SELECT version_num FROM platform.alembic_version",
    }.items():
        rows = [list(row) for row in connection.execute(sa.text(query))]
        result[name] = bench.sha(rows)
    return result


def diagnostic_views(connection):
    """Match real reader session_user + viewowner current_user without table grants.

    Views, schema grant and view SELECT grants live only in the rollback trial.
    They expose just the fixed composite primary key, through unchanged base RLS.
    """
    connection.exec_driver_sql("GRANT CREATE ON SCHEMA retail TO datapilot_rls_view")
    for table in load_migration().TABLES:
        connection.exec_driver_sql(
            f"CREATE VIEW retail._rls22_{table} WITH (security_barrier=true,"
            f"security_invoker=false) AS SELECT org_id,id FROM retail.{table}"
        )
        connection.exec_driver_sql(f"ALTER VIEW retail._rls22_{table} OWNER TO datapilot_rls_view")
        connection.exec_driver_sql(f"GRANT SELECT ON retail._rls22_{table} TO datapilot_reader")


@contextmanager
def identity(connection, role):
    if role not in {"datapilot_reader", "datapilot_owner"}:
        raise ValueError("fixed local test identity required")
    connection.exec_driver_sql(f"SET LOCAL SESSION AUTHORIZATION {role}")
    try:
        actual = connection.execute(sa.text("SELECT current_user,session_user")).one()
        if tuple(actual) != (role, role):
            raise AssertionError("candidate test identity differs from session identity")
        yield
    except BaseException:
        # The caller's savepoint rollback restores LOCAL authorization even when
        # PostgreSQL has aborted the statement; issuing RESET here would mask
        # the original timeout with an InFailedSqlTransaction exception.
        raise
    else:
        connection.exec_driver_sql("SET LOCAL SESSION AUTHORIZATION DEFAULT")


def query(
    connection,
    scope,
    token,
    statement,
    parameters=None,
    *,
    role="datapilot_reader",
    explain=False,
    analyze=False,
):
    """A DDL trial cannot be READ ONLY; SQL is fixed and reader still has read-only ACLs.

    Every statement runs inside a savepoint to recover from statement_timeout.
    The complete binding, query and final authorization check share a 3s budget.
    """
    started = perf_counter()
    with connection.begin_nested():
        with identity(connection, role):

            def remaining():
                budget = 3000 - int((perf_counter() - started) * 1000)
                if budget <= 0:
                    raise TimeoutError("candidate transaction exhausted three-second budget")
                connection.exec_driver_sql(f"SET LOCAL statement_timeout={budget}")

            remaining()
            connection.execute(
                sa.text("SELECT set_config('datapilot.identity_delegation',:token,true)"),
                {"token": token or ""},
            )
            if scope is not None:
                verify_reader_scope(connection, scope)
            remaining()
            if explain:
                compiled = statement.params(**(parameters or {})).compile(
                    dialect=connection.dialect, compile_kwargs={"render_postcompile": True}
                )
                prefix = (
                    "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "
                    if analyze
                    else "EXPLAIN (FORMAT JSON) "
                )
                raw = connection.exec_driver_sql(
                    prefix + str(compiled), compiled.params
                ).scalar_one()
                summary = plan_shape(raw)
                result = {"plan": bench.sanitize_plan(raw), "shape": summary}
            else:
                result = [
                    dict(row) for row in connection.execute(statement, parameters or {}).mappings()
                ]
            remaining()
            if scope is not None:
                verify_reader_scope(connection, scope)
            remaining()
        connection.exec_driver_sql("SET LOCAL statement_timeout=0")
    elapsed = (perf_counter() - started) * 1000
    if elapsed > 3000:
        raise TimeoutError("candidate transaction exhausted three-second budget")
    return result, elapsed


def plan_shape(raw):
    """Inspect raw EXPLAIN in memory; persist counts, never filter/SQL/token strings."""
    result = {"nodes": 0, "correlated_subplans": 0, "hashed_subplans": 0, "hash_nodes": 0}
    hashed_names = set()

    def find_hashed(node):
        if isinstance(node, list):
            for item in node:
                find_hashed(item)
        elif isinstance(node, dict):
            for value in node.values():
                if isinstance(value, str):
                    hashed_names.update(
                        name.casefold()
                        for name in re.findall(
                            r"hashed\s+(SubPlan\s+\d+)", value, flags=re.IGNORECASE
                        )
                    )
                elif isinstance(value, (dict, list)):
                    find_hashed(value)

    find_hashed(raw)
    result["hashed_subplans"] = len(hashed_names)

    def visit(node):
        if isinstance(node, list):
            for item in node:
                visit(item)
        elif isinstance(node, dict):
            if "Node Type" in node:
                result["nodes"] += 1
                result["hash_nodes"] += int("Hash" in node["Node Type"])
                result["correlated_subplans"] += int(
                    node.get("Parent Relationship") == "SubPlan"
                    and str(node.get("Subplan Name", "")).casefold() not in hashed_names
                )
            for value in node.values():
                if isinstance(value, (dict, list)):
                    visit(value)

    visit(raw)
    return result


def make_contexts(store):
    catalog = load_catalog()
    result = []
    for org in ("org_reference", "org_background"):
        for name, filters in (
            ("full", ()),
            ("east", (DimensionFilter(dimension="region", values=("east",)),)),
            (
                "east_online",
                (
                    DimensionFilter(dimension="region", values=("east",)),
                    DimensionFilter(dimension="channel", values=("online",)),
                ),
            ),
            (
                "east_online_category",
                (
                    DimensionFilter(dimension="region", values=("east",)),
                    DimensionFilter(dimension="channel", values=("online",)),
                    DimensionFilter(dimension="category", values=("数码",)),
                ),
            ),
        ):
            username = "rls22-" + secrets.token_hex(10)
            scope = TrustedScope(
                principal_id=username,
                label="第22课隔离RLS验证",
                org_id=org,
                metric_ids=frozenset(item.id for item in catalog.metrics),
                dimension_ids=frozenset(item.id for item in catalog.dimensions),
                mandatory_filters=filters,
            )
            store.create_organization(org, "隔离验证模拟企业")
            store.create_user(username, secrets.token_urlsafe(32))
            store.grant(username, scope, "analyst")
            result.append((org + ":" + name, scope, store.delegate(scope)))
    return result


def visible_rows(connection, dataset, contexts, keys):
    result = {}
    for name, scope, token in contexts:
        expected = reference_visible(dataset, scope)
        tables = {}
        for table_name in load_migration().TABLES:
            bench.phase(f"rls_candidate:visible:{name}:{table_name}")
            table = sa.table(
                "_rls22_" + table_name, sa.column("org_id"), sa.column("id"), schema="retail"
            )
            selected = sorted(keys[table_name])
            statement = (
                sa.select(table.c.org_id, table.c.id)
                .where(sa.tuple_(table.c.org_id, table.c.id).in_(selected))
                .order_by(table.c.org_id, table.c.id)
            )
            actual, elapsed = query(connection, scope, token, statement)
            actual_set = {(row["org_id"], row["id"]) for row in actual}
            wanted = expected[table_name] & keys[table_name]
            if name.endswith(":full") and not wanted:
                raise AssertionError("full-scope positive visibility control has no fixture rows")
            if actual_set - wanted or wanted - actual_set:
                raise AssertionError("RLS sampled visible set differs from independent reference")
            tables[table_name] = {
                "rows": len(actual_set),
                "sha256": bench.sha(sorted(actual_set)),
                "sample_keys": len(selected),
                "elapsed_ms": elapsed,
            }
        result[name] = tables
    return result


def bounded_measurements(connection, dataset, context, keys):
    """Three matched workloads; no timing is inferred for censored requests."""
    name, scope, token = context
    table = sa.table("_rls22_refunds", sa.column("org_id"), sa.column("id"), schema="retail")
    statement = (
        sa.select(table.c.org_id, table.c.id)
        .where(sa.tuple_(table.c.org_id, table.c.id).in_(sorted(keys["refunds"])))
        .order_by(table.c.org_id, table.c.id)
    )
    expected = reference_visible(dataset, scope)["refunds"] & keys["refunds"]
    attempts, durations = [], []
    for iteration in range(3):
        bench.phase(f"rls_candidate:bounded:{name}:{iteration + 1}")
        observation, rows = observed(partial(query, connection, scope, token, statement))
        attempts.append({"sample": iteration + 1, **observation})
        if rows is None:
            break
        actual = {(row["org_id"], row["id"]) for row in rows}
        if actual != expected:
            raise AssertionError("bounded measurement differs from independent reference")
        durations.append(observation["elapsed_ms"])
    return {
        "requested_samples": 3,
        "attempts": attempts,
        "statistics": bench.distribution(durations),
        "reference_sha256": bench.sha(sorted(expected)),
        "order": "three_before_then_three_after_matched_workload_not_randomized",
    }


def observed(operation):
    return bench.observed_call(operation)


def metric_cases(connection, contexts, events, *, actual):
    catalog, results = load_catalog(), {}
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["refund_amount"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "group_by": [],
        }
    )
    selected = (
        contexts if actual else [item for item in contexts if item[0] == "org_background:full"]
    )
    for name, scope, token in selected:
        bench.phase(f"rls_candidate:metric:{name}")
        plan = plan_query(request, scope, catalog)
        statement, parameters = compile_query(
            plan, scope, catalog, plan.request.period, grouped=False, max_groups=50
        )
        expected = bench.expected_rows(events, plan, scope, False)
        operation = partial(query, connection, scope, token, statement, parameters)
        observation, rows = observed(operation)
        if rows is not None and rows != expected:
            raise AssertionError("full-size metric differs from independent Python reference")
        result = {
            "observation": observation,
            "reference_sha256": bench.sha(expected),
            "reference_match": rows == expected if rows is not None else None,
        }
        # Capture a real plan only after an actual query succeeded. A timeout is
        # right-censored and is never used as a duration/speedup observation.
        if name == "org_background:full":
            analyzed = observation["status"] == "succeeded"
            plan_observation, explained = observed(
                partial(operation, explain=True, analyze=analyzed)
            )
            result["explain"] = {
                "mode": "analyze" if analyzed else "estimated_only",
                "observation": plan_observation,
                "result": explained,
            }
        results[name] = result
    return results


def negative_checks(connection, store, context):
    _, scope, _ = context
    expired, revoked = store.delegate(scope), store.delegate(scope)
    store.revoke_delegation(revoked)
    # Change only credentials owned by this run, not retail source facts. Move
    # both timestamps so expires_at>created_at and the five-minute check holds.
    connection.execute(
        sa.update(delegations)
        .where(delegations.c.token_sha256 == token_hash(expired))
        .values(
            created_at=sa.func.clock_timestamp() - sa.text("interval '2 minutes'"),
            expires_at=sa.func.clock_timestamp() - sa.text("interval '1 minute'"),
        )
    )
    result = {}
    statement = sa.text(
        "SELECT org_id,id FROM retail._rls22_refunds WHERE org_id='org_reference' "
        "AND id='ref-a-refund-1'"
    )
    for name, token in (
        ("missing", ""),
        ("invalid", "x" * 64),
        ("expired", expired),
        ("revoked", revoked),
    ):
        rows, _ = query(connection, None, token, statement)
        if rows:
            raise AssertionError("invalid capability revealed retail rows")
        try:
            query(connection, scope, token, sa.text("SELECT 1 AS value"))
        except SemanticError as error:
            if error.code != "database_scope_rejected":
                raise
        else:
            raise AssertionError("fresh authorization check accepted invalid capability")
        result[name] = "zero_rows_and_fresh_verification_rejected"
    # Materialize a valid query, expire its private delegation, then require the
    # actual end-of-query resolver to reject it in a fresh statement. This does
    # not claim stable functions resolve at the same wall-clock instant per row.
    token = store.delegate(scope)
    query(connection, scope, token, sa.text("SELECT 1 AS value"))
    connection.execute(
        sa.update(delegations)
        .where(delegations.c.token_sha256 == token_hash(token))
        .values(
            created_at=sa.func.clock_timestamp() - sa.text("interval '2 minutes'"),
            expires_at=sa.func.clock_timestamp() - sa.text("interval '1 minute'"),
        )
    )
    try:
        query(connection, scope, token, sa.text("SELECT 1 AS value"))
    except SemanticError as error:
        if error.code != "database_scope_rejected":
            raise
        result["post_query_expiry"] = "fresh_verification_rejected"
    else:
        raise AssertionError("post-query expired capability remained usable")
    with connection.begin_nested(), identity(connection, "datapilot_owner"):
        connection.execute(sa.text("SELECT set_config('datapilot.identity_delegation','',true)"))
        count = connection.scalar(sa.text("SELECT count(*) FROM retail.metric_events"))
        if not count:
            raise AssertionError("trusted maintenance view path lost its existing access")
        result["maintenance_owner_view"] = "existing_access_retained"
    return result


def bundle_fingerprint(bundle):
    return {
        str(path.relative_to(bundle)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(bundle.iterdir())
        if path.is_file()
    }


def compare_visible(before, after):
    return {
        name: {
            table: {k: v for k, v in info.items() if k != "elapsed_ms"}
            for table, info in tables.items()
        }
        for name, tables in before.items()
    } == {
        name: {
            table: {k: v for k, v in info.items() if k != "elapsed_ms"}
            for table, info in tables.items()
        }
        for name, tables in after.items()
    }


def run(settings):
    # owned_database performs read-only marker checks unless explicitly asked to
    # create. This helper never invokes prepare/main_facts or touches main DB.
    marker = bench.owned_database(settings)
    prepared = json.loads(bench.safe_path(bench.OUTPUT / bench.PREPARED_NAME).read_bytes())
    if prepared["ownership_sha256"] != bench.sha(marker):
        raise ValueError("prepared source does not match owned database")
    bundle = bench.safe_path(Path(prepared["bundle"]))
    dataset, _ = load_bundle(bundle)
    files_before = bundle_fingerprint(bundle)
    engines = {role: bench.perf_engine(settings, role) for role in ("admin", "app")}
    record = {
        "method": METHOD,
        "method_sources": source_signature(),
        "database": bench.DATABASE,
        "started_at": datetime.now(UTC).isoformat(),
        "ownership_sha256": bench.sha(marker),
        "status": "running",
        "trial": "rollback_only_ddl_transaction_with_actual_session_authorization",
        "reader_base_table_acl_changes": False,
        "alembic_version_changes": False,
        "temporary_diagnostic_view_grants": "transaction_local_and_rolled_back",
        "stable_scope_limitation": (
            "resolver clock checks occur at distinct instants; final scope is reverified"
        ),
    }
    store = IdentityStore(engines["app"])
    try:
        contexts = make_contexts(store)
        keys, events = sampled_keys(dataset), build_events(dataset)
        with engines["admin"].connect() as connection:
            bench.check_database(connection)
            connection.rollback()
            with connection.begin():
                state_before, facts_before = security_state(connection), facts(connection)
                revision = connection.scalar(
                    sa.text("SELECT version_num FROM platform.alembic_version")
                )
                if revision != "0016_query_cache_source":
                    raise ValueError("candidate trial requires unchanged 0016 baseline revision")
            record["baseline_security"] = state_before
            record["baseline_facts"] = facts_before
            record["bundle_before_sha256"] = bench.sha(files_before)
            bench.write_json(CHECKPOINT, record)  # Intent precedes every diagnostic DDL.
            transaction = connection.begin()
            try:
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                connection.exec_driver_sql("SET LOCAL idle_in_transaction_session_timeout='60s'")
                load_migration().assert_not_null(connection)
                diagnostic_views(connection)
                record["before_visible"] = visible_rows(connection, dataset, contexts, keys)
                bounded_context = next(
                    item for item in contexts if item[0] == "org_background:full"
                )
                record["before_bounded"] = bounded_measurements(
                    connection, dataset, bounded_context, keys
                )
                record["before_metrics"] = metric_cases(connection, contexts, events, actual=False)
                bench.write_json(CHECKPOINT, record)
                load_migration().alter_policies(connection)
                record["after_visible"] = visible_rows(connection, dataset, contexts, keys)
                if not compare_visible(record["before_visible"], record["after_visible"]):
                    raise AssertionError("candidate changed sampled visible rows")
                record["sampled_equivalence"] = True
                record["after_bounded"] = bounded_measurements(
                    connection, dataset, bounded_context, keys
                )
                record["after_metrics"] = metric_cases(connection, contexts, events, actual=True)
                record["authorization"] = negative_checks(connection, store, contexts[0])
                during = security_state(connection)
                if any(
                    during[key] != state_before[key]
                    for key in ("relations", "functions", "revision")
                ):
                    raise AssertionError(
                        "candidate changed ACL, owner, functions or schema revision"
                    )
                if facts(connection) != facts_before:
                    raise AssertionError("candidate changed retail facts or source metadata")
                record["candidate_policy_sha256"] = during["policies"]
                record["status"] = (
                    "passed"
                    if all(
                        value["reference_match"] is True
                        for value in record["after_metrics"].values()
                    )
                    else "resource_refused_not_approved"
                )
            finally:
                transaction.rollback()  # Also restores all DDL on unexpected exceptions.
                with connection.begin():
                    state_after, facts_after = security_state(connection), facts(connection)
                record["restoration"] = {
                    "security_state_exact": state_after == state_before,
                    "source_facts_exact": facts_after == facts_before,
                    "before": state_before,
                    "after": state_after,
                }
                if state_after != state_before or facts_after != facts_before:
                    raise AssertionError("rollback restoration proof failed")
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = bench.failure_metadata(error)
        raise
    finally:
        record["bundle_files_unchanged"] = bundle_fingerprint(bundle) == files_before
        record["finished_at"] = datetime.now(UTC).isoformat()
        bench.write_json(RESULT, record)
        bench.write_json(CHECKPOINT, record)
        write_markdown(record)
        for engine in engines.values():
            engine.dispose()
    return record


def write_markdown(record):
    text = (
        "# 第22课 RLS 候选验证\n\n"
        f"- 方法：`{METHOD}`\n- 隔离数据库：`{bench.DATABASE}`\n"
        f"- 结果：`{record['status']}`\n"
        f"- 样本可见集合等价：`{record.get('sampled_equivalence')}`\n"
        "- 策略/ACL/函数/版本恢复："
        f"`{record.get('restoration', {}).get('security_state_exact')}`\n"
        f"- 源事实恢复：`{record.get('restoration', {}).get('source_facts_exact')}`\n"
        f"- 源文件不变：`{record.get('bundle_files_unchanged')}`\n\n"
        "试验使用单个最终回滚的 DDL 事务，实际切换 session_user 至 reader/viewowner；"
        "诊断视图及其 SELECT 和 schema CREATE 授权仅存在于回滚事务，"
        "不修改原表权限、不更新迁移版本、不访问主库、不调用模型。"
        "正式只读 REPEATABLE READ 网关应在正常迁移后单独测量。\n\n"
        "每次调用共享 3 秒预算；资源拒绝属于右删失数据，不能作为执行时长计算加速比。"
        "计划仅保存允许的节点、循环、缓冲区与时间字段，不保存 SQL、过滤表达式或凭据。"
        "STABLE reader_scope 内的 VOLATILE resolver 检查发生在不同时间点，"
        "不声称逐行跨时点结果严格一致，查询结束仍核验授权。\n"
        "\n本候选未被采纳：安全正确性通过不等于性能改善。已保存的原始试验中，"
        "同一全量退款查询由172.2ms增加至1465.2ms（约8.5倍慢），"
        "有界样本中位数由35.1ms增加至418.8ms（约11.9倍慢）。"
        "正式 reader 的整月净销售额仍触发3秒预算，因此实验迁移已移出注册版本目录，"
        "主库未应用这些实验。不由上述诊断推断主库性能。\n"
    )
    bench.safe_path(RESULT.with_suffix(".md")).write_text(text, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--run", action="store_true")
    modes.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    try:
        if args.resume:
            print(json.dumps(resume(), ensure_ascii=False))
            return 0
        result = run(Settings())
        print(json.dumps({"status": result["status"], "evidence": str(RESULT)}, ensure_ascii=False))
        return 0 if result["status"] == "passed" else 1
    except Exception as error:
        print(json.dumps({"status": "failed", **bench.failure_metadata(error)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
