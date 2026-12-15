"""Fixed, rollback-only RLS experiment in the owned datapilot_perf22 database.

No user SQL/DSN/model call or production database is accepted. Identity issuers
commit independently before the administrative DDL transaction. Reader queries
use real session authorization and the original three-second total budget.
"""

import argparse
import hashlib
import json
import os
import secrets
import tempfile
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from time import perf_counter

import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.datasets.bundle import canonical_json, load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.database import bind_reader_scope, verify_reader_scope
from datapilot.identity.store import IdentityStore
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.execute import compile_query
from datapilot.semantic.models import DimensionFilter, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

try:
    from scripts import benchmark_stage22 as bench
    from scripts import verify_rls_performance22 as rls
except ImportError:
    import benchmark_stage22 as bench
    import verify_rls_performance22 as rls

ROOT = Path(__file__).resolve().parents[1]
RESULT = bench.OUTPUT / "24-query-performance.json"
METHOD = "stage24-dimension-intersection-initplan-v1"
FUNCTION_SQL = """
CREATE FUNCTION platform.reader_dimension_values(scope jsonb, dimension text)
RETURNS jsonb LANGUAGE plpgsql IMMUTABLE SECURITY INVOKER SET search_path=pg_catalog
AS $$
DECLARE
  item jsonb;
  allowed jsonb := NULL;
BEGIN
  -- SQL NULL means a valid scope has no constraint on this dimension.
  -- JSON [] means deny, including missing/malformed scope and empty intersection.
  IF scope IS NULL OR jsonb_typeof(scope) <> 'object'
     OR jsonb_typeof(scope->'org_id') IS DISTINCT FROM 'string'
     OR scope->>'org_id' = ''
     OR jsonb_typeof(scope->'mandatory_filters') IS DISTINCT FROM 'array'
     OR dimension IS NULL OR dimension NOT IN ('region','channel','category') THEN
    RETURN '[]'::jsonb;
  END IF;
  FOR item IN SELECT jsonb_array_elements(scope->'mandatory_filters') LOOP
    IF jsonb_typeof(item) <> 'object'
       OR jsonb_typeof(item->'dimension') IS DISTINCT FROM 'string'
       OR item->>'dimension' NOT IN ('region','channel','category')
       OR jsonb_typeof(item->'values') IS DISTINCT FROM 'array' THEN
      RETURN '[]'::jsonb;
    END IF;
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(item->'values') AS v(value)
               WHERE jsonb_typeof(value) <> 'string') THEN
      RETURN '[]'::jsonb;
    END IF;
    IF item->>'dimension' = dimension THEN
      IF allowed IS NULL THEN
        allowed := item->'values';
      ELSE
        SELECT coalesce(jsonb_agg(value ORDER BY value), '[]'::jsonb) INTO allowed
        FROM (SELECT DISTINCT value FROM jsonb_array_elements(allowed) AS v(value)
              WHERE item->'values' ? (value #>> '{}')) AS intersection_values;
      END IF;
    END IF;
  END LOOP;
  RETURN allowed;
END $$
"""


def write_record(path, record):
    """Keep each completed case recoverable; temporary bytes also stay on D:."""
    path = bench.safe_path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix="24-", suffix=".tmp",
                                         delete=False) as output:
            temporary = Path(output.name)
            output.write(canonical_json(record))
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def allowed(dimension, column):
    """Only built-in operators depend on the fact row; resolver runs in InitPlans."""
    values = f"(SELECT platform.reader_dimension_values(platform.reader_scope(),'{dimension}'))"
    return f"({values} IS NULL OR {values} ? {column})"


def candidate_policies():
    org = "org_id=(SELECT platform.reader_scope()->>'org_id')"
    return {
        "channels": org + " AND " + allowed("channel", "id"),
        "regions": org + " AND " + allowed("region", "id"),
        "orders": org + " AND " + allowed("region", "region_id")
        + " AND " + allowed("channel", "channel_id"),
        "order_items": org + " AND " + allowed("category", "category_snapshot")
        + " AND EXISTS (SELECT 1 FROM retail.orders o"
        " WHERE o.org_id=order_items.org_id AND o.id=order_items.order_id)",
    }


def apply_candidate(connection):
    connection.exec_driver_sql(FUNCTION_SQL)
    connection.exec_driver_sql(
        "REVOKE ALL ON FUNCTION platform.reader_dimension_values(jsonb,text) FROM PUBLIC"
    )
    connection.exec_driver_sql(
        "GRANT EXECUTE ON FUNCTION platform.reader_dimension_values(jsonb,text) "
        "TO datapilot_reader, datapilot_rls_view"
    )
    for table, expression in candidate_policies().items():
        connection.exec_driver_sql(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ("
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            f"{expression}))"
        )


def sources():
    paths = (
        Path(__file__), ROOT / "scripts/verify_rls_performance22.py",
        ROOT / "scripts/benchmark_stage22.py", ROOT / "src/datapilot/semantic/execute.py",
        ROOT / "migrations/versions/0013_retail_row_security.py",
    )
    return {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def contexts(store):
    result = rls.make_contexts(store)
    catalog = load_catalog()
    for name, filters in (
        ("category", (DimensionFilter(dimension="category", values=("数码",)),)),
        ("intersection", (
            DimensionFilter(dimension="region", values=("east", "west")),
            DimensionFilter(dimension="region", values=("east",)),
        )),
        ("empty_intersection", (
            DimensionFilter(dimension="region", values=("east",)),
            DimensionFilter(dimension="region", values=("west",)),
        )),
    ):
        username = "perf24-" + secrets.token_hex(10)
        scope = TrustedScope(
            principal_id=username, label="第24课RLS交集验证", org_id="org_reference",
            metric_ids=frozenset(m.id for m in catalog.metrics),
            dimension_ids=frozenset(d.id for d in catalog.dimensions),
            mandatory_filters=filters,
        )
        store.create_user(username, secrets.token_urlsafe(32))
        store.grant(username, scope, "analyst")
        result.append(("org_reference:" + name, scope, store.delegate(scope)))
    return result


def measure(connection, cases, tokens, events, label, *, explain=False):
    results = {}
    for name, plan, scope, grouped in cases:
        if name not in {"refund_total", "paid_count", "net_channel_control", "east_refund",
                        "refund_channel_zero_groups"}:
            continue
        statement, parameters = compile_query(
            plan, scope, load_catalog(), plan.request.period, grouped=grouped, max_groups=50
        )
        expected = bench.expected_rows(events, plan, scope, grouped)
        operation = partial(query, connection, scope, tokens[scope.principal_id],
                            statement, parameters, explain=explain, analyze=explain)
        observation, rows = bench.observed_call(operation)
        if rows is not None:
            if explain:
                observation["explain"] = rows
            else:
                observation["reference_match"] = rows == expected
                observation["result_sha256"] = bench.sha(rows)
                observation["row_count"] = len(rows)
                if rows != expected:
                    raise AssertionError("metric differs from independent event reference")
        results[name] = observation
        print(json.dumps({"phase": label, "case": name,
                          **{k: v for k, v in observation.items() if k != "explain"}}), flush=True)
    return results


def query(connection, scope, token, statement, parameters, *, explain=False, analyze=False,
          budget_ms=3000):
    """Use expanded-state SQLAlchemy 2.1 binds without changing old evidence code."""
    if not 0 < budget_ms <= 3000:
        raise ValueError("acceptance query budget must remain within three seconds")
    started = perf_counter()
    with connection.begin_nested():
        with rls.identity(connection, "datapilot_reader"):
            def remaining():
                budget = budget_ms - int((perf_counter() - started) * 1000)
                if budget < 1:
                    raise TimeoutError("candidate transaction exhausted three-second budget")
                connection.exec_driver_sql(f"SET LOCAL statement_timeout={budget}")

            remaining()
            connection.execute(sa.text(
                "SELECT set_config('datapilot.identity_delegation',:token,true)"
            ), {"token": token})
            verify_reader_scope(connection, scope)
            remaining()
            if explain:
                compiled = bench.compile_explain(statement, parameters, connection.dialect)
                prefix = (
                    "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "
                    if analyze else "EXPLAIN (FORMAT JSON) "
                )
                raw = connection.exec_driver_sql(prefix + compiled.statement,
                                                 compiled.parameters).scalar_one()
                result = {"plan": bench.sanitize_plan(raw), "shape": rls.plan_shape(raw)}
            else:
                result = [dict(row) for row in connection.execute(statement, parameters).mappings()]
            remaining()
            verify_reader_scope(connection, scope)
            remaining()
        connection.exec_driver_sql("SET LOCAL statement_timeout=0")
    return result, (perf_counter() - started) * 1000


def function_checks(connection):
    """Direct malformed input checks supplement real capability-backed RLS checks."""
    cases = [
        (None, "[]"), ({}, "[]"),
        ({"org_id": "x", "mandatory_filters": []}, None),
        ({"org_id": "x", "mandatory_filters": {}}, "[]"),
        ({"org_id": "x", "mandatory_filters": [{"dimension": "region", "values": []}]}, "[]"),
        ({"org_id": "x", "mandatory_filters": [{"dimension": "region", "values": [1]}]}, "[]"),
        ({"org_id": "x", "mandatory_filters": [
            {"dimension": "region", "values": ["east", "west"]},
            {"dimension": "region", "values": ["east"]}]}, '["east"]'),
        ({"org_id": "x", "mandatory_filters": [
            {"dimension": "region", "values": ["east"]},
            {"dimension": "region", "values": ["west"]}]}, "[]"),
    ]
    for scope, expected in cases:
        actual = connection.scalar(sa.text(
            "SELECT platform.reader_dimension_values(CAST(:scope AS jsonb),'region')"
        ), {"scope": json.dumps(scope) if scope is not None else None})
        if actual != (json.loads(expected) if expected is not None else None):
            raise AssertionError("scope dimension helper failed closed/intersection contract")
    return {"cases": len(cases), "passed": True}


def run():
    settings = Settings()
    marker = bench.owned_database(settings)
    prepared = json.loads(bench.safe_path(bench.OUTPUT / bench.PREPARED_NAME).read_bytes())
    if prepared["ownership_sha256"] != bench.sha(marker):
        raise ValueError("prepared source does not match database ownership")
    dataset, _ = load_bundle(bench.safe_path(Path(prepared["bundle"])))
    events = build_events(dataset)
    engines = {role: bench.perf_engine(settings, role) for role in ("admin", "app")}
    store = IdentityStore(engines["app"])
    record = {"method": METHOD, "sources": sources(), "started_at": datetime.now(UTC).isoformat(),
              "database": bench.DATABASE, "ownership_sha256": bench.sha(marker),
              "status": "running", "hardware": bench.hardware(), "budget_ms": 3000,
              "trial": "rollback_only_DDL_real_session_authorization", "measurements": []}
    try:
        scoped = contexts(store)
        catalog, cases = bench.contexts(store)
        tokens = {scope.principal_id: store.delegate(scope) for _, _, scope, _ in cases}
        keys = rls.sampled_keys(dataset)
        with engines["admin"].connect() as connection:
            bench.check_database(connection)
            connection.rollback()
            with connection.begin():
                before, facts = rls.security_state(connection), rls.facts(connection)
            record["source_facts"] = facts
            record["schema_revision"] = before["revision"]
            write_record(RESULT, record)
            trial = connection.begin()
            try:
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                connection.exec_driver_sql("SET LOCAL idle_in_transaction_session_timeout='60s'")
                rls.diagnostic_views(connection)
                record["baseline_visible"] = rls.visible_rows(connection, dataset, scoped, keys)
                record["baseline_authorization"] = rls.negative_checks(connection, store, scoped[0])
                for label, candidate in (("A1", False), ("B1", True), ("B2", True), ("A2", False)):
                    variant = connection.begin_nested()
                    try:
                        if candidate:
                            apply_candidate(connection)
                            if label == "B1":
                                record["function_checks"] = function_checks(connection)
                                record["candidate_visible"] = rls.visible_rows(
                                    connection, dataset, scoped, keys
                                )
                                if not rls.compare_visible(record["baseline_visible"],
                                                           record["candidate_visible"]):
                                    raise AssertionError("candidate changed visible row set")
                                record["candidate_authorization"] = rls.negative_checks(
                                    connection, store, scoped[0]
                                )
                                record["sampled_scope_equivalence"] = True
                        row = {"label": label, "candidate": candidate,
                               "cases": measure(connection, cases, tokens, events, label)}
                        if label in {"A1", "B1"}:
                            row["plans"] = measure(connection, cases, tokens, events,
                                                   label + "-plan", explain=True)
                        record["measurements"].append(row)
                        write_record(RESULT, record)
                    finally:
                        variant.rollback()
                record["status"] = "passed" if all(
                    c.get("reference_match") is True
                    for m in record["measurements"] if m["candidate"]
                    for c in m["cases"].values()
                ) else "candidate_incomplete_resource_refusal"
            finally:
                trial.rollback()
                with connection.begin():
                    after, facts_after = rls.security_state(connection), rls.facts(connection)
                    helper_gone = connection.scalar(sa.text(
                        "SELECT to_regprocedure('platform.reader_dimension_values(jsonb,text)')"
                    )) is None
                record["restoration"] = {"security_state_exact": before == after,
                                         "source_facts_exact": facts == facts_after,
                                         "candidate_function_absent": helper_gone}
                if not all(record["restoration"].values()):
                    raise AssertionError("isolated transaction restoration failed")
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = bench.failure_metadata(error)
        raise
    finally:
        record["finished_at"] = datetime.now(UTC).isoformat()
        write_record(RESULT, record)
        for engine in engines.values():
            engine.dispose()
    return record


def diagnose():
    """One fixed paid-count investigation; its 20s ceiling is NOT an acceptance sample."""
    settings = Settings()
    marker = bench.owned_database(settings)
    engines = {role: bench.perf_engine(settings, role) for role in ("app", "reader")}
    record = {"method": "stage24-paid-count-single-diagnostic-v1", "sources": sources(),
              "database": bench.DATABASE, "ownership_sha256": bench.sha(marker),
              "acceptance_sample": False, "diagnostic_only_budget_ms": 20000,
              "unchanged_acceptance_budget_ms": 3000, "case": "paid_count",
              "started_at": datetime.now(UTC).isoformat(), "status": "running"}
    try:
        store = IdentityStore(engines["app"])
        catalog, cases = bench.contexts(store)
        _, plan, scope, grouped = next(c for c in cases if c[0] == "paid_count")
        token = store.delegate(scope)
        engines["reader"]._datapilot_delegation = token
        statement, parameters = compile_query(plan, scope, catalog, plan.request.period,
                                               grouped=grouped, max_groups=50)
        started = perf_counter()
        with engines["reader"].connect().execution_options(
            isolation_level="REPEATABLE READ"
        ) as connection, connection.begin():
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
            connection.exec_driver_sql("SET LOCAL statement_timeout='20s'")
            connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
            bind_reader_scope(connection, scope, delegation=token)
            actual = connection.exec_driver_sql("SELECT current_user,session_user").one()
            if tuple(actual) != ("datapilot_reader", "datapilot_reader"):
                raise AssertionError("diagnostic must use real reader session identity")
            compiled = bench.compile_explain(statement, parameters, connection.dialect)
            record["compiled_sql_sha256"] = hashlib.sha256(compiled.statement.encode()).hexdigest()
            remaining = 20000 - int((perf_counter() - started) * 1000)
            connection.exec_driver_sql(f"SET LOCAL statement_timeout={max(1, remaining)}")
            raw = connection.exec_driver_sql(
                "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + compiled.statement, compiled.parameters
            ).scalar_one()
            verify_reader_scope(connection, scope)
            record["plan"] = bench.sanitize_plan(raw)
            record["shape"] = rls.plan_shape(raw)
            record["status"] = "diagnostic_completed"
            record["elapsed_ms"] = (perf_counter() - started) * 1000
    except Exception as error:
        record["status"] = "diagnostic_incomplete"
        record["failure"] = bench.failure_metadata(error)
        state = getattr(getattr(error, "orig", None), "sqlstate", None)
        record["right_censored"] = state == "57014"
        if "started" in locals():
            record["elapsed_ms"] = (perf_counter() - started) * 1000
        raise
    finally:
        record["finished_at"] = datetime.now(UTC).isoformat()
        write_record(bench.OUTPUT / "24-paid-count-diagnostic.json", record)
        for engine in engines.values():
            engine.dispose()
    return record


def index_probe():
    """Two fixed physical variants, rolled back; no planner forcing or source DML."""
    settings = Settings()
    marker = bench.owned_database(settings)
    prepared = json.loads(bench.safe_path(bench.OUTPUT / bench.PREPARED_NAME).read_bytes())
    dataset, _ = load_bundle(bench.safe_path(Path(prepared["bundle"])))
    events = build_events(dataset)
    engines = {role: bench.perf_engine(settings, role) for role in ("admin", "app")}
    record = {"method": "stage24-fixed-covering-index-probe-v1", "sources": sources(),
              "database": bench.DATABASE, "ownership_sha256": bench.sha(marker),
              "budget_ms": 3000, "planner_forced": False, "variants": [],
              "started_at": datetime.now(UTC).isoformat(), "status": "running"}
    try:
        store = IdentityStore(engines["app"])
        catalog, cases = bench.contexts(store)
        tokens = {scope.principal_id: store.delegate(scope) for _, _, scope, _ in cases}
        with engines["admin"].connect() as connection:
            bench.check_database(connection)
            connection.rollback()
            with connection.begin():
                before, facts = rls.security_state(connection), rls.facts(connection)
                indexes_before = connection.scalar(sa.text(
                    "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                    "WHERE schemaname='retail'"
                ))
            trial = connection.begin()
            try:
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_orders_cover ON retail.orders(org_id,id) "
                    "INCLUDE(region_id,channel_id)"
                )
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_items_cover ON retail.order_items(org_id,order_id,id) "
                    "INCLUDE(category_snapshot)"
                )
                for label, candidate in (("index_only", False), ("index_and_initplan", True)):
                    variant = connection.begin_nested()
                    try:
                        if candidate:
                            apply_candidate(connection)
                        selected = [c for c in cases if c[0] in {
                            "paid_count", "net_channel_control", "refund_total"
                        }]
                        metrics = measure(connection, selected, tokens, events, label)
                        net_case = next(c for c in cases if c[0] == "net_channel_control")
                        _, plan, scope, _ = net_case

                        def total_and_group(plan=plan, scope=scope):
                            started = perf_counter()
                            hashes = []
                            for grouped in (False, True):
                                remaining = 3000 - int((perf_counter() - started) * 1000)
                                if remaining < 1:
                                    raise TimeoutError("shared net budget exhausted")
                                compiled = compile_query(plan, scope, catalog, plan.request.period,
                                                         grouped=grouped, max_groups=50)
                                rows, _ = query(connection, scope, tokens[scope.principal_id],
                                                *compiled, budget_ms=remaining)
                                expected = bench.expected_rows(events, plan, scope, grouped)
                                if rows != expected:
                                    raise AssertionError("net total/group reference mismatch")
                                hashes.append(bench.sha(rows))
                            elapsed = (perf_counter() - started) * 1000
                            if elapsed > 3000:
                                raise TimeoutError("shared net budget exhausted")
                            return {"reference_match": True, "result_sha256": hashes}, elapsed

                        batch, result = bench.observed_call(total_and_group)
                        if result:
                            batch.update(result)
                        plans = measure(connection, selected, tokens, events, label + "-plan",
                                        explain=True)
                        record["variants"].append({"label": label, "cases": metrics,
                                                   "net_total_and_group_shared_budget": batch,
                                                   "plans": plans})
                        print(json.dumps({"phase": label, "net_batch": batch}), flush=True)
                        write_record(bench.OUTPUT / "24-covering-index-probe.json", record)
                    finally:
                        variant.rollback()
                record["status"] = "probe_completed"
            finally:
                trial.rollback()
                with connection.begin():
                    after, facts_after = rls.security_state(connection), rls.facts(connection)
                    indexes_after = connection.scalar(sa.text(
                        "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                        "WHERE schemaname='retail'"
                    ))
                record["restoration"] = {"security_state_exact": before == after,
                                         "source_facts_exact": facts == facts_after,
                                         "index_definitions_exact": indexes_before == indexes_after}
                if not all(record["restoration"].values()):
                    raise AssertionError("index probe restoration failed")
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = bench.failure_metadata(error)
        raise
    finally:
        record["finished_at"] = datetime.now(UTC).isoformat()
        write_record(bench.OUTPUT / "24-covering-index-probe.json", record)
        for engine in engines.values():
            engine.dispose()
    return record


def combined_probe(*, comparison_only=False, combined_periods=False):
    """Validate one-scan grouping against the same independent event reference."""
    from datapilot.semantic.execute import compile_grouped_totals, split_grouped_totals

    if combined_periods:
        from datapilot.semantic.execute import compile_comparison_totals, split_comparison_totals

    settings = Settings()
    marker = bench.owned_database(settings)
    prepared = json.loads(bench.safe_path(bench.OUTPUT / bench.PREPARED_NAME).read_bytes())
    dataset, _ = load_bundle(bench.safe_path(Path(prepared["bundle"])))
    events = build_events(dataset)
    engines = {role: bench.perf_engine(settings, role) for role in ("admin", "app")}
    filename = "24-combined-query-probe.json"
    if comparison_only:
        filename = "24-two-period-query-probe.json"
    if combined_periods:
        filename = "24-comparison-single-scan-probe.json"
    output = bench.OUTPUT / filename
    record = {"method": "stage24-covering-initplan-grouping-probe-v1", "sources": sources(),
              "database": bench.DATABASE, "ownership_sha256": bench.sha(marker),
              "budget_ms": 3000, "product_execute_plan": False,
              "comparison_periods_single_scan": combined_periods,
              "scope": "equivalent compiled SQL plus binding and final scope verification",
              "measurements": [], "started_at": datetime.now(UTC).isoformat(), "status": "running"}
    try:
        store = IdentityStore(engines["app"])
        catalog, cases = bench.contexts(store)
        tokens = {scope.principal_id: store.delegate(scope) for _, _, scope, _ in cases}
        for prefix, seed in (("whole", "net_channel_control"), ("east", "east_refund")):
            _, original, scope, _ = next(c for c in cases if c[0] == seed)
            request = original.request.model_dump(mode="json")
            request.update({"metrics": ["net_sales_change"], "group_by": ["channel"],
                            "comparison": {"basis": "previous_period", "period": {
                                "kind": "calendar_month", "start": "2026-08-01",
                                "end": "2026-09-01"}}})
            cases.append((prefix + "_change_channel_two_periods", plan_query(
                QueryRequest.model_validate(request), scope, catalog
            ), scope, True))
        if comparison_only:
            cases = [case for case in cases if case[0].endswith("_two_periods")]
        with engines["admin"].connect() as connection:
            bench.check_database(connection)
            connection.rollback()
            with connection.begin():
                before, facts = rls.security_state(connection), rls.facts(connection)
                indexes_before = connection.scalar(sa.text(
                    "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                    "WHERE schemaname='retail'"
                ))
            trial = connection.begin()
            try:
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_orders_cover ON retail.orders(org_id,id) "
                    "INCLUDE(region_id,channel_id)"
                )
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_items_cover ON retail.order_items(org_id,order_id,id) "
                    "INCLUDE(category_snapshot)"
                )
                apply_candidate(connection)
                for round_number in (1, 2):
                    results = {}
                    record["measurements"].append({"round": round_number, "cases": results})
                    for name, plan, scope, grouped in cases:
                        periods = [plan.request.period]
                        if plan.request.comparison:
                            periods.append(plan.request.comparison.period)
                        expected = []
                        reference_request = plan.request.model_copy(update={"metrics": (
                            "net_sales",
                        )}) if "net_sales_change" in plan.request.metrics else plan.request
                        for period in periods:
                            reference_plan = plan.model_copy(update={
                                "request": reference_request.model_copy(update={"period": period})
                            })
                            wanted_total = bench.expected_rows(
                                events, reference_plan, scope, False
                            )[0]
                            wanted_groups = bench.expected_rows(
                                events, reference_plan, scope, True
                            ) if grouped else []
                            expected.append((wanted_total, {
                                tuple(row[d] for d in plan.request.group_by): row
                                for row in wanted_groups
                            }))
                        pair = {}
                        order = (False, True) if round_number == 1 else (True, False)
                        for combined in order:
                            def operation(plan=plan, scope=scope, periods=periods,
                                          grouped=grouped, combined=combined):
                                started = perf_counter()
                                observed = []

                                def run_query(compiled):
                                    remaining = 3000 - int((perf_counter() - started) * 1000)
                                    if remaining < 1:
                                        raise TimeoutError("shared query budget exhausted")
                                    rows, _ = query(connection, scope, tokens[scope.principal_id],
                                                    *compiled, budget_ms=remaining)
                                    return rows

                                if combined_periods and combined:
                                    rows = run_query(compile_comparison_totals(
                                        plan, scope, catalog, max_groups=50
                                    ))
                                    totals, groups = split_comparison_totals(
                                        rows, plan.request.group_by, max_groups=50
                                    )
                                    observed = list(zip(totals, groups, strict=True))
                                for period in ([] if combined_periods and combined else periods):
                                    if grouped and combined:
                                        rows = run_query(compile_grouped_totals(
                                            plan, scope, catalog, period, max_groups=50
                                        ))
                                        observed.append(split_grouped_totals(
                                            rows, plan.request.group_by, max_groups=50
                                        ))
                                    elif grouped and combined_periods:
                                        rows = run_query(compile_grouped_totals(
                                            plan, scope, catalog, period, max_groups=50
                                        ))
                                        observed.append(split_grouped_totals(
                                            rows, plan.request.group_by, max_groups=50
                                        ))
                                    else:
                                        total = run_query(compile_query(
                                            plan, scope, catalog, period, grouped=False,
                                            max_groups=50
                                        ))[0]
                                        groups = run_query(compile_query(
                                            plan, scope, catalog, period, grouped=True,
                                            max_groups=50
                                        )) if grouped else []
                                        observed.append((total, {
                                            tuple(row[d] for d in plan.request.group_by): row
                                            for row in groups
                                        }))
                                elapsed = (perf_counter() - started) * 1000
                                if elapsed > 3000:
                                    raise TimeoutError("shared query budget exhausted")
                                return observed, elapsed

                            observation, rows = bench.observed_call(operation)
                            if rows is not None:
                                correct = rows == expected
                                observation.update({"reference_match": correct,
                                                    "periods": len(periods),
                                                    "group_counts": [len(g) for _, g in rows]})
                                if not correct:
                                    raise AssertionError("grouped/total reference mismatch")
                            key = "one_scan" if combined else (
                                "per_period_grouping" if combined_periods else "original_two_scan"
                            )
                            pair[key] = observation
                            print(json.dumps({"round": round_number, "case": name,
                                              "mode": key, **observation}), flush=True)
                        results[name] = pair
                        write_record(output, record)
                record["status"] = "compiled_queries_passed" if all(
                    c["one_scan"].get("reference_match") is True for m in record["measurements"]
                    for c in m["cases"].values()
                ) else "resource_refused_not_approved"
            finally:
                trial.rollback()
                with connection.begin():
                    after, facts_after = rls.security_state(connection), rls.facts(connection)
                    indexes_after = connection.scalar(sa.text(
                        "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                        "WHERE schemaname='retail'"
                    ))
                    helper_gone = connection.scalar(sa.text(
                        "SELECT to_regprocedure('platform.reader_dimension_values(jsonb,text)')"
                    )) is None
                record["restoration"] = {"security_state_exact": before == after,
                                         "source_facts_exact": facts == facts_after,
                                         "index_definitions_exact": indexes_before == indexes_after,
                                         "candidate_function_absent": helper_gone}
                if not all(record["restoration"].values()):
                    raise AssertionError("combined probe restoration failed")
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = bench.failure_metadata(error)
        raise
    finally:
        record["finished_at"] = datetime.now(UTC).isoformat()
        write_record(output, record)
        for engine in engines.values():
            engine.dispose()
    return record


def diagnose_comparison_jit():
    """One explicitly authorized 20s investigation, never an acceptance sample."""
    from datapilot.semantic.execute import compile_comparison_totals

    settings = Settings()
    marker = bench.owned_database(settings)
    output = bench.OUTPUT / "24-comparison-jit-diagnostic.json"
    engines = {role: bench.perf_engine(settings, role) for role in ("admin", "app")}
    record = {"method": "stage24-comparison-jit-diagnostic-v1", "sources": sources(),
              "database": bench.DATABASE, "ownership_sha256": bench.sha(marker),
              "diagnostic_only_budget_ms": 20000, "unchanged_acceptance_budget_ms": 3000,
              "acceptance_sample": False, "case": "whole_change_channel_two_periods",
              "started_at": datetime.now(UTC).isoformat(), "status": "running"}
    try:
        store = IdentityStore(engines["app"])
        catalog, cases = bench.contexts(store)
        _, original, scope, _ = next(c for c in cases if c[0] == "net_channel_control")
        request = original.request.model_dump(mode="json")
        request.update({"metrics": ["net_sales_change"], "group_by": ["channel"],
                        "comparison": {"basis": "previous_period", "period": {
                            "kind": "calendar_month", "start": "2026-08-01",
                            "end": "2026-09-01"}}})
        plan = plan_query(QueryRequest.model_validate(request), scope, catalog)
        token = store.delegate(scope)
        with engines["admin"].connect() as connection:
            bench.check_database(connection)
            available = connection.scalar(sa.text("SELECT pg_jit_available()"))
            values = {name: connection.exec_driver_sql("SHOW " + name).scalar_one()
                      for name in ("jit", "jit_above_cost", "jit_inline_above_cost",
                                   "jit_optimize_above_cost")}
            record["jit_available"], record["settings"] = available, values
            connection.rollback()
            if not available or values["jit"] != "on":
                record["status"] = "jit_unavailable_or_disabled_no_analyze_executed"
                return record
            with connection.begin():
                before, facts = rls.security_state(connection), rls.facts(connection)
                indexes_before = connection.scalar(sa.text(
                    "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                    "WHERE schemaname='retail'"
                ))
            trial = connection.begin()
            try:
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_orders_cover ON retail.orders(org_id,id) "
                    "INCLUDE(region_id,channel_id)"
                )
                connection.exec_driver_sql(
                    "CREATE INDEX ix_perf24_items_cover ON retail.order_items(org_id,order_id,id) "
                    "INCLUDE(category_snapshot)"
                )
                apply_candidate(connection)
                started = perf_counter()
                with connection.begin_nested(), rls.identity(connection, "datapilot_reader"):
                    def remaining():
                        budget = 20000 - int((perf_counter() - started) * 1000)
                        if budget < 1:
                            raise TimeoutError("authorized diagnostic exceeded twenty seconds")
                        connection.exec_driver_sql(f"SET LOCAL statement_timeout={budget}")

                    remaining()
                    connection.execute(sa.text(
                        "SELECT set_config('datapilot.identity_delegation',:token,true)"
                    ), {"token": token})
                    verify_reader_scope(connection, scope)
                    remaining()
                    statement, parameters = compile_comparison_totals(
                        plan, scope, catalog, max_groups=50
                    )
                    compiled = bench.compile_explain(statement, parameters, connection.dialect)
                    record["compiled_sql_sha256"] = hashlib.sha256(
                        compiled.statement.encode()
                    ).hexdigest()
                    raw = connection.exec_driver_sql(
                        "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) " + compiled.statement,
                        compiled.parameters,
                    ).scalar_one()
                    remaining()
                    verify_reader_scope(connection, scope)
                    remaining()
                    record["plan"] = bench.sanitize_plan(raw)
                    # PostgreSQL JIT fields contain only counts/options/timings, no SQL/binds.
                    record["jit"] = raw[0].get("JIT")
                    record["jit_reported"] = "JIT" in raw[0]
                    record["shape"] = rls.plan_shape(raw)
                    record["status"] = "diagnostic_completed"
                    record["elapsed_ms"] = (perf_counter() - started) * 1000
                connection.exec_driver_sql("SET LOCAL statement_timeout=0")
            finally:
                trial.rollback()
                with connection.begin():
                    after, facts_after = rls.security_state(connection), rls.facts(connection)
                    indexes_after = connection.scalar(sa.text(
                        "SELECT md5(string_agg(indexdef,'|' ORDER BY indexname)) FROM pg_indexes "
                        "WHERE schemaname='retail'"
                    ))
                    helper_gone = connection.scalar(sa.text(
                        "SELECT to_regprocedure('platform.reader_dimension_values(jsonb,text)')"
                    )) is None
                record["restoration"] = {"security_state_exact": before == after,
                                         "source_facts_exact": facts == facts_after,
                                         "index_definitions_exact": indexes_before == indexes_after,
                                         "candidate_function_absent": helper_gone}
                if not all(record["restoration"].values()):
                    raise AssertionError("JIT diagnostic restoration failed")
    except Exception as error:
        record["status"] = "diagnostic_incomplete"
        record["failure"] = bench.failure_metadata(error)
        state = getattr(getattr(error, "orig", None), "sqlstate", None)
        record["right_censored"] = state == "57014" or isinstance(error, TimeoutError)
        raise
    finally:
        record["finished_at"] = datetime.now(UTC).isoformat()
        write_record(output, record)
        for engine in engines.values():
            engine.dispose()
    return record


def recover_combined_stdout():
    """Recover already measured first-five samples with explicit stdout provenance."""
    saved = bench.safe_path(bench.OUTPUT / "24-combined-attempt2")
    log = saved / "24-combined-query-probe-stdout.log"
    original_path = saved / "24-combined-query-probe.json"
    original = json.loads(original_path.read_bytes())
    measured_script = saved / "verify_query_performance24.py"
    script_key = next(k for k in original["sources"] if k.endswith("verify_query_performance24.py"))
    if hashlib.sha256(measured_script.read_bytes()).hexdigest() != original["sources"][script_key]:
        raise ValueError("archived measured runner bytes do not match original record")
    if original["database"] != bench.DATABASE or not all(original["restoration"].values()):
        raise ValueError("failed run lacks an exact isolated restoration proof")
    names = {"refund_total", "paid_count", "net_channel_control", "east_refund",
             "refund_channel_zero_groups"}
    samples = []
    found = set()
    for line_number, line in enumerate(log.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not line.startswith("{"):
            continue
        item = json.loads(line)
        key = (item.get("case"), item.get("mode"))
        if (item.get("round") != 1 or item.get("case") not in names
                or item.get("mode") not in {"original_two_scan", "one_scan"} or key in found):
            raise ValueError("unexpected or duplicate structured stdout sample")
        if (item.get("status") != "succeeded" or item.get("reference_match") is not True
                or not 0 <= item.get("elapsed_ms", 3001) <= 3000):
            raise ValueError("first-five recovered observation was not a valid success")
        samples.append({"stdout_line": line_number, "observation": item})
        found.add(key)
    if len(samples) != 10 or {name for name, _ in found} != names:
        raise ValueError("first-five stdout is incomplete")
    record = {"method": "stage24-first-five-observations-recovered-v1",
              "derived_from_stdout": True, "original_record_status": original["status"],
              "original_record_failure": original.get("failure"),
              "database": bench.DATABASE, "samples": samples, "budget_ms": 3000,
              "product_execute_plan": False, "performance_percentile_claim": None,
              "stdout_path": str(log),
              "stdout_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
              "original_record_sha256": hashlib.sha256(original_path.read_bytes()).hexdigest(),
              "measured_sources": original["sources"],
              "measured_runner_archive": str(measured_script),
              "recovery_sources": sources(), "restoration": original["restoration"],
              "note": "Original JSON did not checkpoint the partial round; all samples above "
                      "are explicitly recovered from structured stdout, not original JSON."}
    write_record(bench.OUTPUT / "24-combined-first-five-derived.json", record)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--diagnose-paid-count", action="store_true")
    mode.add_argument("--probe-covering-indexes", action="store_true")
    mode.add_argument("--probe-combined", action="store_true")
    mode.add_argument("--probe-two-periods", action="store_true")
    mode.add_argument("--probe-comparison-single-scan", action="store_true")
    mode.add_argument("--recover-combined-stdout", action="store_true")
    mode.add_argument("--diagnose-comparison-jit", action="store_true")
    args = parser.parse_args()
    if args.recover_combined_stdout:
        record, evidence = recover_combined_stdout(), (
            bench.OUTPUT / "24-combined-first-five-derived.json"
        )
        print(json.dumps({"status": "recovered_explicit_stdout_observations",
                          "samples": len(record["samples"]), "evidence": str(evidence)}))
        return
    if args.diagnose_comparison_jit:
        record, evidence = diagnose_comparison_jit(), (
            bench.OUTPUT / "24-comparison-jit-diagnostic.json"
        )
    elif args.diagnose_paid_count:
        record, evidence = diagnose(), bench.OUTPUT / "24-paid-count-diagnostic.json"
    elif args.probe_covering_indexes:
        record, evidence = index_probe(), bench.OUTPUT / "24-covering-index-probe.json"
    elif args.probe_combined:
        record, evidence = combined_probe(), bench.OUTPUT / "24-combined-query-probe.json"
    elif args.probe_two_periods:
        record, evidence = combined_probe(comparison_only=True), (
            bench.OUTPUT / "24-two-period-query-probe.json"
        )
    elif args.probe_comparison_single_scan:
        record, evidence = combined_probe(comparison_only=True, combined_periods=True), (
            bench.OUTPUT / "24-comparison-single-scan-probe.json"
        )
    else:
        record, evidence = run(), RESULT
    print(json.dumps({"status": record["status"], "evidence": str(evidence)}, ensure_ascii=False))


if __name__ == "__main__":
    main()
