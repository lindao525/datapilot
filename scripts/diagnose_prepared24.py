"""Bounded native large/core-only cache and CPU diagnostic; no product edits."""

import hashlib
import json
import re
import subprocess
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

import sqlalchemy as sa

from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.store import IdentityStore
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import execute_plan
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query

try:
    from scripts import benchmark_acceptance24 as bench
    from scripts import prepare_acceptance24 as setup
    from scripts import verify_parent_sets24 as scopes_helper
    from scripts import verify_query_performance24 as evidence
except ImportError:
    import benchmark_acceptance24 as bench
    import prepare_acceptance24 as setup
    import verify_parent_sets24 as scopes_helper
    import verify_query_performance24 as evidence

DATABASE = "datapilot_perf24_large"
CONTAINER = "datapilot-acceptance24-postgres-1"
OUTPUT = setup.DATA / "performance/schema20/prepared-diagnostic24.json"


def digest(value):
    return hashlib.sha256(value.encode() if isinstance(value, str) else value).hexdigest()


def kind(statement):
    text = statement.decode() if isinstance(statement, bytes) else statement
    if text.lstrip().upper().startswith("EXPLAIN"):
        return "explain"
    if "retail.metric_events" in text:
        return "paid_count" if "paid_order_count" in text else "net_channel_control"
    if "resolve_identity_delegation" in text:
        return "scope_verification"
    if "set_config" in text:
        return "scope_binding"
    return "transaction_or_metadata"


def cpu():
    result = subprocess.run(["docker", "exec", CONTAINER, "cat", "/sys/fs/cgroup/cpu.stat"],
                            capture_output=True, text=True, check=True, timeout=5)
    allowed = {"usage_usec", "user_usec", "system_usec", "nr_periods", "nr_throttled",
               "throttled_usec"}
    return {k: int(v) for line in result.stdout.splitlines() for k, v in [line.split()]
            if k in allowed}


def external_cpu():
    result = subprocess.run(["docker", "stats", "--no-stream", "--format", "{{json .}}"],
                            capture_output=True, text=True, check=True, timeout=8)
    return [{k: row[k] for k in ("Name", "CPUPerc", "MemUsage", "PIDs")} for line in
            result.stdout.splitlines() if line.strip() for row in [json.loads(line)]]


def attach(engine):
    state = {"active": False, "trace": [], "current": None}

    @sa.event.listens_for(engine, "before_cursor_execute")
    def before(c, cursor, statement, parameters, context, many):
        if state["active"]:
            item = {"kind": kind(statement), "sql_sha256": digest(statement),
                    "offset_ms": (perf_counter() - state["started"]) * 1000,
                    "start": perf_counter()}
            state["trace"].append(item)
            state["current"] = item

    @sa.event.listens_for(engine, "after_cursor_execute")
    def after(c, cursor, statement, parameters, context, many):
        if state["active"] and state["current"] is not None:
            item = state["current"]
            item["duration_ms"] = (perf_counter() - item.pop("start")) * 1000
            item["status"] = "ok"
            state["current"] = None

    @sa.event.listens_for(engine, "handle_error")
    def error(context):
        if state["active"] and state["current"] is not None:
            item = state["current"]
            item["duration_ms"] = (perf_counter() - item.pop("start")) * 1000
            item["status"] = "error"
            value = getattr(context.original_exception, "sqlstate", None)
            item["sqlstate"] = value if isinstance(value, str) and re.fullmatch(
                r"[A-Z0-9]{5}", value
            ) else None
            state["current"] = None
    return state


def cache(engine):
    with engine.connect() as c, c.begin():
        raw = c.connection.driver_connection
        prepared = raw._prepared
        driver = [{"kind": kind(key[0]), "sql_sha256": digest(key[0]),
                   "parameter_oids": list(key[1]), "executions_before_prepare": count}
                  for key, count in prepared._counts.items()]
        driver += [{"kind": kind(key[0]), "sql_sha256": digest(key[0]),
                    "parameter_oids": list(key[1]), "prepared_name": name.decode()}
                   for key, name in prepared._names.items()]
        server = [{"name": row["name"], "kind": kind(row["statement"]),
                   "sql_sha256": digest(row["statement"]),
                   "parameter_types": row["parameter_types"],
                   "generic_plans": row["generic_plans"], "custom_plans": row["custom_plans"]}
                  for row in c.execute(sa.text(
                      "SELECT name,statement,parameter_types::text,generic_plans,custom_plans "
                      "FROM pg_prepared_statements ORDER BY name"
                  )).mappings()]
        return {"pid": raw.info.backend_pid, "prepare_threshold": raw.prepare_threshold,
                "driver": driver, "server": server,
                "plan_cache_mode": c.exec_driver_sql("SHOW plan_cache_mode").scalar_one()}


def finite_error(error):
    states, seen, pending = set(), set(), [error]
    for _ in range(5):
        next_items = []
        for item in pending:
            if item is None or id(item) in seen:
                continue
            seen.add(id(item))
            value = getattr(item, "sqlstate", None)
            if isinstance(value, str) and re.fullmatch(r"[A-Z0-9]{5}", value):
                states.add(value)
            next_items.extend(getattr(item, k, None) for k in ("orig", "__context__", "__cause__"))
        pending = next_items
    messages = {"指标查询超过应用执行时限": "application_shared_budget",
                "数据库已终止超时指标查询": "database_statement_cancelled"}
    return {"error_type": type(error).__name__, "error_code": getattr(error, "code", None),
            "sqlstates": sorted(states), "message_category": messages.get(error.message, "other")
            if isinstance(error, SemanticError) else "nonsemantic"}


def run():
    started = perf_counter()
    setup.inspect_container_topology()
    if OUTPUT.exists():
        raise ValueError("diagnostic evidence already exists; refuse overwrite")
    prepared = json.loads((setup.DATA / "prepared24.json").read_bytes())
    if prepared["migration"] != "0020_parent_tuple_sets":
        raise ValueError("fixed schema20 preparation required")
    dataset, _ = load_bundle(Path(prepared["scales"]["large"]["bundle"]))
    events = build_events(dataset)
    app, owner = setup.engine("app", DATABASE), setup.engine("owner", DATABASE)
    users, engines = [], []
    formal = setup.DATA / "performance/schema20/benchmark24.json"
    formal_hash = digest(formal.read_bytes())
    record = {"method": "native-large-prepared-and-cpu-diagnostic-v1", "budget_ms": 3000,
              "diagnostic_wall_limit_s": 110, "formal_original_sha256": formal_hash,
              "started_at": datetime.now(UTC).isoformat(), "samples": [],
              "sources": {str(p.relative_to(setup.ROOT)): digest(p.read_bytes()) for p in (
                  Path(__file__), setup.ROOT / "src/datapilot/semantic/execute.py",
                  setup.ROOT / "src/datapilot/persistence/local.py")}, "status": "running"}
    try:
        with owner.connect() as c, c.begin():
            assert c.exec_driver_sql("SELECT current_database()").scalar_one() == DATABASE
            assert c.exec_driver_sql("SELECT version_num FROM platform.alembic_version").scalar_one(
            ) == "0020_parent_tuple_sets"
        store = IdentityStore(app)
        scope = scopes_helper.make_scopes(store, users, full_only=True)[0][1]
        token = store.delegate(scope)
        catalog = load_catalog()
        record["external_cpu_before"] = external_cpu()

        def make_engine():
            engine = setup.engine("reader", DATABASE, concurrency=1)
            engine._datapilot_delegation = token
            engines.append(engine)
            return engine, attach(engine)

        for case, metric, groups in (("paid_count", "paid_order_count", []),
                                     ("net_channel_control", "net_sales", ["channel"])):
            plan = plan_query(QueryRequest.model_validate({
                "catalog_version": catalog.version, "metrics": [metric], "group_by": groups,
                "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"}
            }), scope, catalog)
            expected = bench.oracle(events, plan, scope)

            def sample(engine, trace, mode, index, case=case, plan=plan, expected=expected):
                if perf_counter() - started > 104:
                    raise TimeoutError("diagnostic wall budget reached before next request")
                before_cache, before_cpu = cache(engine), cpu()
                trace.update(active=True, trace=[], current=None, started=perf_counter())
                item = {"case": case, "mode": mode, "index": index,
                        "cache_before": before_cache}
                try:
                    actual = bench.result_values(execute_plan(engine, plan, scope, catalog), plan)
                    item.update(status="ok", reference_match=actual == expected)
                    if actual != expected:
                        raise AssertionError("native diagnostic reference mismatch")
                except Exception as error:
                    item.update(status="error", **finite_error(error))
                finally:
                    item["duration_ms"] = (perf_counter() - trace["started"]) * 1000
                    trace["active"] = False
                    item["trace"] = trace["trace"]
                after_cpu = cpu()
                item["cpu_delta"] = {k: after_cpu[k] - before_cpu[k] for k in before_cpu}
                item["cache_after"] = cache(engine)
                record["samples"].append(item)
                evidence.write_record(OUTPUT, record)
                print(json.dumps({k: item[k] for k in ("case", "mode", "index", "status",
                                                       "duration_ms", "cpu_delta")}), flush=True)
                return item

            for index in (1, 2):
                engine, trace = make_engine()
                sample(engine, trace, "new_backend_first_target", index)
                engine.dispose()
            engine, trace = make_engine()
            failures = 0
            for index in range(1, 13):
                observation = sample(engine, trace, "reused_auto", index)
                failures = failures + 1 if observation["status"] != "ok" else 0
                target_prepared = [p for p in observation["cache_after"]["server"]
                                   if p["kind"] == case]
                if failures >= 2 and not target_prepared:
                    record.setdefault("early_stops", []).append({"case": case,
                        "reason": "two_consecutive_failures_with_zero_target_prepared",
                        "at": index})
                    break

            @sa.event.listens_for(engine, "begin")
            def force_custom(connection):
                connection.exec_driver_sql("SET LOCAL plan_cache_mode=force_custom_plan")

            for index in (1, 2):
                sample(engine, trace, "owned_transaction_force_custom", index)
            engine.dispose()
            record.setdefault("external_cpu_after_case", {})[case] = external_cpu()
        record["status"] = "diagnostic_completed"
    except TimeoutError:
        record["status"] = "diagnostic_wall_budget_reached_partial_preserved"
    finally:
        for username in users:
            IdentityStore(app).disable_user(username)
        for e in engines + [app, owner]:
            e.dispose()
        record["formal_original_unchanged"] = digest(formal.read_bytes()) == formal_hash
        record["elapsed_s"] = perf_counter() - started
        record["finished_at"] = datetime.now(UTC).isoformat()
        evidence.write_record(OUTPUT, record)
    return record


if __name__ == "__main__":
    result = run()
    print(json.dumps({"status": result["status"], "evidence": str(OUTPUT)}))
