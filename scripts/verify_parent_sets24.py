"""Native reader comparison of 0019 parent EXISTS versus complete tuple IN.

Only acceptance24/55435/datapilot_perf24_large is admitted. Four USING clauses
are committed temporarily and restored from an exclusive, prewritten intent.
No main database, old perf22 database, model, provider, or timeout override exists.
"""

import argparse
import hashlib
import json
import secrets
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

import sqlalchemy as sa

from datapilot.datasets.bundle import canonical_json, load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.database import bind_reader_scope, verify_reader_scope
from datapilot.identity.passwords import token_hash
from datapilot.identity.store import IdentityStore
from datapilot.persistence.schema_identity import delegations
from datapilot.persistence.schema_v1 import RETAIL_TABLES
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import execute_plan
from datapilot.semantic.models import DimensionFilter, TrustedScope

try:
    from scripts import benchmark_acceptance24 as product
    from scripts import benchmark_stage22 as base
    from scripts import prepare_acceptance24 as setup
    from scripts import verify_query_performance24 as prior
except ImportError:
    import benchmark_acceptance24 as product
    import benchmark_stage22 as base
    import prepare_acceptance24 as setup
    import verify_query_performance24 as prior

DATABASE = "datapilot_perf24_large"
OUT = setup.DATA / "performance"
INTENT = OUT / "24-native-parent-sets-intent.json"
RESULT = OUT / "24-native-parent-sets.json"
TABLES = ("order_items", "payments", "payment_allocations", "refunds")
KEYS = {
    "orders": ("org_id", "id"),
    "order_items": ("org_id", "id", "order_id"),
    "payments": ("org_id", "order_id"),
    "payment_allocations": ("org_id", "order_item_id", "order_id"),
    "refunds": ("org_id", "order_item_id", "order_id"),
}


def candidate_policies():
    result = {}
    for table in TABLES:
        predicate = f"{table}.org_id=(SELECT platform.reader_scope()->>'org_id')"
        if table == "order_items":
            predicate += " AND " + prior.allowed("category", "category_snapshot")
        parent = (
            f"({table}.org_id,{table}.order_id) IN (SELECT o.org_id,o.id FROM retail.orders o)"
            if table in {"order_items", "payments"}
            else f"({table}.org_id,{table}.order_item_id,{table}.order_id) IN "
            "(SELECT i.org_id,i.id,i.order_id FROM retail.order_items i)"
        )
        result[table] = (
            "session_user IN ('datapilot_owner','datapilot_admin','datapilot_ingest') OR ("
            f"{predicate} AND {parent})"
        )
    return result


def sources():
    paths = (
        Path(__file__),
        Path(prior.__file__),
        Path(product.__file__),
        setup.ROOT / "src/datapilot/semantic/execute.py",
        setup.ROOT / "migrations/versions/0019_dimension_initplans.py",
    )
    return {
        str(p.relative_to(setup.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths
    }


def assert_target(connection, *, expected_revision="0019_dimension_initplans"):
    if setup.PORT != 55435 or setup.SCALES["large"][0] != DATABASE:
        raise ValueError("fixed acceptance large target changed")
    if tuple(connection.exec_driver_sql("SELECT current_database(),current_user").one()) != (
        DATABASE,
        "datapilot_owner",
    ):
        raise ValueError("owner identity or isolated large database mismatch")
    revision = connection.scalar(sa.text("SELECT version_num FROM platform.alembic_version"))
    if expected_revision not in {"0019_dimension_initplans", "0020_parent_tuple_sets"}:
        raise ValueError("only fixed native experiment baselines are supported")
    if revision != expected_revision:
        raise ValueError("native experiment baseline revision mismatch")


def facts(connection, *, expected_revision="0019_dimension_initplans"):
    """Hash fixed large-database retail facts without weakening the old perf22 guard."""
    assert_target(connection, expected_revision=expected_revision)
    result = {}
    for name, table in RETAIL_TABLES.items():
        digest, count = hashlib.sha256(), 0
        statement = sa.select(sa.func.row_to_json(table.table_valued())).order_by(
            *table.primary_key.columns
        )
        for row in connection.execute(statement):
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


def snapshot(connection, *, expected_revision="0019_dimension_initplans"):
    assert_target(connection, expected_revision=expected_revision)
    catalogs = {}
    for name, sql in {
        "policies": "SELECT c.relname AS table_name,p.polname,p.polcmd,p.polpermissive,"
        "p.polroles::text,pg_get_expr(p.polqual,p.polrelid) AS expression,"
        "pg_get_expr(p.polwithcheck,p.polrelid) AS with_check FROM pg_policy p "
        "JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='retail' ORDER BY c.relname,p.polname",
        "relations": "SELECT c.relname,c.relowner::regrole::text,c.relacl::text,"
        "c.relrowsecurity,c.relforcerowsecurity,c.reloptions::text FROM pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='retail' ORDER BY c.relname",
        "schemas": "SELECT nspname,nspacl::text FROM pg_namespace "
        "WHERE nspname IN ('retail','platform') ORDER BY nspname",
        "roles": "SELECT rolname,rolsuper,rolinherit,rolcreaterole,rolcreatedb,rolcanlogin,"
        "rolreplication,rolbypassrls,rolconfig::text FROM pg_roles "
        "WHERE rolname LIKE 'datapilot_%' ORDER BY rolname",
        "memberships": "SELECT roleid::regrole::text,member::regrole::text,admin_option,"
        "inherit_option,set_option FROM pg_auth_members ORDER BY roleid,member",
        "functions": "SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid),"
        "p.proacl::text FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
        "WHERE n.nspname='platform' ORDER BY p.oid::regprocedure::text",
        "indexes": "SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='retail' "
        "ORDER BY indexname",
        "view": "SELECT pg_get_viewdef('retail.metric_events'::regclass)",
        "revision": "SELECT version_num FROM platform.alembic_version",
    }.items():
        rows = [dict(r) for r in connection.execute(sa.text(sql)).mappings()]
        catalogs[name] = rows
    return {"catalogs": catalogs, "facts": facts(connection, expected_revision=expected_revision)}


def restore_expressions(before):
    rows = before["catalogs"]["policies"]
    found = {
        r["table_name"]: r["expression"]
        for r in rows
        if r["polname"] == "reader_delegation"
        and r["table_name"] in TABLES
        and r["polcmd"] == "r"
        and r["polpermissive"] is True
        and r["with_check"] is None
    }
    if set(found) != set(TABLES) or any(not isinstance(v, str) or not v for v in found.values()):
        raise ValueError("complete original four-policy restore expressions required")
    return found


def assert_not_null(connection):
    for table, columns in KEYS.items():
        values = dict(
            connection.execute(
                sa.text(
                    "SELECT a.attname,a.attnotnull FROM pg_attribute a JOIN pg_class c "
                    "ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
                    "WHERE n.nspname='retail' AND c.relname=:table "
                    "AND a.attnum>0 AND NOT a.attisdropped"
                ),
                {"table": table},
            ).all()
        )
        if any(values.get(column) is not True for column in columns):
            raise ValueError("complete tuple equivalence requires NOT NULL on every compared key")


def alter(connection, expressions, *, expected_revision="0019_dimension_initplans"):
    assert_target(connection, expected_revision=expected_revision)
    if set(expressions) != set(TABLES):
        raise ValueError("only the four fixed original policies may be altered")
    connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
    for table in TABLES:
        connection.exec_driver_sql(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ({expressions[table]})"
        )


def native_query(engine, scope, token, statement, parameters=None):
    started = perf_counter()
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as c, c.begin():
        c.exec_driver_sql("SET TRANSACTION READ ONLY")

        def remaining():
            value = 3000 - int((perf_counter() - started) * 1000)
            if value < 1:
                raise TimeoutError("native query exhausted three-second total budget")
            c.exec_driver_sql(f"SET LOCAL statement_timeout={value}")

        remaining()
        if tuple(c.exec_driver_sql("SELECT current_user,session_user").one()) != (
            "datapilot_reader",
            "datapilot_reader",
        ):
            raise AssertionError("native reader identity required; no SET ROLE/session simulation")
        if scope is not None:
            bind_reader_scope(c, scope, delegation=token)
        else:
            c.execute(
                sa.text("SELECT set_config('datapilot.identity_delegation',:token,true)"),
                {"token": token},
            )
        remaining()
        rows = [dict(r) for r in c.execute(statement, parameters or {}).mappings()]
        remaining()
        if scope is not None:
            verify_reader_scope(c, scope)
        remaining()
    return rows


def make_scopes(store, users, *, full_only=False, selected_names=None):
    catalog = load_catalog()
    result = []
    for name, org, filters in (
        ("full", "org_background", ()),
        ("east", "org_background", (DimensionFilter(dimension="region", values=("east",)),)),
        ("reference", "org_reference", ()),
        ("category", "org_reference", (DimensionFilter(dimension="category", values=("数码",)),)),
        (
            "multi",
            "org_reference",
            (
                DimensionFilter(dimension="region", values=("east",)),
                DimensionFilter(dimension="channel", values=("online",)),
                DimensionFilter(dimension="category", values=("数码",)),
            ),
        ),
        (
            "intersection",
            "org_reference",
            (
                DimensionFilter(dimension="region", values=("east", "west")),
                DimensionFilter(dimension="region", values=("east",)),
            ),
        ),
        (
            "empty_intersection",
            "org_reference",
            (
                DimensionFilter(dimension="region", values=("east",)),
                DimensionFilter(dimension="region", values=("west",)),
            ),
        ),
    ):
        if (full_only and name != "full") or (
            selected_names is not None and name not in selected_names
        ):
            continue
        username = "parent24-" + secrets.token_hex(8)
        scope = TrustedScope(
            principal_id=username,
            label="第24课原生父集合验证",
            org_id=org,
            metric_ids=frozenset(m.id for m in catalog.metrics),
            dimension_ids=frozenset(d.id for d in catalog.dimensions),
            mandatory_filters=filters,
        )
        store.create_organization(org, "隔离模拟企业")
        store.create_user(username, secrets.token_urlsafe(36))
        users.append(username)
        store.grant(username, scope, "analyst")
        result.append((name, scope, store.delegate(scope)))
    return result


def scoped_rows(reader, dataset, events, scopes):
    keys = sorted({(e.org_id, e.order_id) for e in events if e.org_id == "org_reference"})
    background = sorted(
        (r.org_id, r.id) for r in dataset.tables["orders"] if r.org_id == "org_background"
    )
    keys.extend(background[i * (len(background) - 1) // 15] for i in range(16))
    table = sa.table(
        "metric_events",
        *(
            sa.column(n)
            for n in (
                "org_id",
                "order_id",
                "channel_id",
                "region_id",
                "category",
                "occurred_at",
                "kind",
                "amount_cents",
            )
        ),
        schema="retail",
    )
    statement = sa.select(table).where(sa.tuple_(table.c.org_id, table.c.order_id).in_(keys))
    statement = statement.limit(501)
    output = {}

    def normalized(rows):
        return sorted(
            canonical_json({**r, "occurred_at": r["occurred_at"].astimezone(UTC).isoformat()})
            for r in rows
        )

    for name, scope, token in scopes:
        actual = native_query(reader, scope, token, statement)
        wanted = [
            {
                "org_id": e.org_id,
                "order_id": e.order_id,
                "channel_id": e.channel_id,
                "region_id": e.region_id,
                "category": e.category,
                "occurred_at": e.occurred_at,
                "kind": e.kind,
                "amount_cents": e.cents,
            }
            for e in events
            if (e.org_id, e.order_id) in keys
            and e.org_id == scope.org_id
            and all(
                getattr(
                    e,
                    {"region": "region_id", "channel": "channel_id", "category": "category"}[
                        f.dimension
                    ],
                )
                in f.values
                for f in scope.mandatory_filters
            )
        ]
        if len(actual) > 500 or normalized(actual) != normalized(wanted):
            raise AssertionError("native RLS event multiset differs from independent source")
        output[name] = {
            "reference_match": True,
            "rows": len(actual),
            "sha256": base.sha([x.decode() for x in normalized(actual)]),
        }
    return output


def authorization(reader, scope, tokens):
    result = {}
    statement = sa.text("SELECT org_id FROM retail.metric_events LIMIT 1")
    for name, token in tokens.items():
        if native_query(reader, None, token, statement):
            raise AssertionError("invalid capability revealed an event")
        try:
            native_query(reader, scope, token, sa.text("SELECT 1 AS value"))
        except SemanticError as error:
            if error.code not in {"database_scope_rejected", "database_scope_required"}:
                raise
        else:
            raise AssertionError("invalid capability passed binding")
        result[name] = "zero_events_and_fresh_binding_rejected"
    return result


def measure(reader, store, scopes, events, record, phase):
    catalog = load_catalog()
    lookup = {name: scope for name, scope, _ in scopes}
    # base.contexts' fixed requests, without creating any additional users.
    output = {}
    record[phase] = output
    for name, metric, grouped, scope_name in (
        ("net_channel_control", "net_sales", True, "full"),
        ("paid_count", "paid_order_count", False, "full"),
        ("east_refund", "refund_amount", False, "east"),
    ):
        scope = lookup[scope_name]
        request = {
            "catalog_version": catalog.version,
            "metrics": [metric],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "group_by": ["channel"] if grouped else [],
        }
        plan = prior.plan_query(prior.QueryRequest.model_validate(request), scope, catalog)
        token = store.delegate(scope)  # committed before execute_plan opens its reader snapshot
        reader._datapilot_delegation = token
        expected = product.oracle(events, plan, scope)
        output[name] = product.observe(
            lambda plan=plan, scope=scope: execute_plan(reader, plan, scope, catalog),
            expected,
            plan,
        )
        print(json.dumps({"case": name, **output[name]}), flush=True)
        prior.write_record(RESULT, record)
    return output


def validate_intent(intent):
    if (
        intent.get("database") != DATABASE
        or intent.get("port") != 55435
        or intent.get("before_sha256") != base.sha(intent.get("before"))
    ):
        raise ValueError("fixed target and exact original snapshot required for restoration")
    expressions = restore_expressions(intent["before"])
    if intent.get("restore_expressions") != expressions:
        raise ValueError("restore expressions differ from original policy snapshot")
    return expressions


def measure_comparison(reader, store, scopes, events, record, *, destination=None):
    """One previously failing whole two-period native product request, no repetitions."""
    catalog = load_catalog()
    scope = scopes[0][1]
    request = prior.QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["net_sales_change"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "comparison": {
                "basis": "previous_period",
                "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
            },
            "group_by": ["channel"],
        }
    )
    plan = prior.plan_query(request, scope, catalog)
    values = []
    for period in (request.period, request.comparison.period):
        reference = plan.model_copy(
            update={
                "request": request.model_copy(
                    update={
                        "metrics": ("net_sales",),
                        "period": period,
                    }
                )
            }
        )
        total = base.expected_rows(events, reference, scope, False)[0]
        groups = base.expected_rows(events, reference, scope, True)
        values.append(
            {
                "total": total["paid_cents"] - total["refund_cents"],
                "groups": {r["channel"]: r["paid_cents"] - r["refund_cents"] for r in groups},
            }
        )
    current, previous = values
    expected = {
        "total": current["total"] - previous["total"],
        "groups": {
            key: current["groups"].get(key, 0) - previous["groups"].get(key, 0)
            for key in sorted(set(current["groups"]) | set(previous["groups"]))
        },
    }
    record["comparison_oracle"] = {
        "per_period_net": values,
        "net_change": expected,
        "selection": request.model_dump(mode="json"),
    }
    reader._datapilot_delegation = store.delegate(scope)
    observation = product.observe(
        lambda: execute_plan(reader, plan, scope, catalog), expected, plan
    )
    record["candidate_comparison"] = observation
    prior.write_record(destination or RESULT, record)
    print(json.dumps({"case": "whole_change_channel_two_periods", **observation}), flush=True)
    return observation


def restore(owner, intent):
    expressions = validate_intent(intent)
    with owner.begin() as c:
        alter(c, expressions)
    with owner.begin() as c:
        after = snapshot(c)
    if after != intent["before"]:
        raise AssertionError("native committed-policy experiment did not restore exact state")
    intent["state"] = "restored_exact"
    intent["restored_at"] = datetime.now(UTC).isoformat()
    prior.write_record(INTENT, intent)
    return {
        "catalogs_exact": True,
        "facts_exact": True,
        "revision_indexes_acl_roles_exact": True,
        "before_sha256": intent["before_sha256"],
        "after_sha256": base.sha(after),
    }


def run(*, comparison_only=False):
    setup.inspect_container_topology()
    if INTENT.exists() or RESULT.exists():
        raise ValueError("native parent experiment evidence already exists; refuse overwrite")
    prepared_path = setup.DATA / "prepared24.json"
    prepared_bytes = prepared_path.read_bytes()
    prepared = json.loads(prepared_bytes)
    item = prepared["scales"]["large"]
    if item["database"] != DATABASE or prepared["port"] != 55435:
        raise ValueError("prepared target differs from fixed large database")
    dataset, _ = load_bundle(Path(item["bundle"]))
    events = build_events(dataset)
    engines = {r: setup.engine(r, DATABASE) for r in ("owner", "app", "reader")}
    users, intent, owns_intent = [], None, False
    record = {
        "method": "stage24-native-0019-parent-tuples-v1",
        "sources": sources(),
        "database": DATABASE,
        "port": 55435,
        "product_execute_plan": True,
        "timeout_ms": 3000,
        "no_model_provider_calls": True,
        "prepared_sha256": hashlib.sha256(prepared_bytes).hexdigest(),
        "started_at": datetime.now(UTC).isoformat(),
        "status": "running",
    }
    try:
        with engines["owner"].begin() as c:
            assert_target(c)
            assert_not_null(c)
            before = snapshot(c)
        if {table: before["facts"][table]["rows"] for table in RETAIL_TABLES} != (
            item["actual_table_counts"]
        ):
            raise ValueError("actual large facts differ from the fixed prepared import")
        originals = restore_expressions(before)
        intent = {
            "method": record["method"],
            "database": DATABASE,
            "port": 55435,
            "state": "intent_before_any_alter",
            "before": before,
            "before_sha256": base.sha(before),
            "restore_expressions": originals,
            "candidate_expressions": candidate_policies(),
            "sources": record["sources"],
        }
        INTENT.parent.mkdir(parents=True, exist_ok=True)
        with INTENT.open("xb") as f:
            f.write(canonical_json(intent))
            f.flush()
            prior.os.fsync(f.fileno())
        owns_intent = True
        store = IdentityStore(engines["app"])
        scopes = make_scopes(store, users, full_only=comparison_only)
        if not comparison_only:
            principal = scopes[2][1]
            expired, revoked = store.delegate(principal), store.delegate(principal)
            store.revoke_delegation(revoked)
            with engines["owner"].begin() as c:
                c.execute(
                    sa.update(delegations)
                    .where(delegations.c.token_sha256 == token_hash(expired))
                    .values(
                        created_at=sa.func.clock_timestamp() - sa.text("interval '2 minutes'"),
                        expires_at=sa.func.clock_timestamp() - sa.text("interval '1 minute'"),
                    )
                )
            invalid_tokens = {
                "missing": "",
                "invalid": "x" * 64,
                "expired": expired,
                "revoked": revoked,
            }
            record["baseline_scope_rows"] = scoped_rows(engines["reader"], dataset, events, scopes)
            record["baseline_authorization"] = authorization(
                engines["reader"], principal, invalid_tokens
            )
            measure(engines["reader"], store, scopes, events, record, "baseline_0019")
        prior.write_record(RESULT, record)
        # Durable restoration material is validated again immediately before commit.
        validate_intent(json.loads(INTENT.read_bytes()))
        with engines["owner"].begin() as c:
            assert_not_null(c)
            alter(c, candidate_policies())
        intent["state"] = "candidate_committed"
        prior.write_record(INTENT, intent)
        if comparison_only:
            observation = measure_comparison(engines["reader"], store, scopes, events, record)
            passed = (
                observation.get("status") == "ok" and observation.get("reference_match") is True
            )
        else:
            record["candidate_scope_rows"] = scoped_rows(engines["reader"], dataset, events, scopes)
            if record["candidate_scope_rows"] != record["baseline_scope_rows"]:
                raise AssertionError("tuple IN candidate changed scoped event multisets")
            record["candidate_authorization"] = authorization(
                engines["reader"], principal, invalid_tokens
            )
            measure(engines["reader"], store, scopes, events, record, "candidate_tuple_in")
            passed = all(
                x.get("status") == "ok" and x.get("reference_match") is True
                for x in record["candidate_tuple_in"].values()
            )
        record["status"] = (
            "native_candidate_passed"
            if passed
            else "native_candidate_resource_refused_not_approved"
        )
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = base.failure_metadata(error)
    finally:
        try:
            if owns_intent:
                record["restoration"] = restore(engines["owner"], intent)
            store = IdentityStore(engines["app"])
            for username in users:
                store.disable_user(username)
            record["test_users_disabled"] = len(users)
            record["prepared_unchanged"] = prepared_path.read_bytes() == prepared_bytes
        finally:
            record["finished_at"] = datetime.now(UTC).isoformat()
            prior.write_record(RESULT, record)
            for e in engines.values():
                e.dispose()
    return record


def main():
    global INTENT, RESULT
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run", action="store_true")
    mode.add_argument("--restore-only", action="store_true")
    mode.add_argument("--run-comparison", action="store_true")
    mode.add_argument("--restore-comparison-only", action="store_true")
    args = parser.parse_args()
    if args.run_comparison or args.restore_comparison_only:
        INTENT = OUT / "24-native-parent-comparison-intent.json"
        RESULT = OUT / "24-native-parent-comparison.json"
    if args.restore_only or args.restore_comparison_only:
        setup.inspect_container_topology()
        owner = setup.engine("owner", DATABASE)
        try:
            result = restore(owner, json.loads(INTENT.read_bytes()))
            print(json.dumps({"status": "restored_exact", **result}))
        finally:
            owner.dispose()
    else:
        result = run(comparison_only=args.run_comparison)
        print(json.dumps({"status": result["status"], "evidence": str(RESULT)}))
        if result["status"] == "failed":
            raise SystemExit(1)


if __name__ == "__main__":
    main()
