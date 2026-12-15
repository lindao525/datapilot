"""Native large/schema20 full-scope FK proof trial, committed then exactly restored."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import sqlalchemy as sa

from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.passwords import token_hash
from datapilot.identity.store import IdentityStore
from datapilot.persistence.schema_identity import delegations
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.execute import execute_plan
from datapilot.semantic.models import QueryRequest
from datapilot.semantic.planner import plan_query

try:
    from scripts import benchmark_acceptance24 as product
    from scripts import verify_parent_sets24 as native
except ImportError:
    import benchmark_acceptance24 as product
    import verify_parent_sets24 as native

REVISION = "0020_parent_tuple_sets"
OUTPUT = native.OUT / "schema20/fullscope-fk-native24.json"
INTENT = native.OUT / "schema20/fullscope-fk-intent24.json"
FULL = "(SELECT platform.reader_scope()->'mandatory_filters' = '[]'::jsonb)"
POLICY_HASHES = {
    "order_items": "840e6cdc93018767c3d059d890afbaa8f9e5368817c34cd3ea0de3ec803fe590",
    "orders": "a56b391c10e11c4b17a53babe6630ef8690adffadb317dab6323d191fd6baaae",
    "payment_allocations": "f83bda7a43cb2accd3adaa860596ee729d78466d26c979eb438436bb44dc1011",
    "payments": "a303cfd87361525b54168d8ca86a3b3b090ef6e9757d3f7f3f0d238781efd0d7",
    "refunds": "f83bda7a43cb2accd3adaa860596ee729d78466d26c979eb438436bb44dc1011",
}
FUNCTION_HASHES = {
    "platform.query_cache_source_fence(text)": (
        "c5c1e70c611ea3b4277f120974c06319e8" "7e0f33a2d242e007ffdc74184e31d1"
    ),
    "platform.reader_dimension_values(jsonb,text)": (
        "4f73d5bea16b9278de953a2006cc4fe77" "dd17278a0560e700ad97b9b2603efde"
    ),
    "platform.reader_scope()": "1a3aa61d8dc8236a9650311daf23a3e521dab49d08ffa6410fb4840fdf67c918",
    "platform.resolve_identity_delegation(text)": (
        "68b12da532eb9ced3d6cc5598fa9194e3bc" "47a600151cc1a90d44d14f9fd7d29"
    ),
}
REQUIRED_FKS = {
    "fk_order_items_org_id_orders": (
        "retail.order_items",
        "retail.orders",
        "FOREIGN KEY (org_id, order_id) REFERENCES retail.orders(org_id, id)",
    ),
    "fk_payments_org_id_orders": (
        "retail.payments",
        "retail.orders",
        "FOREIGN KEY (org_id, order_id) REFERENCES retail.orders(org_id, id)",
    ),
    "fk_payment_allocations_org_id_order_items": (
        "retail.payment_allocations",
        "retail.order_items",
        "FOREIGN KEY (org_id, order_item_id, order_id) REFERENCES "
        "retail.order_items(org_id, id, order_id)",
    ),
    "fk_payment_allocations_org_id_payments": (
        "retail.payment_allocations",
        "retail.payments",
        "FOREIGN KEY (org_id, payment_id, order_id) REFERENCES "
        "retail.payments(org_id, id, order_id)",
    ),
    "fk_refunds_org_id_order_items": (
        "retail.refunds",
        "retail.order_items",
        "FOREIGN KEY (org_id, order_item_id, order_id) REFERENCES "
        "retail.order_items(org_id, id, order_id)",
    ),
    "fk_refunds_org_id_payments": (
        "retail.refunds",
        "retail.payments",
        "FOREIGN KEY (org_id, payment_id, order_id) REFERENCES "
        "retail.payments(org_id, id, order_id)",
    ),
    "fk_refunds_org_id_payment_allocations": (
        "retail.refunds",
        "retail.payment_allocations",
        "FOREIGN KEY (org_id, payment_id, order_item_id) REFERENCES "
        "retail.payment_allocations(org_id, payment_id, order_item_id)",
    ),
}


def policies():
    output = {}
    for table, original in native.candidate_policies().items():
        parent = (
            f"({table}.org_id,{table}.order_id) IN (SELECT o.org_id,o.id FROM retail.orders o)"
            if table in {"order_items", "payments"}
            else f"({table}.org_id,{table}.order_item_id,{table}.order_id) IN "
            "(SELECT i.org_id,i.id,i.order_id FROM retail.order_items i)"
        )
        suffix = " AND " + parent + ")"
        if not original.endswith(suffix):
            raise ValueError("unaltered original complete tuple parent predicate required")
        output[table] = original[: -len(suffix)] + f" AND ({FULL} OR {parent}))"
    return output


def integrity_metadata(c):
    c.exec_driver_sql("SET LOCAL search_path=pg_catalog")
    data = {}
    for name, sql in {
        "fks": "SELECT con.conname,con.conrelid::regclass::text AS child,"
        "con.confrelid::regclass::text AS parent,con.convalidated,con.conenforced,"
        "con.condeferrable,pg_get_constraintdef(con.oid) AS definition,"
        "ARRAY(SELECT a.attnotnull FROM unnest(con.conkey) k "
        "JOIN pg_attribute a ON a.attrelid=con.conrelid AND a.attnum=k) AS child_notnull,"
        "ARRAY(SELECT a.attnotnull FROM unnest(con.confkey) k "
        "JOIN pg_attribute a ON a.attrelid=con.confrelid AND a.attnum=k) AS parent_notnull "
        "FROM pg_constraint con JOIN pg_namespace n ON n.oid=con.connamespace "
        "WHERE n.nspname='retail' AND con.contype='f' ORDER BY con.conname",
        "triggers": "SELECT con.conname,t.tgname,t.tgenabled,t.tgisinternal,t.tgtype,"
        "t.tgrelid::regclass::text AS relation,"
        "t.tgconstrrelid::regclass::text AS referenced_relation,"
        "p.proname AS function_name,p.pronamespace::regnamespace::text AS function_schema "
        "FROM pg_trigger t JOIN pg_proc p ON p.oid=t.tgfoid "
        "JOIN pg_constraint con ON con.oid=t.tgconstraint "
        "JOIN pg_namespace n ON n.oid=con.connamespace WHERE n.nspname='retail' "
        "AND con.contype='f' ORDER BY con.conname,t.tgname",
        "roles": "SELECT rolname,rolsuper,rolbypassrls,rolcanlogin,"
        "pg_has_role(rolname,'datapilot_owner','SET') AS owner_set,"
        "pg_has_role(rolname,'datapilot_admin','SET') AS admin_set,"
        "pg_has_role(rolname,'datapilot_ingest','SET') AS ingest_set,"
        "pg_has_role(rolname,'datapilot_app','SET') AS app_set FROM pg_roles "
        "WHERE rolname IN ('datapilot_reader','datapilot_rls_view') ORDER BY rolname",
        "role_ids": "SELECT rolname,oid::text AS oid FROM pg_roles WHERE rolname IN "
        "('datapilot_rls_view','datapilot_ingest') ORDER BY rolname",
        "memberships": "SELECT roleid::regrole::text,member::regrole::text "
        "FROM pg_auth_members WHERE member IN ('datapilot_reader'::regrole::oid,"
        "'datapilot_rls_view'::regrole::oid) ORDER BY roleid,member",
        "write_acl": "SELECT r.rolname,c.relname,c.relowner::regrole::text AS owner,"
        "c.relrowsecurity,has_table_privilege(r.rolname,c.oid,"
        "'INSERT,UPDATE,DELETE,TRUNCATE,TRIGGER') OR has_any_column_privilege(r.rolname,c.oid,"
        "'INSERT,UPDATE') AS can_write FROM pg_roles r CROSS JOIN pg_class c "
        "JOIN pg_namespace n ON n.oid=c.relnamespace WHERE r.rolname IN "
        "('datapilot_reader','datapilot_rls_view') AND n.nspname='retail' AND c.relkind='r' "
        "ORDER BY r.rolname,c.relname",
        "definers": "SELECT r.rolname,p.oid::regprocedure::text AS signature FROM pg_roles r "
        "CROSS JOIN pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
        "WHERE r.rolname IN ('datapilot_reader','datapilot_rls_view') AND p.prosecdef "
        "AND n.nspname NOT IN ('pg_catalog','information_schema') "
        "AND has_function_privilege(r.rolname,p.oid,'EXECUTE') ORDER BY r.rolname,signature",
    }.items():
        data[name] = [dict(r) for r in c.execute(sa.text(sql)).mappings()]
    return data


def validate_integrity(data):
    fks = {r["conname"]: r for r in data["fks"]}
    for name, expected in REQUIRED_FKS.items():
        row = fks.get(name)
        if (
            row is None
            or tuple(row[k] for k in ("child", "parent", "definition")) != expected
            or not row["convalidated"]
            or not row["conenforced"]
            or not row["child_notnull"]
            or not all(row["child_notnull"])
            or not row["parent_notnull"]
            or not all(row["parent_notnull"])
        ):
            raise ValueError("exact enforced validated nonnull composite FK required")
        triggers = [r for r in data["triggers"] if r["conname"] == name]
        expected_triggers = {
            (row["child"],row["parent"],"RI_FKey_check_ins",5),
            (row["child"],row["parent"],"RI_FKey_check_upd",17),
            (row["parent"],row["child"],"RI_FKey_noaction_del",9),
            (row["parent"],row["child"],"RI_FKey_noaction_upd",17),
        }
        actual_triggers = {(r["relation"],r["referenced_relation"],r["function_name"],r["tgtype"])
                           for r in triggers}
        if (len(triggers) != 4 or actual_triggers != expected_triggers
                or any(r["tgenabled"] not in {"O", "A"} or not r["tgisinternal"]
                       or r["function_schema"] != "pg_catalog" for r in triggers)):
            raise ValueError(
                "all required FK constraint triggers must enforce ordinary transactions"
            )
    if len(data["roles"]) != 2 or any(
        any(
            r[k]
            for k in ("rolsuper", "rolbypassrls", "owner_set", "admin_set", "ingest_set", "app_set")
        )
        for r in data["roles"]
    ):
        raise ValueError("reader/view privilege escalation or RLS bypass forbidden")
    if any(
        r["can_write"]
        or r["owner"] != "datapilot_owner"
        or (r["relname"] in POLICY_HASHES and not r["relrowsecurity"])
        for r in data["write_acl"]
    ):
        raise ValueError("reader/view must not write or own the RLS-protected base tables")
    expected = {
        ("datapilot_reader", "platform.query_cache_source_fence(text)"),
        ("datapilot_reader", "platform.resolve_identity_delegation(text)"),
        ("datapilot_rls_view", "platform.resolve_identity_delegation(text)"),
    }
    if {(r["rolname"], r["signature"]) for r in data["definers"]} != expected:
        raise ValueError("unexpected callable security-definer path requires fresh safety review")
    if data["memberships"]:
        raise ValueError("reader/view must not acquire inherited or SET-role privilege paths")


def snapshot(c):
    before = native.snapshot(c, expected_revision=REVISION)
    before["integrity"] = integrity_metadata(c)
    return before


def guard(before):
    validate_integrity(before["integrity"])
    policies_seen = {}
    for row in before["catalogs"]["policies"]:
        if row["table_name"] in POLICY_HASHES:
            policies_seen[(row["table_name"], row["polname"])] = row
    if set(policies_seen) != {
        (t, p) for t in POLICY_HASHES for p in ("reader_delegation", "trusted_ingest")
    }:
        raise ValueError("complete frozen parent-policy set required; extra restriction unsafe")
    for (table, name), row in policies_seen.items():
        expected = (
            POLICY_HASHES[table]
            if name == "reader_delegation"
            else hashlib.sha256(b"true").hexdigest()
        )
        if hashlib.sha256(row["expression"].encode()).hexdigest() != expected:
            raise ValueError("parent policy differs from the frozen schema20 proof")
        role_ids = {r["rolname"]: r["oid"] for r in before["integrity"]["role_ids"]}
        role = "datapilot_rls_view" if name == "reader_delegation" else "datapilot_ingest"
        if (
            row["polroles"] != "{" + role_ids[role] + "}"
            or not row["polpermissive"]
            or row["polcmd"] != ("r" if name == "reader_delegation" else "*")
            or row["with_check"] != (None if name == "reader_delegation" else "true")
        ):
            raise ValueError("parent policy role/command/permissiveness differs from proof")
    functions = {r["oid"]: r["pg_get_functiondef"] for r in before["catalogs"]["functions"]}
    if any(
        hashlib.sha256(functions.get(name, "").encode()).hexdigest() != expected
        for name, expected in FUNCTION_HASHES.items()
    ):
        raise ValueError(
            "scope resolver/dimension/cache-fence function differs from audited source"
        )


def run():
    native.setup.inspect_container_topology()
    if INTENT.exists() or OUTPUT.exists():
        raise ValueError("fullscope experiment evidence already exists; refuse overwrite")
    setup = native.setup
    prepared_path = setup.DATA / "prepared24.json"
    prepared = prepared_path.read_bytes()
    item = json.loads(prepared)["scales"]["large"]
    dataset, _ = load_bundle(Path(item["bundle"]))
    events = build_events(dataset)
    engines = {r: setup.engine(r, native.DATABASE) for r in ("owner", "app", "reader")}
    users, intent, owns = [], None, False
    record = {
        "method": "native-schema20-fullscope-fk-fastpath-v1",
        "database": native.DATABASE,
        "revision_during_trial": REVISION,
        "budget_ms": 3000,
        "product_execute_plan": True,
        "started_at": datetime.now(UTC).isoformat(),
        "status": "running",
        "core_samples": [],
        "sources": {
            str(p.relative_to(setup.ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in (
                Path(__file__),
                Path(native.__file__),
                setup.ROOT / "src/datapilot/semantic/execute.py",
            )
        },
    }
    try:
        with engines["owner"].begin() as c:
            before = snapshot(c)
        guard(before)
        if {t: before["facts"][t]["rows"] for t in native.RETAIL_TABLES} != item[
            "actual_table_counts"
        ]:
            raise ValueError("live fact counts differ from the frozen large import")
        intent = {
            "database": native.DATABASE,
            "port": 55435,
            "state": "before_alter",
            "before": before,
            "before_sha256": native.base.sha(before),
            "restore_expressions": native.restore_expressions(before),
            "candidate_expressions": policies(),
            "sources": record["sources"],
        }
        INTENT.parent.mkdir(parents=True, exist_ok=True)
        with INTENT.open("xb") as f:
            f.write(native.canonical_json(intent))
            f.flush()
            native.prior.os.fsync(f.fileno())
        owns = True
        store = IdentityStore(engines["app"])
        scopes = native.make_scopes(
            store, users, selected_names={"full", "east", "category", "empty_intersection"}
        )
        record["baseline_scope_rows"] = native.scoped_rows(
            engines["reader"], dataset, events, scopes
        )
        native.validate_intent(json.loads(INTENT.read_bytes()))
        with engines["owner"].begin() as c:
            native.alter(c, policies(), expected_revision=REVISION)
        intent["state"] = "candidate_committed"
        native.prior.write_record(INTENT, intent)
        record["candidate_scope_rows"] = native.scoped_rows(
            engines["reader"], dataset, events, scopes
        )
        if record["candidate_scope_rows"] != record["baseline_scope_rows"]:
            raise AssertionError("fullscope fastpath changed a scoped event multiset")
        full = next(s for name, s, _ in scopes if name == "full")
        expired, revoked = store.delegate(full), store.delegate(full)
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
        record["candidate_authorization"] = native.authorization(
            engines["reader"],
            full,
            {"missing": "", "invalid": "x" * 64, "expired": expired, "revoked": revoked},
        )
        catalog = load_catalog()
        for round_number in (1, 2):
            for name, metric, grouped in (
                ("paid_count", "paid_order_count", False),
                ("net_channel_control", "net_sales", True),
            ):
                request = QueryRequest.model_validate(
                    {
                        "catalog_version": catalog.version,
                        "metrics": [metric],
                        "group_by": ["channel"] if grouped else [],
                        "period": {
                            "kind": "calendar_month",
                            "start": "2026-09-01",
                            "end": "2026-10-01",
                        },
                    }
                )
                plan = plan_query(request, full, catalog)
                engines["reader"]._datapilot_delegation = store.delegate(full)
                observed = product.observe(
                    lambda plan=plan: execute_plan(engines["reader"], plan, full, catalog),
                    product.oracle(events, plan, full),
                    plan,
                )
                record["core_samples"].append({"case": name, "round": round_number, **observed})
                native.prior.write_record(OUTPUT, record)
                print(json.dumps(record["core_samples"][-1]), flush=True)
        native.measure_comparison(
            engines["reader"], store, [("full", full, "")], events, record, destination=OUTPUT
        )
        record["status"] = (
            "candidate_passed"
            if all(
                x.get("reference_match") is True and x.get("status") == "ok"
                for x in record["core_samples"] + [record["candidate_comparison"]]
            )
            else "candidate_resource_refused"
        )
    except Exception as error:
        record["status"] = "failed"
        record["failure"] = native.base.failure_metadata(error)
    finally:
        try:
            if owns:
                native.validate_intent(intent)
                with engines["owner"].begin() as c:
                    native.alter(c, intent["restore_expressions"], expected_revision=REVISION)
                with engines["owner"].begin() as c:
                    after = snapshot(c)
                if after != before:
                    raise AssertionError("exact schema20 restore failed")
                intent["state"] = "restored_exact"
                native.prior.write_record(INTENT, intent)
                record["restoration"] = {
                    "exact": True,
                    "before_sha256": native.base.sha(before),
                    "after_sha256": native.base.sha(after),
                }
            for username in users:
                IdentityStore(engines["app"]).disable_user(username)
            record["prepared_unchanged"] = prepared_path.read_bytes() == prepared
        finally:
            record["finished_at"] = datetime.now(UTC).isoformat()
            native.prior.write_record(OUTPUT, record)
            for e in engines.values():
                e.dispose()
    return record


if __name__ == "__main__":
    result = run()
    print(json.dumps({"status": result["status"], "evidence": str(OUTPUT)}))
    if result["status"] == "failed":
        raise SystemExit(1)
