"""Skip only redundant parent checks for trusted full-org scopes under strict FK contracts.

Future parent-policy/function/FK/role changes require review and a new schema head;
this proof does not authorize preserving the fast branch after adding restrictions.
"""
import hashlib

import sqlalchemy as sa
from alembic import op

revision = "0021_fullscope_fk_fastpath"
down_revision = "0020_parent_tuple_sets"
branch_labels = None
depends_on = None
TABLES = ("order_items", "payments", "payment_allocations", "refunds")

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

def _allowed(dimension, column):
    """Only built-in operators depend on the fact row; resolver runs in InitPlans."""
    values = f"(SELECT platform.reader_dimension_values(platform.reader_scope(),'{dimension}'))"
    return f"({values} IS NULL OR {values} ? {column})"


def schema20_policies():
    result = {}
    for table in TABLES:
        predicate = f"{table}.org_id=(SELECT platform.reader_scope()->>'org_id')"
        if table == "order_items":
            predicate += " AND " + _allowed("category", "category_snapshot")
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


def policies():
    output = {}
    for table, original in schema20_policies().items():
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


def _owner(connection):
    if connection.exec_driver_sql("SELECT current_user").scalar_one() != "datapilot_owner":
        raise RuntimeError("Fullscope FK migration requires datapilot_owner")


def contract_snapshot(connection):
    integrity = integrity_metadata(connection)
    policies = [dict(row) for row in connection.execute(sa.text(
        "SELECT c.relname AS table_name,p.polname,p.polcmd,p.polpermissive,p.polroles::text,"
        "pg_get_expr(p.polqual,p.polrelid,false) AS expression,"
        "pg_get_expr(p.polwithcheck,p.polrelid,false) AS with_check FROM pg_policy p "
        "JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
        "WHERE n.nspname='retail' ORDER BY c.relname,p.polname"
    )).mappings()]
    functions = [dict(row) for row in connection.execute(sa.text(
        "SELECT p.oid::regprocedure::text,pg_get_functiondef(p.oid) FROM pg_proc p "
        "JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='platform' "
        "ORDER BY p.oid::regprocedure::text"
    )).mappings()]
    return {"catalogs": {"policies": policies, "functions": functions}, "integrity": integrity}


def upgrade():
    connection = op.get_bind()
    _owner(connection)
    guard(contract_snapshot(connection))
    assert_no_orphans(connection)
    for table, expression in policies().items():
        connection.exec_driver_sql(
            f"ALTER POLICY reader_delegation ON retail.{table} USING ({expression})"
        )


def assert_no_orphans(connection):
    # Historical privileged trigger bypass does not automatically invalidate a
    # validated FK. Check committed data explicitly before enabling the shortcut.
    for child, parent, pairs in (
        ("order_items","orders",(("org_id","org_id"),("order_id","id"))),
        ("payments","orders",(("org_id","org_id"),("order_id","id"))),
        ("payment_allocations","order_items",
         (("org_id","org_id"),("order_item_id","id"),("order_id","order_id"))),
        ("refunds","order_items",
         (("org_id","org_id"),("order_item_id","id"),("order_id","order_id"))),
    ):
        joins = " AND ".join(f"child.{left}=parent.{right}" for left,right in pairs)
        orphan = connection.exec_driver_sql(
            f"SELECT EXISTS(SELECT 1 FROM retail.{child} child "
            f"LEFT JOIN retail.{parent} parent ON {joins} WHERE parent.org_id IS NULL)"
        ).scalar_one()
        if orphan:
            raise RuntimeError("Existing orphan row contradicts the fullscope FK proof")


def downgrade():
    raise RuntimeError(
        "Refusing automatic RLS policy overwrite; restore schema20 only through an "
        "explicitly verified operator snapshot and matching deployment head"
    )
