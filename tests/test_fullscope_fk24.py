"""Reject the concrete counterexamples to the schema21 authorization proof."""

import importlib.util
from copy import deepcopy
from unittest.mock import MagicMock

import pytest

from scripts import verify_fullscope_fk24 as trial


def migration():
    path = trial.native.setup.ROOT / "migrations/versions/0021_fullscope_fk_fastpath.py"
    spec = importlib.util.spec_from_file_location("fullscope_migration21", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def integrity(module):
    data = {"fks": [], "triggers": [], "roles": [], "write_acl": [], "memberships": [],
            "role_ids": [{"rolname": "datapilot_rls_view", "oid": "11"},
                         {"rolname": "datapilot_ingest", "oid": "12"}],
            "definers": [{"rolname": r, "signature": f} for r, f in (
                ("datapilot_reader", "platform.query_cache_source_fence(text)"),
                ("datapilot_reader", "platform.resolve_identity_delegation(text)"),
                ("datapilot_rls_view", "platform.resolve_identity_delegation(text)"))]}
    for name, (child, parent, definition) in module.REQUIRED_FKS.items():
        data["fks"].append({"conname": name, "child": child, "parent": parent,
                            "definition": definition, "convalidated": True, "conenforced": True,
                            "child_notnull": [True]*3, "parent_notnull": [True]*3})
        for relation, reference, function, trigger_type in (
            (child, parent, "RI_FKey_check_ins", 5),
            (child, parent, "RI_FKey_check_upd", 17),
            (parent, child, "RI_FKey_noaction_del", 9),
            (parent, child, "RI_FKey_noaction_upd", 17),
        ):
            data["triggers"].append({"conname": name, "relation": relation,
                "referenced_relation": reference, "function_name": function,
                "tgtype": trigger_type, "tgisinternal": True,
                "function_schema": "pg_catalog", "tgenabled": "O"})
    for role in ("datapilot_reader", "datapilot_rls_view"):
        data["roles"].append({"rolname": role, **{k: False for k in (
            "rolsuper", "rolbypassrls", "owner_set", "admin_set", "ingest_set", "app_set")}})
        for table in module.POLICY_HASHES:
            data["write_acl"].append({"rolname": role, "relname": table,
                                      "can_write": False, "owner": "datapilot_owner",
                                      "relrowsecurity": True})
    return data


def test_production_policies_match_native_trial_and_retain_exact_schema20_fallback():
    module = migration()
    assert module.policies() == trial.policies()
    assert module.schema20_policies() == trial.native.candidate_policies()
    assert module.REQUIRED_FKS == trial.REQUIRED_FKS
    assert module.FUNCTION_HASHES == trial.FUNCTION_HASHES
    assert module.down_revision == "0020_parent_tuple_sets"
    for table, expression in module.policies().items():
        assert expression.replace(f"({module.FULL} OR ", "", 1)[:-1] == (
            module.schema20_policies()[table]
        )


@pytest.mark.parametrize("counterexample", [
    "missing_fk", "wrong_org_tuple", "nullable", "not_validated", "not_enforced",
    "missing_trigger", "wrong_trigger_function", "wrong_trigger_relation", "disabled_trigger",
    "column_write", "bypass_rls", "role_upgrade", "extra_membership", "writable_definer",
])
def test_integrity_counterexamples_cannot_enable_fastpath(counterexample):
    module = migration()
    data = integrity(module)
    module.validate_integrity(data)
    if counterexample == "missing_fk":
        data["fks"].pop()
    elif counterexample == "wrong_org_tuple":
        data["fks"][0]["definition"] = "FOREIGN KEY(order_id) REFERENCES retail.orders(id)"
    elif counterexample == "nullable":
        data["fks"][0]["child_notnull"][0] = False
    elif counterexample == "not_validated":
        data["fks"][0]["convalidated"] = False
    elif counterexample == "not_enforced":
        data["fks"][0]["conenforced"] = False
    elif counterexample == "missing_trigger":
        data["triggers"].pop()
    elif counterexample == "wrong_trigger_function":
        data["triggers"][0]["function_name"] = "other_check"
    elif counterexample == "wrong_trigger_relation":
        data["triggers"][0]["referenced_relation"] = "retail.products"
    elif counterexample == "disabled_trigger":
        data["triggers"][0]["tgenabled"] = "D"
    elif counterexample == "column_write":
        data["write_acl"][0]["can_write"] = True
    elif counterexample == "bypass_rls":
        data["roles"][0]["rolbypassrls"] = True
    elif counterexample == "role_upgrade":
        data["roles"][0]["owner_set"] = True
    elif counterexample == "extra_membership":
        data["memberships"].append({"member": "datapilot_reader", "role": "some_role"})
    else:
        data["definers"].append({"rolname": "datapilot_reader", "signature": "public.write()"})
    with pytest.raises(ValueError):
        module.validate_integrity(data)


@pytest.mark.parametrize("orphan_at", range(4))
def test_historical_orphan_in_any_chain_stops_upgrade_before_first_policy_alter(
    monkeypatch, orphan_at
):
    module = migration()
    connection = MagicMock()
    results = []
    for index in range(orphan_at + 1):
        result = MagicMock()
        result.scalar_one.return_value = index == orphan_at
        results.append(result)
    connection.exec_driver_sql.side_effect = results
    monkeypatch.setattr(module.op, "get_bind", lambda: connection)
    monkeypatch.setattr(module, "_owner", lambda c: None)
    monkeypatch.setattr(module, "contract_snapshot", lambda c: {})
    monkeypatch.setattr(module, "guard", lambda before: None)
    with pytest.raises(RuntimeError, match="orphan"):
        module.upgrade()
    sql = [call.args[0] for call in connection.exec_driver_sql.call_args_list]
    assert len(sql) == orphan_at + 1
    assert all("child.org_id=parent.org_id" in statement for statement in sql)
    assert not any(statement.startswith("ALTER") for statement in sql)


def test_extra_parent_restriction_or_modified_scope_function_requires_new_review(monkeypatch):
    module = migration()
    before = {"integrity": integrity(module), "catalogs": {"policies": [], "functions": []}}
    expressions = {table: "audited_"+table for table in module.POLICY_HASHES}
    monkeypatch.setattr(module, "POLICY_HASHES", {
        table: module.hashlib.sha256(text.encode()).hexdigest()
        for table, text in expressions.items()
    })
    for table, expression in expressions.items():
        before["catalogs"]["policies"].extend([
            {"table_name": table, "polname": "reader_delegation", "expression": expression,
             "polroles": "{11}", "polpermissive": True, "polcmd": "r", "with_check": None},
            {"table_name": table, "polname": "trusted_ingest", "expression": "true",
             "polroles": "{12}", "polpermissive": True, "polcmd": "*", "with_check": "true"},
        ])
    functions = {name: "audited_"+name for name in module.FUNCTION_HASHES}
    monkeypatch.setattr(module, "FUNCTION_HASHES", {
        name: module.hashlib.sha256(code.encode()).hexdigest() for name, code in functions.items()
    })
    before["catalogs"]["functions"] = [{"oid": name, "pg_get_functiondef": code}
                                       for name, code in functions.items()]
    module.guard(before)
    extra = deepcopy(before)
    extra["catalogs"]["policies"].append({"table_name": "orders", "polname": "new_restriction"})
    with pytest.raises(ValueError, match="policy"):
        module.guard(extra)
    changed = deepcopy(before)
    changed["catalogs"]["functions"][0]["pg_get_functiondef"] += "changed"
    with pytest.raises(ValueError, match="function"):
        module.guard(changed)
