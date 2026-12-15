"""The native trial must refuse incomplete restoration material before any DDL."""

import importlib.util
from copy import deepcopy
from unittest.mock import MagicMock

import pytest

from scripts import verify_parent_sets24 as native


def intent_fixture():
    before = {"catalogs": {"policies": [
        {"table_name": table, "polname": "reader_delegation", "polcmd": "r",
         "polpermissive": True, "with_check": None, "expression": "original_" + table}
        for table in native.TABLES
    ]}}
    return {"database": native.DATABASE, "port": 55435, "before": before,
            "before_sha256": native.base.sha(before),
            "restore_expressions": native.restore_expressions(before)}


@pytest.mark.parametrize("mutation", ["wrong_target", "missing_policy", "altered_restore"])
def test_restore_refuses_invalid_original_material_before_connecting(mutation):
    intent = deepcopy(intent_fixture())
    if mutation == "wrong_target":
        intent["database"] = "datapilot"
    elif mutation == "missing_policy":
        intent["before"]["catalogs"]["policies"].pop()
        intent["before_sha256"] = native.base.sha(intent["before"])
    else:
        intent["restore_expressions"]["refunds"] = "true"
    owner = MagicMock()
    with pytest.raises(ValueError):
        native.restore(owner, intent)
    owner.begin.assert_not_called()


def test_recorded_restore_expressions_must_equal_the_complete_original_snapshot():
    intent = intent_fixture()
    assert native.validate_intent(intent) == intent["restore_expressions"]
    intent["before"]["catalogs"]["policies"][0]["expression"] = "changed_after_intent"
    with pytest.raises(ValueError, match="snapshot"):
        native.validate_intent(intent)


def load_migration():
    path = native.setup.ROOT / "migrations/versions/0020_parent_tuple_sets.py"
    spec = importlib.util.spec_from_file_location("parent_tuple_migration24", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_0020_upgrade_uses_exactly_the_policies_measured_by_native_reader():
    module = load_migration()
    assert module.policy_using(sets=True) == native.candidate_policies()
    assert module.KEY_COLUMNS == native.KEYS
    assert module.down_revision == "0019_dimension_initplans"


def test_0020_rejects_nullable_tuple_component_before_any_policy_mutation(monkeypatch):
    module = load_migration()
    connection = MagicMock()
    connection.scalar.return_value = "datapilot_owner"
    connection.execute.return_value.all.return_value = [("org_id", True), ("id", False)]
    monkeypatch.setattr(module.op, "get_bind", lambda: connection)
    with pytest.raises(RuntimeError, match="NOT NULL"):
        module.upgrade()
    connection.exec_driver_sql.assert_not_called()


def test_0020_rejects_nonowner_before_reading_or_mutating_policy(monkeypatch):
    module = load_migration()
    connection = MagicMock()
    connection.scalar.return_value = "datapilot_reader"
    monkeypatch.setattr(module.op, "get_bind", lambda: connection)
    with pytest.raises(RuntimeError, match="owner"):
        module.upgrade()
    connection.execute.assert_not_called()
    connection.exec_driver_sql.assert_not_called()


@pytest.mark.parametrize("mutation", ["missing", "expression", "roles", "table_owner"])
def test_0020_will_not_overwrite_a_changed_or_missing_0019_policy(monkeypatch, mutation):
    module = load_migration()
    rows = [{"relname": table, "polcmd": "r", "polpermissive": True, "no_check": True,
             "owner": "datapilot_owner", "expression": "original_" + table, "roles_match": True}
            for table in module.TABLES]
    monkeypatch.setattr(module, "EXPECTED_0019", {
        r["relname"]: module.hashlib.sha256(r["expression"].encode()).hexdigest() for r in rows
    })
    if mutation == "missing":
        rows.pop()
    elif mutation == "expression":
        rows[0]["expression"] = "true"
    elif mutation == "roles":
        rows[0]["roles_match"] = False
    else:
        rows[0]["owner"] = "someone_else"
    connection = MagicMock()
    connection.scalar.return_value = "datapilot_owner"
    connection.execute.return_value.mappings.return_value.all.return_value = rows
    monkeypatch.setattr(module.op, "get_bind", lambda: connection)
    monkeypatch.setattr(module, "assert_not_null", lambda c: None)
    with pytest.raises(RuntimeError, match="0019"):
        module.upgrade()
    assert not any(c.args[0].startswith("ALTER POLICY")
                   for c in connection.exec_driver_sql.call_args_list)
