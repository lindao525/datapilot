"""Regression checks for the isolated 24 runner, without any database fixture."""

import importlib.util
import json
import re
from unittest.mock import MagicMock, patch

import pytest
import sqlalchemy as sa
from sqlalchemy.dialects.postgresql.psycopg import dialect

from datapilot.semantic.errors import SemanticError
from scripts import verify_query_performance24 as trial


def explain_fixture():
    connection = MagicMock()
    connection.dialect = dialect()
    connection.exec_driver_sql.return_value.scalar_one.return_value = [
        {"Plan": {"Node Type": "Result", "Actual Rows": 1}}
    ]
    statement = sa.select(sa.column("region")).where(
        sa.column("region").in_(sa.bindparam("regions", expanding=True))
    )
    return connection, statement


def test_explain_expanding_binds_stay_bound_and_authorization_is_rechecked():
    connection, statement = explain_fixture()
    scope = object()
    with patch.object(trial.rls, "identity") as identity, patch.object(
        trial, "verify_reader_scope"
    ) as verify:
        result, _ = trial.query(connection, scope, "private-delegation", statement,
                                {"regions": ["east", "west"]}, explain=True, analyze=True)
    calls = [c for c in connection.exec_driver_sql.call_args_list
             if c.args[0].startswith("EXPLAIN")]
    assert len(calls) == 1
    sql, parameters = calls[0].args
    assert set(parameters.values()) == {"east", "west"}
    assert "east" not in sql and "west" not in sql and "private-delegation" not in sql
    identity.assert_called_once_with(connection, "datapilot_reader")
    assert verify.call_args_list == [((connection, scope),), ((connection, scope),)]
    assert result["plan"][0]["Plan"]["Actual Rows"] == 1


def test_explain_does_not_publish_a_result_after_final_scope_expiry():
    connection, statement = explain_fixture()
    failure = SemanticError("database_scope_rejected", "expired", status=403)
    with patch.object(trial.rls, "identity"), patch.object(
        trial, "verify_reader_scope", side_effect=[None, failure]
    ), pytest.raises(SemanticError, match="expired"):
        trial.query(connection, object(), "private-delegation", statement,
                    {"regions": ["east"]}, explain=True, analyze=True)
    assert connection.begin_nested.return_value.__exit__.call_args.args[0] is SemanticError


def test_explain_cancellation_reaches_savepoint_and_preserves_sqlstate():
    connection, statement = explain_fixture()

    class Cancelled(Exception):
        sqlstate = "57014"

    failure = sa.exc.OperationalError("fixed query", {}, Cancelled("timeout"))

    def execute(sql, *args):
        if sql.startswith("EXPLAIN"):
            raise failure
        return MagicMock()

    connection.exec_driver_sql.side_effect = execute
    with patch.object(trial.rls, "identity"), patch.object(trial, "verify_reader_scope"):
        observation, result = trial.bench.observed_call(lambda: trial.query(
            connection, object(), "private-delegation", statement,
            {"regions": ["east"]}, explain=True, analyze=True
        ))
    assert result is None
    assert observation["sqlstate"] == "57014"
    assert observation["right_censored"] is True
    assert observation["budget_ms"] == 3000
    caught = connection.begin_nested.return_value.__exit__.call_args.args[0]
    assert caught is sa.exc.OperationalError


@pytest.mark.parametrize("budget_ms", [0, -1, 3001, 20000])
def test_acceptance_query_cannot_increase_or_disable_three_second_budget(budget_ms):
    connection, statement = explain_fixture()
    with pytest.raises(ValueError, match="three seconds"):
        trial.query(connection, object(), "private-delegation", statement,
                    {"regions": ["east"]}, explain=True, budget_ms=budget_ms)
    connection.begin_nested.assert_not_called()


def load_candidate_migration():
    path = trial.ROOT / "migrations/versions/0019_dimension_initplans.py"
    spec = importlib.util.spec_from_file_location("candidate_migration24", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_candidate_migration_matches_the_actually_measured_policy_and_helper():
    migration = load_candidate_migration()

    def normalize(sql):
        return " ".join(re.sub(r"--[^\n]*", "", sql).split())

    assert normalize(migration.FUNCTION_SQL) == normalize(trial.FUNCTION_SQL)
    assert migration._policies(intersections=True) == trial.candidate_policies()
    assert migration.down_revision == "0018_deployment_gate"


@pytest.mark.parametrize("role", ["datapilot_reader", "datapilot_app", "datapilot_rls_view"])
def test_candidate_migration_rejects_untrusted_ddl_identity_before_any_mutation(role):
    migration = load_candidate_migration()
    operations = MagicMock()
    operations.get_bind.return_value.scalar.return_value = role
    with patch.object(migration, "op", operations), pytest.raises(RuntimeError, match="owner"):
        migration.upgrade()
    operations.execute.assert_not_called()
    operations.create_index.assert_not_called()


def test_failed_atomic_checkpoint_keeps_prior_case_and_cleans_temporary_file(tmp_path):
    path = tmp_path / "24-atomic-record.json"
    with patch.object(trial.bench, "safe_path", side_effect=lambda p: p):
        trial.write_record(path, {"completed_cases": 1})
        with patch.object(trial.os, "replace", side_effect=OSError("interrupted")), pytest.raises(
            OSError, match="interrupted"
        ):
            trial.write_record(path, {"completed_cases": 2})
    assert json.loads(path.read_bytes()) == {"completed_cases": 1}
    assert list(tmp_path.glob("*.tmp")) == []
