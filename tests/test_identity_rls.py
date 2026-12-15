"""Capability binding unit checks and non-destructive PostgreSQL RLS acceptance."""

from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from datapilot.identity.database import (
    bind_reader_scope,
    prepare_reader_delegation,
    verify_reader_scope,
)
from datapilot.semantic.catalog import digest, load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter, QueryRequest


class FakeConnection:
    def __init__(
        self, scope, *, role="datapilot_reader", readonly="on", isolation="repeatable read"
    ):
        self.engine = SimpleNamespace(_datapilot_delegation="x" * 43)
        self.resolved = {
            "scope": scope.model_dump(mode="json"),
            "scope_sha256": digest(scope),
            "role": "analyst",
        }
        self.settings = {
            "SELECT current_user": role,
            "SHOW transaction_read_only": readonly,
            "SHOW transaction_isolation": isolation,
        }
        self.calls = []

    def in_transaction(self):
        return True

    def exec_driver_sql(self, sql):
        self.calls.append((sql, None))
        return SimpleNamespace(scalar_one=lambda: self.settings[sql])

    def execute(self, sql, parameters=None):
        self.calls.append((str(sql), parameters))
        return SimpleNamespace(scalar_one=lambda: self.resolved)


def test_reader_binding_uses_parameterized_transaction_local_capability(gateway_scope):
    connection = FakeConnection(gateway_scope)
    seen = []
    connection.engine._datapilot_delegation = lambda scope: seen.append(scope) or "secret" * 8
    prepared = prepare_reader_delegation(connection.engine, gateway_scope)
    assert connection.calls == []
    bind_reader_scope(connection, gateway_scope, delegation=prepared)
    assert seen == [gateway_scope]
    statement, parameters = connection.calls[-2]
    assert "set_config" in statement and ", true)" in statement
    assert "secret" not in statement
    assert parameters == {"delegation": "secret" * 8}
    assert "resolve_identity_delegation" in connection.calls[-1][0]


def test_reader_binding_never_issues_capability_inside_snapshot(gateway_scope):
    connection = FakeConnection(gateway_scope)
    seen = []
    connection.engine._datapilot_delegation = lambda scope: seen.append(scope) or "x" * 43
    with pytest.raises(SemanticError) as error:
        bind_reader_scope(connection, gateway_scope)
    assert error.value.code == "database_scope_required"
    assert seen == []


def test_prepared_missing_capability_preserves_database_role_error(gateway_scope):
    connection = FakeConnection(gateway_scope, role="datapilot_owner")
    connection.engine._datapilot_delegation = None
    prepared = prepare_reader_delegation(connection.engine, gateway_scope)
    with pytest.raises(SemanticError) as error:
        bind_reader_scope(connection, gateway_scope, delegation=prepared)
    assert error.value.code == "database_role_mismatch"


def test_explicit_prepared_capability_does_not_fall_back_to_engine_token(gateway_scope):
    connection = FakeConnection(gateway_scope)
    with pytest.raises(SemanticError) as error:
        bind_reader_scope(connection, gateway_scope, delegation=None)
    assert error.value.code == "database_scope_required"


@pytest.mark.parametrize(
    "changes,code",
    [
        ({"role": "datapilot_owner"}, "database_role_mismatch"),
        ({"readonly": "off"}, "database_transaction_required"),
        ({"isolation": "read committed"}, "database_transaction_required"),
    ],
)
def test_reader_binding_rejects_privileged_or_wrong_transaction(gateway_scope, changes, code):
    connection = FakeConnection(gateway_scope, **changes)
    with pytest.raises(SemanticError) as error:
        bind_reader_scope(connection, gateway_scope)
    assert error.value.code == code
    assert not any("set_config" in sql for sql, _ in connection.calls)


@pytest.mark.parametrize("token", [None, "", "x" * 31, "x" * 4097, {"org_id": "org_reference"}])
def test_reader_binding_requires_internal_capability(gateway_scope, token):
    connection = FakeConnection(gateway_scope)
    connection.engine._datapilot_delegation = token
    with pytest.raises(SemanticError) as error:
        bind_reader_scope(connection, gateway_scope)
    assert error.value.code == "database_scope_required"


@pytest.mark.parametrize("change", ["null", "digest", "scope", "role", "viewer", "malformed"])
def test_reader_binding_rejects_unresolved_or_changed_scope(gateway_scope, change):
    connection = FakeConnection(gateway_scope)
    if change == "null":
        connection.resolved = None
    elif change == "digest":
        connection.resolved["scope_sha256"] = "0" * 64
    elif change == "scope":
        connection.resolved["scope"]["org_id"] = "org_background"
    elif change == "role":
        connection.resolved["role"] = "superuser"
    elif change == "viewer":
        connection.resolved["role"] = "viewer"
    else:
        connection.resolved["scope"] = {"org_id": "org_reference"}
    with pytest.raises(SemanticError) as error:
        verify_reader_scope(connection, gateway_scope)
    assert error.value.code == "database_scope_rejected"


@pytest.fixture(scope="module")
def rls_database(request):
    """Use the existing isolated dataset; never reset schemas or regenerate facts."""
    from datapilot.config import Settings
    from datapilot.identity.store import IdentityStore
    from datapilot.persistence.local import engine_for, local_url
    from datapilot.persistence.migrate import migrate

    settings = Settings(_env_file=Path(__file__).resolve().parents[1] / ".env")
    engines = {
        role: engine_for(local_url(settings, role, "datapilot_test"), pool_size=1, max_overflow=0)
        for role in ("owner", "app", "reader")
    }
    try:
        with engines["owner"].connect() as connection:
            assert connection.scalar(text("SELECT current_database()")) == "datapilot_test"
    except Exception:
        for engine in engines.values():
            engine.dispose()
        if request.config.getoption("--require-postgres"):
            pytest.fail("Required isolated PostgreSQL test target unavailable")
        pytest.skip("Prepared isolated PostgreSQL target required")
    try:
        migrate(settings, "datapilot_test")
        with engines["owner"].connect() as connection:
            sample = (
                connection.execute(
                    text(
                        "SELECT org_id,region_id,channel_id,category FROM retail.metric_events "
                        "ORDER BY org_id,region_id,channel_id,category LIMIT 1"
                    )
                )
                .mappings()
                .first()
            )
            assert sample, (
                "RLS acceptance requires the already imported reproducible retail dataset"
            )
        yield engines, IdentityStore(engines["app"]), dict(sample)
    finally:
        for engine in engines.values():
            engine.dispose()


def make_grant(database, base, *, filters=(), org_id=None):
    engines, store, sample = database
    name = "rls_" + uuid4().hex
    scope = base.model_copy(
        update={
            "principal_id": name,
            "org_id": org_id or sample["org_id"],
            "mandatory_filters": tuple(filters),
        }
    )
    store.create_organization(scope.org_id, "RLS acceptance organization")
    store.create_user(name, "RLS-acceptance-password-2026!")
    store.grant(name, scope)
    token = store.delegate(scope)
    engines["reader"]._datapilot_delegation = token
    return scope, token, name


@pytest.mark.postgres
def test_postgres_no_context_fake_claims_and_invalid_capability_return_no_rows(rls_database):
    reader = rls_database[0]["reader"]
    for delegation in (None, "unissued-capability" * 3):
        with reader.begin() as connection:
            for key, value in (
                ("org_id", "org_reference"),
                ("region", "east"),
                ("role", "org_admin"),
                ("scope_sha256", "0" * 64),
            ):
                connection.execute(
                    text("SELECT set_config(:name,:value,true)"),
                    {"name": "datapilot." + key, "value": value},
                )
            if delegation:
                connection.execute(
                    text("SELECT set_config('datapilot.identity_delegation',:value,true)"),
                    {"value": delegation},
                )
            assert connection.scalar(text("SELECT count(*) FROM retail.metric_events")) == 0


@pytest.mark.postgres
@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM retail.orders LIMIT 1",
        "SELECT * FROM retail.order_items LIMIT 1",
        "SELECT * FROM retail.payments LIMIT 1",
        "SELECT * FROM retail.payment_allocations LIMIT 1",
        "SELECT * FROM retail.refunds LIMIT 1",
        "SELECT * FROM platform.identity_users LIMIT 1",
        "SELECT * FROM platform.identity_delegations LIMIT 1",
        "SET ROLE datapilot_rls_view",
        "SET ROLE datapilot_owner",
    ],
)
def test_postgres_reader_cannot_bypass_analysis_view(rls_database, sql):
    with pytest.raises(DBAPIError) as error:
        with rls_database[0]["reader"].begin() as connection:
            connection.execute(text(sql))
    assert error.value.orig.sqlstate == "42501"


@pytest.mark.postgres
@pytest.mark.parametrize(
    "dimensions", [("region",), ("channel",), ("category",), ("region", "channel", "category")]
)
def test_postgres_view_enforces_dimension_intersection(rls_database, gateway_scope, dimensions):
    engines, _, sample = rls_database
    columns = {"region": "region_id", "channel": "channel_id", "category": "category"}
    filters = [
        DimensionFilter(dimension=name, values=(sample[columns[name]],)) for name in dimensions
    ]
    scope, _, _ = make_grant(rls_database, gateway_scope, filters=filters)
    expected_sql = "SELECT count(*),coalesce(sum(amount_cents),0) FROM retail.metric_events "
    expected_sql += "WHERE org_id=:org_id" + "".join(
        f" AND {columns[name]}=:{name}" for name in dimensions
    )
    with engines["owner"].connect() as connection:
        expected = tuple(
            connection.execute(
                text(expected_sql),
                {"org_id": scope.org_id} | {name: sample[columns[name]] for name in dimensions},
            ).one()
        )
    with engines["reader"].connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        with conn.begin():
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            bind_reader_scope(conn, scope)
            actual = tuple(
                conn.exec_driver_sql(
                    "SELECT count(*),coalesce(sum(amount_cents),0) FROM retail.metric_events"
                ).one()
            )
            orgs = conn.exec_driver_sql(
                "SELECT DISTINCT org_id FROM retail.metric_events"
            ).scalars()
            assert set(orgs) == {scope.org_id}
    assert actual == expected and actual[0] > 0


@pytest.mark.postgres
def test_postgres_pool_scope_a_b_a_and_rollback_cleanup(rls_database, gateway_scope):
    engines, _, _ = rls_database
    a, ta, _ = make_grant(rls_database, gateway_scope)
    b, tb, _ = make_grant(rls_database, gateway_scope, org_id="rls_empty_" + uuid4().hex[:12])
    reader = engines["reader"]
    for scope, token in ((a, ta), (b, tb), (a, ta)):
        reader._datapilot_delegation = token
        with pytest.raises(RuntimeError, match="rollback"):
            with reader.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
                with conn.begin():
                    conn.exec_driver_sql("SET TRANSACTION READ ONLY")
                    bind_reader_scope(conn, scope)
                    count = conn.exec_driver_sql(
                        "SELECT count(*) FROM retail.metric_events"
                    ).scalar_one()
                    assert bool(count) == (scope == a)
                    raise RuntimeError("rollback")
        with reader.begin() as conn:
            assert not conn.scalar(
                text("SELECT current_setting('datapilot.identity_delegation',true)")
            )
            assert conn.scalar(text("SELECT count(*) FROM retail.metric_events")) == 0


@pytest.mark.postgres
@pytest.mark.parametrize("reason", ["revoked", "expired", "membership", "user", "role"])
def test_postgres_old_delegation_fails_after_authorization_change(
    rls_database, gateway_scope, reason
):
    from datapilot.identity.passwords import token_hash

    engines, store, _ = rls_database
    scope, token, name = make_grant(rls_database, gateway_scope)
    if reason == "revoked":
        store.revoke_delegation(token)
    elif reason == "expired":
        with engines["owner"].begin() as conn:
            conn.execute(
                text(
                    "UPDATE platform.identity_delegations SET "
                    "created_at=clock_timestamp()-interval '6 minutes',"
                    "expires_at=clock_timestamp()-interval '2 minutes' WHERE token_sha256=:hash"
                ),
                {"hash": token_hash(token)},
            )
    elif reason == "membership":
        store.remove_membership(name, scope.org_id)
    elif reason == "user":
        store.disable_user(name)
    else:
        store.grant(name, scope, "viewer")
    with engines["reader"].connect().execution_options(isolation_level="REPEATABLE READ") as conn:
        with conn.begin():
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            with pytest.raises(SemanticError) as error:
                bind_reader_scope(conn, scope)
            assert error.value.code == "database_scope_rejected"
            assert (
                conn.exec_driver_sql("SELECT count(*) FROM retail.metric_events").scalar_one() == 0
            )


@pytest.mark.postgres
def test_postgres_ast_and_structured_execution_agree_under_rls(rls_database, gateway_scope):
    from datapilot.query.execute import execute_query
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.planner import plan_query

    engines, _, sample = rls_database
    scope, _, _ = make_grant(
        rls_database,
        gateway_scope,
        filters=[
            DimensionFilter(dimension="region", values=(sample["region_id"],)),
            DimensionFilter(dimension="category", values=(sample["category"],)),
        ],
    )
    request = QueryRequest.model_validate(
        {
            "catalog_version": load_catalog().version,
            "metrics": ["paid_amount"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        }
    )
    plan = plan_query(request, scope, load_catalog())
    structured = execute_plan(engines["reader"], plan, scope, load_catalog())
    ast = execute_query(
        engines["reader"],
        "SELECT coalesce(sum(amount_cents),0) AS paid FROM retail.metric_events "
        "WHERE kind='payment' AND occurred_at>='2026-08-31T16:00:00+00:00' "
        "AND occurred_at<'2026-09-30T16:00:00+00:00'",
        scope,
    )
    assert int(ast["rows"][0][0]) == structured["totals"]["paid_amount"]["value"]


@pytest.mark.postgres
def test_postgres_fresh_viewer_delegation_is_metadata_only(rls_database, gateway_scope):
    engines, store, _ = rls_database
    scope, _, name = make_grant(rls_database, gateway_scope)
    store.grant(name, scope, "viewer")
    token = store.delegate(scope)
    engines["reader"]._datapilot_delegation = token
    with engines["reader"].begin() as connection:
        resolved = connection.scalar(
            text("SELECT platform.resolve_identity_delegation(:token)"), {"token": token}
        )
        assert resolved["role"] == "viewer"
        connection.execute(
            text("SELECT set_config('datapilot.identity_delegation',:token,true)"), {"token": token}
        )
        assert connection.scalar(text("SELECT count(*) FROM retail.metric_events")) == 0


@pytest.mark.postgres
def test_postgres_maintenance_login_preserves_reference_view(rls_database):
    engines, _, _ = rls_database
    with engines["owner"].begin() as connection:
        assert connection.scalar(text("SELECT session_user")) == "datapilot_owner"
        assert connection.scalar(text("SELECT count(*) FROM retail.metric_events")) > 0
        view = connection.execute(
            text(
                "SELECT owner.rolname,c.reloptions FROM pg_class c "
                "JOIN pg_namespace n ON n.oid=c.relnamespace "
                "JOIN pg_roles owner ON owner.oid=c.relowner "
                "WHERE n.nspname='retail' AND c.relname='metric_events'"
            )
        ).one()
        assert view[0] == "datapilot_rls_view"
        assert set(view[1]) == {"security_barrier=true", "security_invoker=false"}


@pytest.mark.postgres
def test_postgres_reader_platform_surface_is_three_functions_and_no_tables(rls_database):
    reader = rls_database[0]["reader"]
    with reader.begin() as connection:
        functions = connection.execute(
            text(
                "SELECT p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace "
                "WHERE n.nspname='platform' "
                "AND has_function_privilege(current_user,p.oid,'EXECUTE')"
            )
        ).scalars()
        assert set(functions) == {
            "resolve_identity_delegation",
            "reader_scope",
            "reader_dimension_allowed",
        }
        readable_tables = connection.execute(
            text(
                "SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname='platform' AND c.relkind IN ('r','p','v','m') "
                "AND has_table_privilege(current_user,c.oid,'SELECT')"
            )
        ).scalars()
        assert list(readable_tables) == []
    for sql in ("SELECT platform.lock_data_epoch()", "SELECT platform.protect_finished_query()"):
        with pytest.raises(DBAPIError) as error:
            with reader.begin() as connection:
                connection.execute(text(sql))
        assert error.value.orig.sqlstate == "42501"


@pytest.mark.postgres
def test_postgres_callable_delegation_is_committed_before_both_reader_snapshots(
    rls_database, gateway_scope
):
    from datapilot.query.execute import execute_query
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.planner import plan_query

    engines, store, _ = rls_database
    scope, _, _ = make_grant(rls_database, gateway_scope)
    reader = engines["reader"]
    issued = []

    def provider(actual_scope):
        assert actual_scope == scope
        # This test's one-slot pool makes an existing reader checkout observable.
        assert reader.pool.checkedout() == 0
        token = store.delegate(actual_scope)
        issued.append(token)
        return token

    reader._datapilot_delegation = provider
    try:
        query = execute_query(reader, "SELECT count(*) AS n FROM retail.metric_events", scope)
        assert int(query["rows"][0][0]) > 0
        request = QueryRequest.model_validate(
            {
                "catalog_version": load_catalog().version,
                "metrics": ["paid_amount"],
                "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            }
        )
        result = execute_plan(
            reader, plan_query(request, scope, load_catalog()), scope, load_catalog()
        )
        assert result["totals"]["paid_amount"]["value"] >= 0
        assert len(issued) == 2 and issued[0] != issued[1]
    finally:
        del reader._datapilot_delegation
