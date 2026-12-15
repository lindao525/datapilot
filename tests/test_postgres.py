from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from pathlib import Path
from threading import Barrier

import pytest
from pydantic import SecretStr
from sqlalchemy import insert, select, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.sql.dml import Insert

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.persistence.importer import import_bundle, verify_rows
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.migrate import migrate
from datapilot.persistence.reference_sql import verify_references
from datapilot.persistence.schema_v1 import runtime_events
from datapilot.persistence.statistics import analyze_retail
from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.query.execute import execute_query
from datapilot.query.policy import QueryLimits
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter

pytestmark = pytest.mark.postgres
PROJECT_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def postgres(request):
    bootstrap = Settings(_env_file=None, data_dir=PROJECT_ROOT / "data", environment="test")
    settings = Settings(
        _env_file=None,
        data_dir=bootstrap.data_dir,
        environment="test",
        auth_mode="database",
        database_enabled=True,
        database_url=SecretStr(
            local_url(bootstrap, "app", "datapilot_test").render_as_string(hide_password=False)
        ),
        analytics_database_url=SecretStr(
            local_url(bootstrap, "reader", "datapilot_test").render_as_string(hide_password=False)
        ),
        semantic_access_file=bootstrap.data_dir / "secrets/semantic-access.json",
    )
    engines = {
        role: engine_for(local_url(settings, role, "datapilot_test"))
        for role in ("owner", "ingest", "reader", "app")
    }
    try:
        with engines["owner"].connect() as connection:
            assert connection.scalar(text("SELECT current_database()")) == "datapilot_test"
    except Exception:
        for engine in engines.values():
            engine.dispose()
        if request.config.getoption("--require-postgres"):
            pytest.fail("Required isolated PostgreSQL test target unavailable")
        pytest.skip(
            "Run database preparation and use --require-postgres for integration acceptance"
        )
    try:
        # This is the only reset path: the actual connected DB is checked before DDL.
        with engines["owner"].begin() as connection:
            if connection.scalar(text("SELECT current_database()")) != "datapilot_test":
                raise RuntimeError("Refusing test reset outside datapilot_test")
            connection.execute(text("DROP SCHEMA IF EXISTS retail CASCADE"))
            connection.execute(text("DROP SCHEMA IF EXISTS platform CASCADE"))
            connection.execute(text("CREATE SCHEMA retail AUTHORIZATION datapilot_owner"))
            connection.execute(text("CREATE SCHEMA platform AUTHORIZATION datapilot_owner"))
        migrate(settings, "datapilot_test")
        directory = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
        dataset, _ = load_bundle(directory)
        original_execute = Connection.execute

        def interrupt_import(connection, statement, *args, **kwargs):
            if isinstance(statement, Insert) and statement.table.name == "refunds":
                raise RuntimeError("injected interruption late in import")
            return original_execute(connection, statement, *args, **kwargs)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(Connection, "execute", interrupt_import)
            with pytest.raises(RuntimeError, match="injected"):
                import_bundle(engines["ingest"], directory)
        with engines["owner"].connect() as connection:
            assert connection.scalar(text("SELECT count(*) FROM retail.organizations")) == 0
            assert connection.scalar(text("SELECT count(*) FROM platform.import_batches")) == 0
            assert connection.scalar(text("SELECT count(*) FROM retail._pending_checks")) == 0
        result = import_bundle(engines["ingest"], directory)
        assert result["status"] == "imported"
        analyze_retail(engines["owner"])
        from datapilot.identity.store import IdentityStore
        from datapilot.semantic.catalog import digest

        identity = IdentityStore(engines["app"])
        usernames, granted = {}, {}

        def authorize(scope):
            """Provision only the exact scope requested by this isolated test."""
            principal = scope.principal_id
            if principal not in usernames:
                username = "postgres-" + sha256(principal.encode()).hexdigest()[:40]
                identity.create_user(username, "isolated-test-password-19")
                usernames[principal] = username
            binding = (principal, scope.org_id)
            if granted.get(binding) != digest(scope):
                identity.create_organization(scope.org_id, scope.org_id)
                identity.grant(usernames[principal], scope, "analyst")
                granted[binding] = digest(scope)
            identity.authorize_scope(scope)
            return scope

        # Delegate performs a fresh real authorization; it never provisions claims.
        engines["reader"]._datapilot_delegation = identity.delegate
        yield {
            "settings": settings,
            "engines": engines,
            "directory": directory,
            "dataset": dataset,
            "late_import_rollback_verified": True,
            "authorize": authorize,
            "identity": identity,
        }
    finally:
        for engine in engines.values():
            engine.dispose()


def test_real_atomic_import_readback_and_idempotency(postgres):
    assert postgres["late_import_rollback_verified"]
    result = import_bundle(postgres["engines"]["ingest"], postgres["directory"])
    assert result["status"] == "already_imported"
    assert result["row_counts"]["orders"] == 1009
    with postgres["engines"]["owner"].connect() as connection:
        assert verify_rows(connection, postgres["dataset"])["payment_allocations"] == 4227
        assert connection.scalar(text("SELECT count(*) FROM retail._pending_checks")) == 0


def test_postgresql_references_match_handwritten_and_python_results(postgres):
    # Independent owner-side facts are the reference, not a user-scoped query.
    result = verify_references(postgres["engines"]["owner"], postgres["dataset"])
    assert result["case_count"] == 10
    assert result["dimension_checks"] == 2
    assert result["session_timezone_independent"]


@pytest.mark.parametrize(
    "role,sql,force_read_write",
    [
        ("reader", "UPDATE retail.products SET name='denied' WHERE false", False),
        ("reader", "UPDATE retail.products SET name='denied' WHERE false", True),
        ("reader", "CREATE TEMP TABLE denied_temp(id int)", True),
        ("reader", "SELECT * FROM platform.runtime_events", True),
        ("reader", "SET ROLE datapilot_owner", True),
        ("app", "SELECT * FROM retail.orders", False),
        ("app", "CREATE TABLE public.denied_table(id int)", False),
        ("ingest", "DELETE FROM retail.orders WHERE false", False),
    ],
)
def test_least_privilege_refusals(postgres, role, sql, force_read_write):
    with pytest.raises(DBAPIError) as error:
        with postgres["engines"][role].begin() as connection:
            if force_read_write:
                connection.execute(text("SET TRANSACTION READ WRITE"))
            connection.execute(text(sql))
    assert error.value.orig.sqlstate in ("42501", "25006")


@pytest.mark.parametrize(
    "sql,sqlstate",
    [
        (
            "UPDATE retail.order_items SET unit_price_cents=-1 "
            "WHERE org_id='org_reference' AND id='ref-a-item-1'",
            "23514",
        ),
        (
            "UPDATE retail.order_items SET org_id='org_background' "
            "WHERE org_id='org_reference' AND id='ref-a-item-1'",
            "23503",
        ),
        (
            "UPDATE retail.payment_allocations SET amount_cents=4001 "
            "WHERE org_id='org_reference' AND id='ref-a-pay-1-allocation-1'",
            "23514",
        ),
        (
            "UPDATE retail.refunds SET amount_cents=4001 "
            "WHERE org_id='org_reference' AND id='ref-a-refund-1'",
            "23514",
        ),
        (
            "UPDATE retail.orders SET status='cancelled' "
            "WHERE org_id='org_reference' AND id='ref-b'",
            "23514",
        ),
        (
            "UPDATE retail.orders SET item_total_cents=item_total_cents+1 "
            "WHERE org_id='org_reference' AND id='ref-a'",
            "23514",
        ),
    ],
)
def test_database_constraints_reject_invalid_changes_on_commit(postgres, sql, sqlstate):
    with pytest.raises(IntegrityError) as error:
        with postgres["engines"]["owner"].begin() as connection:
            connection.execute(text(sql))
    assert error.value.orig.sqlstate == sqlstate


def test_platform_write_and_pool_rollback(postgres):
    engine = postgres["engines"]["app"]
    with engine.connect() as connection:
        connection.execute(insert(runtime_events).values(kind="pool_rollback_probe", details={}))
        # Deliberately leave the implicit transaction uncommitted.
    with engine.begin() as connection:
        assert (
            connection.scalar(
                select(runtime_events.c.id).where(runtime_events.c.kind == "pool_rollback_probe")
            )
            is None
        )
        connection.execute(
            insert(runtime_events).values(
                kind="integration_verified", details={"scope": "isolated_test"}
            )
        )
    with engine.connect() as connection:
        assert (
            connection.scalar(
                select(runtime_events.c.id).where(runtime_events.c.kind == "integration_verified")
            )
            is not None
        )


def test_immediate_constraint_mode_cannot_check_only_pre_write_state(postgres):
    with pytest.raises(IntegrityError) as error:
        with postgres["engines"]["owner"].begin() as connection:
            connection.execute(text("SET CONSTRAINTS ALL IMMEDIATE"))
            connection.execute(
                text(
                    "UPDATE retail.refunds SET amount_cents=4001 "
                    "WHERE org_id='org_reference' AND id='ref-a-refund-1'"
                )
            )
    assert error.value.orig.sqlstate == "23514"


def test_concurrent_refunds_cannot_jointly_exceed_allocation(postgres):
    engine = postgres["engines"]["owner"]
    barrier = Barrier(2)

    def attempt(number):
        barrier.wait(timeout=10)
        try:
            with engine.begin() as connection:
                connection.execute(
                    text("""
                    INSERT INTO retail.refunds(org_id,id,order_id,payment_id,order_item_id,status,
                      amount_cents,attempted_at,succeeded_at,reason)
                    VALUES ('org_reference',:id,'ref-a','ref-a-pay-1','ref-a-item-1','succeeded',
                      2000,'2026-09-16T00:00:00Z','2026-09-16T00:00:00Z','return')
                """),
                    {"id": f"concurrency-refund-{number}"},
                )
            return "committed"
        except IntegrityError as error:
            assert error.orig.sqlstate == "23514"
            return "rejected"

    try:
        with ThreadPoolExecutor(max_workers=2) as executor:
            assert sorted(executor.map(attempt, [1, 2])) == ["committed", "rejected"]
        with engine.connect() as connection:
            assert (
                connection.scalar(
                    text(
                        "SELECT sum(amount_cents) FROM retail.refunds "
                        "WHERE org_id='org_reference' AND payment_id='ref-a-pay-1' "
                        "AND order_item_id='ref-a-item-1' AND status='succeeded'"
                    )
                )
                == 3000
            )
    finally:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "DELETE FROM retail.refunds "
                    "WHERE id IN ('concurrency-refund-1','concurrency-refund-2')"
                )
            )


def test_migration_repeat_and_role_flags(postgres):
    migrate(postgres["settings"], "datapilot_test")
    migrate(postgres["settings"], "datapilot_test")
    with postgres["engines"]["reader"].connect() as connection:
        flags = connection.execute(
            text(
                "SELECT rolsuper,rolcreatedb,rolcreaterole,rolbypassrls "
                "FROM pg_roles WHERE rolname=current_user"
            )
        ).one()
        assert flags == (False, False, False, False)
        assert connection.scalar(text("SHOW default_transaction_read_only")) == "on"
    with postgres["engines"]["owner"].connect() as connection:
        assert (
            connection.scalar(text("SELECT version_num FROM platform.alembic_version"))
            == "0014_identity_reader_access"
        )


def semantic_context():
    from datapilot.semantic.catalog import load_catalog
    from datapilot.semantic.models import TrustedScope

    catalog = load_catalog()
    scope = TrustedScope(
        principal_id="postgres-reference",
        label="参考组织范围",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(item.id for item in catalog.dimensions),
    )
    return catalog, scope


def test_semantic_compiler_matches_all_metric_units_and_contributions(postgres):
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.models import QueryRequest
    from datapilot.semantic.planner import plan_query

    catalog, scope = semantic_context()
    postgres["authorize"](scope)
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": [metric.id for metric in catalog.metrics],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "comparison": {
                "basis": "previous_period",
                "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
            },
            "group_by": ["channel"],
        }
    )
    result = execute_plan(
        postgres["engines"]["reader"], plan_query(request, scope, catalog), scope, catalog
    )
    assert result["totals"]["paid_amount"] == {
        "value": 43000,
        "unit": "CNY_cent",
        "unavailable_reason": None,
    }
    assert result["totals"]["refund_amount"]["value"] == 18000
    assert result["totals"]["net_sales"]["value"] == 25000
    assert result["totals"]["paid_order_count"]["value"] == 4
    assert result["totals"]["paid_aov"]["value"] == "107.50"
    assert result["totals"]["net_sales_change"]["value"] == -22000
    assert result["totals"]["net_sales_growth"]["value"] == "-0.468085"
    rows = {row["dimensions"]["channel"]: row["values"] for row in result["rows"]}
    assert rows["store"]["net_sales_contribution"]["value"] == "1.045455"
    assert rows["mall"]["net_sales_contribution"]["value"] == "-0.363636"
    assert rows["mall"]["net_sales_growth"]["value"] is None
    assert rows["mall"]["net_sales_growth"]["unavailable_reason"] == "non_positive_baseline"
    assert sum(row["net_sales_change"]["value"] for row in rows.values()) == -22000
    assert not result["truncated"]


def test_semantic_distinct_count_total_is_not_sum_of_category_counts(postgres):
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.models import QueryRequest
    from datapilot.semantic.planner import plan_query

    catalog, scope = semantic_context()
    postgres["authorize"](scope)
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["paid_order_count", "paid_aov"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "group_by": ["category"],
        }
    )
    result = execute_plan(
        postgres["engines"]["reader"], plan_query(request, scope, catalog), scope, catalog
    )
    assert result["totals"]["paid_order_count"]["value"] == 4
    assert sum(row["values"]["paid_order_count"]["value"] for row in result["rows"]) == 5


def test_semantic_mandatory_region_is_applied_to_database_query(postgres):
    from datapilot.datasets.generate import local_time
    from datapilot.datasets.reference import Period, build_events, selected, summarize
    from datapilot.semantic.errors import SemanticError
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.models import DimensionFilter, QueryRequest
    from datapilot.semantic.planner import plan_query

    catalog, scope = semantic_context()
    scope = scope.model_copy(
        update={
            "org_id": "org_background",
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    postgres["authorize"](scope)
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["paid_amount", "refund_amount", "net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        }
    )
    actual = execute_plan(
        postgres["engines"]["reader"], plan_query(request, scope, catalog), scope, catalog
    )
    expected = summarize(
        selected(
            build_events(postgres["dataset"]),
            Period(local_time("2026-09-01"), local_time("2026-10-01")),
            "org_background",
            region_id="east",
        )
    )
    assert actual["totals"]["net_sales"]["value"] == expected["net_cents"]
    assert actual["totals"]["paid_amount"]["value"] == expected["paid_cents"]
    assert actual["totals"]["refund_amount"]["value"] == expected["refund_cents"]
    bad = request.model_copy(
        update={"filters": (DimensionFilter(dimension="region", values=("west",)),)}
    )
    with pytest.raises(SemanticError) as error:
        plan_query(bad, scope, catalog)
    assert error.value.code == "scope_conflict"


def test_semantic_result_limit_does_not_return_truncated_contribution(postgres):
    from datapilot.semantic.errors import SemanticError
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.models import QueryRequest
    from datapilot.semantic.planner import plan_query

    catalog, scope = semantic_context()
    postgres["authorize"](scope)
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["net_sales_contribution"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "comparison": {
                "basis": "previous_period",
                "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
            },
            "group_by": ["channel"],
        }
    )
    with pytest.raises(SemanticError) as error:
        execute_plan(
            postgres["engines"]["reader"],
            plan_query(request, scope, catalog),
            scope,
            catalog,
            max_groups=2,
        )
    assert error.value.code == "result_limit_exceeded"


def test_semantic_filter_binding_and_empty_average(postgres):
    from datapilot.semantic.execute import execute_plan
    from datapilot.semantic.models import QueryRequest
    from datapilot.semantic.planner import plan_query

    catalog, scope = semantic_context()
    postgres["authorize"](scope)
    request = QueryRequest.model_validate(
        {
            "catalog_version": catalog.version,
            "metrics": ["paid_amount", "net_sales", "paid_aov"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "filters": [{"dimension": "channel", "values": ["online') OR true --"]}],
        }
    )
    result = execute_plan(
        postgres["engines"]["reader"], plan_query(request, scope, catalog), scope, catalog
    )
    assert result["totals"]["net_sales"]["value"] == 0
    assert result["totals"]["paid_aov"]["value"] is None
    assert result["totals"]["paid_aov"]["unavailable_reason"] == "no_paid_orders"
    with postgres["engines"]["owner"].connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM retail.orders")) == 1009
    with pytest.raises(DBAPIError) as denied:
        with postgres["engines"]["reader"].connect() as connection:
            connection.execute(text("SELECT count(*) FROM retail.orders"))
    assert denied.value.orig.sqlstate == "42501"


def test_catalog_column_contract_matches_real_postgresql_view(postgres):
    from sqlalchemy import BigInteger, DateTime, String, Text, inspect

    catalog, _ = semantic_context()
    with postgres["engines"]["owner"].connect() as connection:
        assert (
            connection.scalar(
                text(
                    "SELECT count(*) FROM pg_stats WHERE schemaname='retail' "
                    "AND tablename='orders' "
                    "AND attname IN ('org_id','region_id')"
                )
            )
            == 2
        )
    columns = {
        item["name"]: item["type"]
        for item in inspect(postgres["engines"]["reader"]).get_columns(
            "metric_events", schema="retail"
        )
    }
    assert set(columns) == set(catalog.dataset.columns)
    for item in catalog.dataset.column_types:
        if item.datatype == "bigint":
            assert isinstance(columns[item.name], BigInteger)
        elif item.datatype == "timestamptz":
            assert isinstance(columns[item.name], DateTime) and columns[item.name].timezone
        elif item.datatype == "text":
            assert isinstance(columns[item.name], Text)
        else:
            assert isinstance(columns[item.name], String)


def test_gateway_channel_results_and_bound_string_values(postgres, gateway_scope):
    postgres["authorize"](gateway_scope)
    reader = postgres["engines"]["reader"]
    result = execute_query(reader, CHANNEL_NET_SQL, gateway_scope)
    assert result["columns"] == ["channel_id", "net_cents"]
    assert result["rows"] == [["mall", "8000"], ["online", "25000"], ["store", "-8000"]]
    assert result["truncated"] is False
    weird = "100% ; -- %(dp_org)s 中文 ' \\"
    literal = weird.replace("'", "''")
    result = execute_query(
        reader, f"SELECT '{literal}' AS note FROM retail.metric_events LIMIT 1", gateway_scope
    )
    assert result["rows"] == [[weird]]


@pytest.mark.parametrize(
    "sql,expected",
    [
        ("SELECT count(*) AS n FROM retail.metric_events WHERE TRUE OR order_id='missing'", 13),
        (
            "SELECT count(*) AS n FROM (SELECT order_id FROM retail.metric_events UNION ALL "
            "SELECT order_id FROM retail.metric_events) s",
            26,
        ),
        (
            "WITH metric_events AS (SELECT order_id FROM retail.metric_events) "
            "SELECT count(*) AS n FROM metric_events",
            13,
        ),
        (
            "SELECT count(*) AS n FROM retail.metric_events e WHERE EXISTS "
            "(SELECT 1 FROM retail.metric_events f WHERE f.order_id=e.order_id)",
            13,
        ),
        (
            "WITH a AS (SELECT DISTINCT order_id FROM retail.metric_events) "
            "SELECT count(*) AS n FROM a JOIN retail.metric_events e ON a.order_id=e.order_id",
            13,
        ),
    ],
)
def test_gateway_nested_sources_cannot_expand_org_scope(postgres, gateway_scope, sql, expected):
    postgres["authorize"](gateway_scope)
    assert execute_query(postgres["engines"]["reader"], sql, gateway_scope)["rows"] == [[expected]]


def test_gateway_mandatory_region_matches_independent_reference(postgres, gateway_scope):
    from datapilot.datasets.generate import local_time
    from datapilot.datasets.reference import Period, build_events, selected, summarize

    east = gateway_scope.model_copy(
        update={
            "org_id": "org_background",
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    postgres["authorize"](east)
    period = Period(local_time("2026-09-01T00:00:00"), local_time("2026-10-01T00:00:00"))
    expected = summarize(
        selected(
            build_events(postgres["dataset"]), period, org_id="org_background", region_id="east"
        )
    )
    result = execute_query(postgres["engines"]["reader"], CHANNEL_NET_SQL, east)
    assert sum(int(row[1]) for row in result["rows"]) == expected["net_cents"] == 16182960
    # Even a deliberate OR cannot remove the server-owned source filter.
    sql = "SELECT DISTINCT region_id FROM retail.metric_events WHERE region_id='west' OR TRUE"
    assert execute_query(postgres["engines"]["reader"], sql, east)["rows"] == [["east"]]


def test_gateway_rejects_large_results_and_cost_before_execution(postgres, gateway_scope):
    background = gateway_scope.model_copy(update={"org_id": "org_background"})
    postgres["authorize"](background)
    postgres["authorize"](gateway_scope)
    reader = postgres["engines"]["reader"]
    cases = [
        ("SELECT order_id FROM retail.metric_events", QueryLimits(), "result_rows_exceeded"),
        (
            "SELECT '" + "中" * 300 + "' AS note FROM retail.metric_events LIMIT 1",
            QueryLimits(max_result_bytes=512),
            "result_bytes_exceeded",
        ),
        (
            "SELECT count(*) AS n FROM retail.metric_events",
            QueryLimits(max_result_bytes=100),
            "result_bytes_exceeded",
        ),
        (
            "WITH base AS MATERIALIZED (SELECT order_id FROM retail.metric_events) "
            "SELECT count(*) AS n FROM base a CROSS JOIN base b",
            QueryLimits(),
            "query_cost_exceeded",
        ),
    ]
    for sql, limits, code in cases:
        with pytest.raises(SemanticError) as error:
            execute_query(reader, sql, background, limits=limits)
        assert error.value.code == code
    assert execute_query(reader, "SELECT count(*) AS n FROM retail.metric_events", gateway_scope)[
        "rows"
    ] == [[13]]


@pytest.mark.parametrize(
    "limits,code",
    [
        (QueryLimits(statement_timeout_ms=100), "query_timeout"),
        (QueryLimits(lock_timeout_ms=50), "query_lock_timeout"),
    ],
)
def test_gateway_real_database_timeouts_and_pool_recovery(postgres, gateway_scope, limits, code):
    postgres["authorize"](gateway_scope)
    reader, owner = postgres["engines"]["reader"], postgres["engines"]["owner"]
    with reader.connect() as connection:
        before = connection.exec_driver_sql("SHOW search_path").scalar_one()
    # Only the isolated test DB is locked. This deterministically blocks EXPLAIN's
    # relation lock, verifying real PostgreSQL cancellation without burning CPU.
    with owner.begin() as connection:
        assert (
            connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot_test"
        )
        connection.exec_driver_sql("LOCK TABLE retail.order_items IN ACCESS EXCLUSIVE MODE")
        with pytest.raises(SemanticError) as error:
            execute_query(
                reader,
                "SELECT count(*) AS n FROM retail.metric_events",
                gateway_scope,
                limits=limits,
            )
        assert error.value.code == code
        if code == "query_timeout":
            assert error.value.message == "数据库已终止超时查询"
    assert execute_query(reader, "SELECT count(*) AS n FROM retail.metric_events", gateway_scope)[
        "rows"
    ] == [[13]]
    with reader.connect() as connection:
        assert connection.exec_driver_sql("SHOW search_path").scalar_one() == before
        assert connection.exec_driver_sql("SHOW transaction_read_only").scalar_one() == "on"
        assert connection.exec_driver_sql("SHOW statement_timeout").scalar_one() == "3s"


def test_gateway_role_errors_are_sanitized_and_no_poisoned_transaction(postgres, gateway_scope):
    postgres["authorize"](gateway_scope)
    with pytest.raises(SemanticError) as error:
        execute_query(postgres["engines"]["owner"], CHANNEL_NET_SQL, gateway_scope)
    assert error.value.code == "database_role_mismatch"
    with pytest.raises(SemanticError) as error:
        execute_query(
            postgres["engines"]["reader"],
            "SELECT SUM(amount_cents / 0) AS n FROM retail.metric_events",
            gateway_scope,
        )
    assert error.value.code == "query_execution_failed"
    assert "SELECT" not in str(error.value)
    assert execute_query(
        postgres["engines"]["reader"],
        "SELECT count(*) AS n FROM retail.metric_events",
        gateway_scope,
    )["rows"] == [[13]]


def test_gateway_timeout_during_actual_execution_not_only_explain(postgres, gateway_scope):
    from sqlalchemy import event

    reader = postgres["engines"]["reader"]
    postgres["authorize"](gateway_scope)
    explained = []

    def record_explain(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("EXPLAIN (FORMAT JSON)"):
            explained.append(True)

    event.listen(reader, "after_cursor_execute", record_explain)
    try:
        background = gateway_scope.model_copy(update={"org_id": "org_background"})
        postgres["authorize"](background)
        # Only this test lifts estimate caps, so the real reader's execution timeout
        # can be tested. Public callers cannot supply limits. No pg_sleep is permitted.
        with pytest.raises(SemanticError) as error:
            execute_query(
                reader,
                "WITH base AS MATERIALIZED (SELECT order_id FROM retail.metric_events) "
                "SELECT count(*) AS n FROM base a CROSS JOIN base b CROSS JOIN base c",
                background,
                limits=QueryLimits(
                    statement_timeout_ms=200, max_plan_cost=10**18, max_plan_rows=10**18
                ),
            )
        assert explained == [True]
        assert error.value.code == "query_timeout"
        assert error.value.message == "数据库已终止超时查询"
    finally:
        event.remove(reader, "after_cursor_execute", record_explain)
    assert execute_query(reader, "SELECT count(*) AS n FROM retail.metric_events", gateway_scope)[
        "rows"
    ] == [[13]]


def test_gateway_denials_happen_before_connect(gateway_scope):
    class MustNotConnect:
        def connect(self):
            pytest.fail("Rejected SQL must never connect to the database")

    for sql in (
        "DELETE FROM retail.orders",
        "SELECT org_id FROM retail.metric_events",
        "SELECT pg_sleep(1) FROM retail.metric_events",
    ):
        with pytest.raises(SemanticError):
            execute_query(MustNotConnect(), sql, gateway_scope)


def database_mcp_parameters(postgres, scope, *, database_url=None):
    """Launch the real server with a live opaque grant and the isolated reader URL."""
    import sys

    from mcp.client.stdio import StdioServerParameters

    postgres["authorize"](scope)
    settings = postgres["settings"]
    temp = settings.data_dir / "tmp"
    temp.mkdir(exist_ok=True)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "datapilot.mcp_server"],
        cwd=PROJECT_ROOT,
        env={
            "DATAPILOT_MCP_DATA_DIR": str(settings.data_dir),
            "DATAPILOT_MCP_DATABASE_URL": database_url
            or settings.analytics_database_url.get_secret_value(),
            "DATAPILOT_MCP_AUTH_MODE": "database",
            "DATAPILOT_MCP_DELEGATION": postgres["identity"].delegate(scope),
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TEMP": str(temp),
            "TMP": str(temp),
        },
    )


@pytest.mark.parametrize(
    "principal,partial,expected",
    [
        ("local-reference", False, 25000),
        ("local-east", True, 16182960),
    ],
)
def test_mcp_real_stdio_tools_preserve_scope_and_gateway(
    postgres, tmp_path, principal, partial, expected
):
    import anyio

    from datapilot.semantic.access import load_access
    from scripts.verify_stage07 import probe_stdio, verify_audit

    settings = postgres["settings"]
    records = {item.scope.principal_id: item for item in load_access(settings.semantic_access_file)}
    params = database_mcp_parameters(postgres, records[principal].scope)

    async def run():
        return await probe_stdio(
            params, tmp_path / "mcp-stderr.log", partial=partial, expected_net=expected
        )

    result = anyio.run(run)
    assert verify_audit(settings.data_dir, [result])["calls_with_start_and_finish"] > 10


def test_mcp_real_child_invalid_token_never_starts_protocol(postgres):
    import subprocess

    from mcp.client.stdio import get_default_environment

    from datapilot.semantic.access import load_access
    from scripts.verify_stage07 import bootstrap

    settings = postgres["settings"]
    record = load_access(settings.semantic_access_file)[0]
    parameters = bootstrap(settings, record)
    parameters.env["DATAPILOT_MCP_AUTH_MODE"] = "local_tokens"
    parameters.env["DATAPILOT_MCP_ACCESS_TOKEN"] = "invalid-credential-" * 3
    result = subprocess.run(
        [parameters.command, *parameters.args],
        env=get_default_environment() | parameters.env,
        cwd=parameters.cwd,
        input=b"",
        capture_output=True,
        timeout=15,
    )
    assert result.returncode == 2 and result.stdout == b""
    assert b"invalid-credential" not in result.stderr and b"Traceback" not in result.stderr


def test_mcp_database_failure_prevents_database_identity_bootstrap(postgres):
    import socket
    import subprocess

    from mcp.client.stdio import get_default_environment

    from datapilot.semantic.access import load_access

    settings = postgres["settings"]
    record = load_access(settings.semantic_access_file)[0]
    # Reserve a local non-listening port, so no other project's service can be contacted.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        url = local_url(settings, "reader", "datapilot_test").set(port=reserved.getsockname()[1])
        parameters = database_mcp_parameters(
            postgres, record.scope, database_url=url.render_as_string(hide_password=False)
        )
        # Formal identity must resolve before protocol IO or metadata is served.
        result = subprocess.run(
            [parameters.command, *parameters.args],
            env=get_default_environment() | parameters.env,
            cwd=parameters.cwd,
            input=b"",
            capture_output=True,
            timeout=15,
        )
    assert result.returncode == 2 and result.stdout == b""
    assert b"startup failed" in result.stderr and b"Traceback" not in result.stderr
    assert parameters.env["DATAPILOT_MCP_DELEGATION"].encode() not in result.stderr


@pytest.mark.parametrize(
    "principal,expected", [("local-reference", 25000), ("local-east", 16182960)]
)
def test_platform_mcp_client_and_durable_history(postgres, principal, expected):
    import anyio
    from pydantic import SecretStr

    from datapilot.mcp_client.journal import CallJournal
    from datapilot.semantic.access import load_access
    from scripts.verify_stage08 import probe_gateway

    settings = postgres["settings"].model_copy(
        update={
            "analytics_database_url": SecretStr(
                local_url(postgres["settings"], "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    records = {r.scope.principal_id: r for r in load_access(settings.semantic_access_file)}
    postgres["authorize"](records[principal].scope)

    async def run():
        return await probe_gateway(
            settings, records[principal], postgres["engines"]["app"], expected=expected
        )

    result = anyio.run(run)
    journal = CallJournal(postgres["engines"]["app"])
    identifier = result["calls"][0]["client_call_id"]
    assert len(journal.read(identifier, records[principal].scope)) == 2
    other = "local-east" if principal == "local-reference" else "local-reference"
    assert journal.read(identifier, records[other].scope) == []


@pytest.mark.parametrize(
    "role,sql",
    [
        ("reader", "SELECT * FROM platform.mcp_call_events"),
        ("app", "DELETE FROM platform.mcp_call_events"),
        ("app", "UPDATE platform.mcp_call_events SET code='forged'"),
    ],
)
def test_platform_call_history_privileges(postgres, role, sql):
    with pytest.raises(DBAPIError) as error:
        with postgres["engines"][role].begin() as connection:
            connection.execute(text(sql))
    assert error.value.orig.sqlstate == "42501"


def test_call_event_finish_requires_matching_start(postgres):
    from uuid import uuid4

    from datapilot.mcp_client.journal import CallJournal

    event = {
        "client_call_id": uuid4(),
        "connection_id": uuid4(),
        "phase": "finished",
        "principal_id": "fixture",
        "org_id": "fixture",
        "scope_sha256": "a" * 64,
        "input_sha256": "b" * 64,
        "tool": "get_catalog",
        "category": "success",
        "code": "ok",
        "elapsed_ms": 1,
    }
    with pytest.raises(IntegrityError) as error:
        CallJournal(postgres["engines"]["app"]).append(event)
    assert error.value.orig.sqlstate == "23503"


def test_gateway_default_row_limit_uses_bounded_control_round_trips(postgres, gateway_scope):
    from sqlalchemy import event

    reader = postgres["engines"]["reader"]
    postgres["authorize"](gateway_scope.model_copy(update={"org_id": "org_background"}))
    settings = []

    def record_control(connection, cursor, statement, parameters, context, executemany):
        if statement.startswith("SET LOCAL statement_timeout"):
            settings.append(True)

    event.listen(reader, "after_cursor_execute", record_control)
    try:
        with pytest.raises(SemanticError) as error:
            execute_query(
                reader,
                "SELECT order_id FROM retail.metric_events",
                gateway_scope.model_copy(update={"org_id": "org_background"}),
            )
        assert error.value.code == "result_rows_exceeded"
        assert 3 <= len(settings) <= 12
    finally:
        event.remove(reader, "after_cursor_execute", record_control)


def test_model_budget_integrated_acceptance(postgres):
    from test_model_budget import verify_budget_integration

    assert verify_budget_integration(postgres)["role_boundaries"]


def test_query_journal_integrated_acceptance(postgres):
    from test_query_journal import verify_query_journal_integration

    assert verify_query_journal_integration(postgres)["role_boundaries"]


@pytest.mark.parametrize("mode", ["intent", "sql"])
def test_langgraph_with_real_stdio_mcp_and_isolated_postgres(postgres, mode):
    """Real graph, SDK, subprocess and database; deterministic model, no provider calls."""
    import anyio
    from pydantic import SecretStr
    from test_analysis_service import REFERENCE_DATE, ScriptedModel, intent, sql_proposal

    from datapilot.analysis.models import QueryInput
    from datapilot.analysis.service import AnalysisService
    from datapilot.mcp_client.factory import create_gateway
    from datapilot.semantic.access import load_access

    original_settings = postgres["settings"]
    settings = original_settings.model_copy(
        update={
            "environment": "test",
            "model_enabled": True,
            "database_url": SecretStr(
                local_url(original_settings, "app", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
            "analytics_database_url": SecretStr(
                local_url(original_settings, "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    scope = next(
        record.scope
        for record in load_access(settings.semantic_access_file)
        if record.scope.principal_id == "local-reference"
    )
    postgres["authorize"](scope)
    model = ScriptedModel([intent(), sql_proposal()])
    gateways = []
    app_engine = postgres["engines"]["app"]

    def gateway_factory(bound_settings, bound_scope, engine):
        gateway = create_gateway(bound_settings, bound_scope, engine)
        gateways.append(gateway)
        return gateway

    service = AnalysisService(
        settings,
        app_engine,
        model_factory=lambda settings, engine: model,
        gateway_factory=gateway_factory,
    )
    with app_engine.connect() as connection:
        assert connection.scalar(text("SELECT current_database()")) == "datapilot_test"
        model_rows_before = connection.scalar(text("SELECT count(*) FROM platform.model_calls"))
    result = anyio.run(
        service.run,
        QueryInput(
            question="2026年9月按渠道统计净销售额。",
            reference_date=REFERENCE_DATE,
            mode=mode,
        ),
        scope,
    )
    safe_diagnostics = {
        "error": result["error"],
        "gateway_bootstrap": [
            {
                "failure_kind": gateway.bootstrap_failure_kind,
                "elapsed_ms": gateway.bootstrap_elapsed_ms,
                "code": gateway.failure_code,
            }
            for gateway in gateways
        ],
    }
    assert result["status"] == "completed", safe_diagnostics
    assert result["answer"]["totals"]["net_sales"]["value"] == 25000
    expected_nodes = ["model_intent", "normalize", "tools", "semantic_plan"]
    if mode == "sql":
        expected_nodes += ["model_sql", "query_sql"]
    expected_nodes += ["query_metrics", "answer", "completed"]
    workflow = result["evidence"]["workflow"]
    assert workflow["visited_nodes"] == expected_nodes
    assert workflow["step_count"] == (7 if mode == "intent" else 9)
    assert len(gateways) == 1
    assert gateways[0].state == "closed" and gateways[0].cleanup_ok
    assert len(result["evidence"]["tool_calls"]) == (2 if mode == "intent" else 3)
    assert all(call["category"] == "success" for call in result["evidence"]["tool_calls"])
    assert len(model.calls) == (1 if mode == "intent" else 2)
    # Scripted receipts are test fixtures, never real paid-model acceptance or cost evidence.
    assert all(call["cost_micro_cny"] == 180 for call in result["evidence"]["model_calls"])
    with app_engine.connect() as connection:
        assert (
            connection.scalar(text("SELECT count(*) FROM platform.model_calls"))
            == model_rows_before
        )


def test_dynamic_planning_real_mcp_postgres_and_scoped_history(postgres):
    """Actual loop, SDK, DB and journal; scripted planner, no provider charges."""
    import anyio
    from pydantic import SecretStr
    from test_planning import DATE, PlanModel, decision, task

    from datapilot.analysis.dynamic import PlanningService
    from datapilot.analysis.journal import QueryJournal
    from datapilot.analysis.plans import TaskInput
    from datapilot.semantic.access import load_access

    original = postgres["settings"]
    settings = original.model_copy(
        update={
            "environment": "test",
            "model_enabled": True,
            "database_url": SecretStr(
                local_url(original, "app", "datapilot_test").render_as_string(hide_password=False)
            ),
            "analytics_database_url": SecretStr(
                local_url(original, "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    scopes = {
        record.scope.principal_id: record.scope
        for record in load_access(settings.semantic_access_file)
    }
    scope = scopes["local-reference"]
    postgres["authorize"](scope)
    model = PlanModel(
        [
            decision(task()),
            decision(task("s2", grouped=True, deps=("s1",))),
            decision(outcome="complete"),
        ]
    )
    engine = postgres["engines"]["app"]
    with engine.connect() as connection:
        before = connection.scalar(text("SELECT count(*) FROM platform.model_calls"))
    result = anyio.run(
        PlanningService(settings, engine, model_factory=lambda *_: model).run,
        TaskInput(question="查询2026年9月净销售额，再按渠道拆分。", reference_date=DATE),
        scope,
    )
    assert result["status"] == "completed", result["error"]
    assert result["evidence"]["revisions"] == 1
    assert result["evidence"]["completed_steps"] == ["s1", "s2"]
    assert len(result["evidence"]["tool_calls"]) == 4
    assert all(call["category"] == "success" for call in result["evidence"]["tool_calls"])
    assert result["answer"]["sections"][0]["answer"]["totals"]["net_sales"]["value"] == 25000
    assert {
        row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
        for row in result["answer"]["sections"][1]["answer"]["table"]["rows"]
    } == {"mall": 8000, "online": 25000, "store": -8000}
    journal = QueryJournal(engine)
    assert journal.read(result["query_id"], scope)["result"] == result
    assert journal.read(result["query_id"], scopes["local-east"]) is None
    with engine.connect() as connection:
        assert connection.scalar(text("SELECT count(*) FROM platform.model_calls")) == before


def test_statistics_with_real_mcp_postgres_and_planning_graph(postgres):
    """Real analytical chain on the isolated DB; scripted model, no cloud requests."""
    import anyio
    from pydantic import SecretStr
    from test_planning import DATE, PlanModel, decision, task

    from datapilot.analysis.dynamic import PlanningService
    from datapilot.analysis.plans import TaskInput
    from datapilot.semantic.access import load_access

    original = postgres["settings"]
    settings = original.model_copy(
        update={
            "model_enabled": True,
            "database_url": SecretStr(
                local_url(original, "app", "datapilot_test").render_as_string(hide_password=False)
            ),
            "analytics_database_url": SecretStr(
                local_url(original, "reader", "datapilot_test").render_as_string(
                    hide_password=False
                )
            ),
        }
    )
    scope = next(
        r.scope
        for r in load_access(settings.semantic_access_file)
        if r.scope.principal_id == "local-reference"
    )
    postgres["authorize"](scope)
    steps = []
    for index, month in enumerate((7, 8, 9), 1):
        step = task(f"s{index}")
        step["request"]["period"] = {
            "kind": "calendar_month",
            "start": f"2026-{month:02d}-01",
            "end": f"2026-{month + 1:02d}-01",
        }
        steps.append(step)
    model = PlanModel(
        [
            decision(*steps),
            decision(outcome="continue"),
            decision(outcome="continue"),
            decision(outcome="complete"),
        ]
    )
    engine = postgres["engines"]["app"]
    with engine.connect() as c:
        before = c.scalar(text("SELECT count(*) FROM platform.model_calls"))
    service = PlanningService(settings, engine, model_factory=lambda *_: model)
    result = anyio.run(
        service.run, TaskInput(question="查询7至9月净销售额月度趋势", reference_date=DATE), scope
    )
    assert result["status"] == "completed", result["error"]
    series = result["answer"]["analysis"]["series"][0]
    assert [p["value"] for p in series["points"]] == [0, 47000, 25000]
    assert series["transitions"][0]["growth"] is None
    assert series["transitions"][1]["growth"] == "-0.468085"
    step = task(grouped=True)
    step["request"]["metrics"] = ["net_sales_growth", "net_sales_contribution"]
    step["request"]["comparison"] = {
        "basis": "previous_period",
        "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
    }
    model = PlanModel([decision(step), decision(outcome="complete")])
    result = anyio.run(
        PlanningService(settings, engine, model_factory=lambda *_: model).run,
        TaskInput(question="9月按渠道变化贡献", reference_date=DATE),
        scope,
    )
    assert result["status"] == "completed", result["error"]
    section = result["answer"]["sections"][0]["answer"]["analysis"]
    contribution = section["contribution"]
    assert contribution["all_groups_reconciled"] and contribution["denominator_change"] == -22000
    assert {r["dimensions"]["channel"]: r["change"] for r in contribution["groups"]} == {
        "mall": 8000,
        "online": -7000,
        "store": -23000,
    }
    assert contribution["rounded_ratio_sum"] == "1.000001"
    assert contribution["rounding_residual"] == "-0.000001"
    assert len(result["plan"][0]["request"]["metrics"]) == 4
    with engine.connect() as c:
        assert c.scalar(text("SELECT count(*) FROM platform.model_calls")) == before


def test_recovery_store_real_contract(postgres):
    from test_recovery_store import verify_recovery_store_integration

    assert verify_recovery_store_integration(postgres)["fencing"]
