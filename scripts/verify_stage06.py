"""Read-only acceptance on the main synthetic DB; destructive/lock tests stay in pytest."""

import json
from datetime import UTC, datetime
from pathlib import Path

import sqlglot

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.generate import local_time
from datapilot.datasets.reference import Period, build_events, selected, summarize
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.query.execute import execute_query
from datapilot.query.policy import DEFAULT_LIMITS, POLICY_VERSION
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import DimensionFilter

ROOT = Path(__file__).resolve().parents[1]


def main():
    if Path.cwd().resolve() != ROOT:
        raise SystemExit("Run from the DataPilot project root")
    settings, catalog = Settings(), load_catalog()
    records = {
        item.scope.principal_id: item.scope for item in load_access(settings.semantic_access_file)
    }
    full, partial = records["local-reference"], records["local-east"]
    assert full.metric_ids == frozenset(metric.id for metric in catalog.metrics)
    # This is an internal verification fixture, not a new credential or policy-file grant.
    east_fixture = full.model_copy(
        update={
            "principal_id": "verification-east-full",
            "label": "验证专用内存范围",
            "org_id": "org_background",
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    background_fixture = full.model_copy(update={"org_id": "org_background"})
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    engine = engine_for(settings.analytics_database_url.get_secret_value())
    try:
        with engine.connect() as connection:
            identity = dict(
                connection.exec_driver_sql(
                    "SELECT current_database() AS database, current_user AS role, "
                    "current_setting('server_version') AS server_version, "
                    "current_setting('transaction_read_only') AS transaction_read_only"
                )
                .mappings()
                .one()
            )
            assert identity["database"] == "datapilot"
            before = verify_rows(connection, dataset)
        channel = execute_query(engine, CHANNEL_NET_SQL, full)
        assert channel["rows"] == [["mall", "8000"], ["online", "25000"], ["store", "-8000"]]
        regional = execute_query(engine, CHANNEL_NET_SQL, east_fixture)
        period = Period(local_time("2026-09-01T00:00:00"), local_time("2026-10-01T00:00:00"))
        expected = summarize(
            selected(build_events(dataset), period, org_id="org_background", region_id="east")
        )
        assert sum(int(row[1]) for row in regional["rows"]) == expected["net_cents"] == 16182960
        region_bypass = execute_query(
            engine,
            "SELECT DISTINCT region_id FROM retail.metric_events WHERE region_id='west' OR TRUE",
            east_fixture,
        )
        assert region_bypass["rows"] == [["east"]]
        attacks = [
            (
                "multiple_statements",
                "SELECT count(*) FROM retail.metric_events; DELETE FROM retail.orders",
                full,
                DEFAULT_LIMITS,
            ),
            (
                "sql_not_allowed",
                "WITH x AS (DELETE FROM retail.orders RETURNING id) SELECT id FROM x",
                full,
                DEFAULT_LIMITS,
            ),
            (
                "sql_not_allowed",
                "SELECT pg_sleep(1) FROM retail.metric_events",
                full,
                DEFAULT_LIMITS,
            ),
            (
                "source_not_allowed",
                "SELECT count(*) FROM pg_catalog.pg_authid",
                full,
                DEFAULT_LIMITS,
            ),
            ("column_not_allowed", "SELECT org_id FROM retail.metric_events", full, DEFAULT_LIMITS),
            (
                "sql_access_not_granted",
                "SELECT count(*) FROM retail.metric_events",
                partial,
                DEFAULT_LIMITS,
            ),
            (
                "query_cost_exceeded",
                "WITH base AS MATERIALIZED "
                "(SELECT order_id FROM retail.metric_events) SELECT count(*) AS n "
                "FROM base a CROSS JOIN base b",
                background_fixture,
                DEFAULT_LIMITS,
            ),
            (
                "result_rows_exceeded",
                "SELECT order_id FROM retail.metric_events",
                background_fixture,
                DEFAULT_LIMITS,
            ),
        ]
        denied = []
        for expected_code, sql, scope, limits in attacks:
            try:
                execute_query(engine, sql, scope, limits=limits)
            except SemanticError as error:
                assert error.code == expected_code
                denied.append({"expected": expected_code, "actual": error.code})
            else:
                raise AssertionError("Expected gateway denial did not occur")
        with engine.connect() as connection:
            after = verify_rows(connection, dataset)
        assert before == after
        record = {
            "verified_at": datetime.now(UTC).isoformat(),
            "sqlglot_version": sqlglot.__version__,
            "policy_version": POLICY_VERSION,
            "limits": vars(DEFAULT_LIMITS),
            "identity": identity,
            "reference_channel_result": channel,
            "east_fixture_result": regional,
            "east_reference_net_cents": expected["net_cents"],
            "region_or_true_result": region_bypass,
            "partial_principal_raw_sql_denied": True,
            "east_fixture_is_in_memory_only": True,
            "denials": denied,
            "full_dataset_readback_before_and_after": before,
            "business_rows_unchanged": True,
            "model_requests": 0,
            "limitations": [
                "No public SQL endpoint or MCP yet",
                "RLS is still lesson 19",
                "Cost values are planner estimates, not latency measurements",
            ],
        }
        destination = settings.data_dir / "verification/06-query-verification.json"
        destination.write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "denied_cases": len(denied),
                    "business_rows_unchanged": True,
                    "record": str(destination),
                }
            )
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
