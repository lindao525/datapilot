"""Acceptance client, not the lesson-08 platform client. No writes, no model calls."""

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import anyio
from mcp import Client, MCPError
from mcp.client.stdio import StdioServerParameters, stdio_client

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.generate import local_time
from datapilot.datasets.reference import Period, build_events, selected, summarize
from datapilot.mcp_client.discovery import discover_once
from datapilot.mcp_server.contracts import DEFINITIONS
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import CURRENT_VERSION

ROOT = Path(__file__).resolve().parents[1]


def bootstrap(settings, record, *, database_url=None):
    """Only the reader URL and this identity's token enter the child environment."""
    temp = settings.data_dir / "tmp"
    temp.mkdir(exist_ok=True)
    return StdioServerParameters(
        command=sys.executable,
        args=["-m", "datapilot.mcp_server"],
        cwd=ROOT,
        env={
            "DATAPILOT_MCP_DATA_DIR": str(settings.data_dir),
            "DATAPILOT_MCP_DATABASE_URL": database_url
            or settings.analytics_database_url.get_secret_value(),
            "DATAPILOT_MCP_ACCESS_FILE": str(settings.semantic_access_file),
            "DATAPILOT_MCP_ACCESS_TOKEN": record.token.get_secret_value(),
            "PYTHONUTF8": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "TEMP": str(temp),
            "TMP": str(temp),
        },
    )


async def probe_stdio(parameters, stderr_path, *, partial=False, expected_net=25000):
    responses, call_ids = [], []
    args = {"catalog_version": CURRENT_VERSION}
    request = {
        "catalog_version": CURRENT_VERSION,
        "metrics": ["net_sales"],
        "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        "group_by": ["channel"],
    }
    with stderr_path.open("a", encoding="utf-8") as errors:
        async with Client(
            stdio_client(parameters, errlog=errors), read_timeout_seconds=20, mode="2026-07-28"
        ) as client:
            client.session.adopt(await discover_once(client.session))
            version = client.protocol_version
            assert version == "2026-07-28"
            tools = await client.list_tools()
            assert {tool.name for tool in tools.tools} == set(DEFINITIONS)

            async def call(name, values, code=None, **kwargs):
                if code == "unknown_tool":
                    try:
                        await client.call_tool(name, values, **kwargs)
                    except MCPError as error:
                        assert error.code == -32602 and error.data["code"] == code
                        identifier = error.data["call_id"]
                        responses.append(
                            {
                                "tool": name,
                                "code": code,
                                "call_id": identifier,
                                "protocol_error": True,
                            }
                        )
                        call_ids.append(identifier)
                        return None
                    raise AssertionError("Unknown tool must return a JSON-RPC error")
                result = await client.call_tool(name, values, **kwargs)
                payload = result.structured_content
                assert payload["ok"] == (code is None), {
                    "tool": name,
                    "expected_code": code or "ok",
                    "actual_code": (payload.get("error") or {}).get("code", "ok"),
                    "call_id": payload.get("call_id"),
                }
                assert result.is_error == (code is not None)
                assert json.loads(result.content[0].text) == payload
                if code:
                    assert payload["error"]["code"] == code and payload["data"] is None
                else:
                    assert payload["error"] is None
                responses.append(
                    {"tool": name, "code": code or "ok", "call_id": payload["call_id"]}
                )
                call_ids.append(payload["call_id"])
                return payload["data"]

            catalog = await call("get_catalog", args)
            assert catalog["sql_policy"]["raw_sql_available"] is not partial
            assert len(catalog["metrics"]) == (4 if partial else 8)
            scope = catalog["scope"]
            resolved = await call("resolve_metric", args | {"term": "paid_amount"})
            assert resolved["metric"]["id"] == "paid_amount"
            await call("resolve_metric", args | {"term": "销售额"}, "ambiguous_metric")
            plan = await call("plan_metrics", {"request": request})
            result = await call(
                "query_metrics",
                {"request": request},
                meta={"datapilot/org_id": "org_reference" if partial else "org_background"},
            )
            assert result["plan_id"] == plan["plan_id"]
            assert result["totals"]["net_sales"]["value"] == expected_net
            assert result["scope"] == scope
            await call(
                "query_metrics", {"request": request, "org_id": "forged"}, "invalid_arguments"
            )
            await call(
                "query_metrics", {"request": request | {"org_id": "forged"}}, "invalid_arguments"
            )
            await call(
                "get_catalog", args | {"token": "do-not-echo-this-value"}, "invalid_arguments"
            )
            await call(
                "get_catalog", {"catalog_version": "unpublished"}, "catalog_version_unavailable"
            )
            await call("not-a-real-tool", {}, "unknown_tool")
            sql_result = None
            if partial:
                await call("query_sql", args | {"sql": CHANNEL_NET_SQL}, "sql_access_not_granted")
                await call(
                    "validate_sql", args | {"sql": CHANNEL_NET_SQL}, "sql_access_not_granted"
                )
                await call(
                    "query_metrics",
                    {
                        "request": request
                        | {"filters": [{"dimension": "region", "values": ["west"]}]}
                    },
                    "scope_conflict",
                )
            else:
                validation = await call("validate_sql", args | {"sql": CHANNEL_NET_SQL})
                assert validation["cost_checked"] is False
                sql_result = await call("query_sql", args | {"sql": CHANNEL_NET_SQL})
                assert sql_result["fingerprint"] == validation["fingerprint"]
                assert sql_result["rows"] == [
                    ["mall", "8000"],
                    ["online", "25000"],
                    ["store", "-8000"],
                ]
                for sql, code in [
                    (
                        "SELECT count(*) FROM retail.metric_events; DELETE FROM retail.orders",
                        "multiple_statements",
                    ),
                    (
                        "WITH x AS (DELETE FROM retail.orders RETURNING id) SELECT id FROM x",
                        "sql_not_allowed",
                    ),
                    ("SELECT pg_sleep(1) FROM retail.metric_events", "sql_not_allowed"),
                    ("SELECT count(*) FROM pg_catalog.pg_authid", "source_not_allowed"),
                    ("SELECT org_id FROM retail.metric_events", "column_not_allowed"),
                ]:
                    await call("query_sql", args | {"sql": sql}, code)
            # A rejected call must not poison the session or the reader transaction.
            recovered = await call("query_metrics", {"request": request})
            assert recovered["totals"]["net_sales"]["value"] == expected_net
            discover = client.session.discover_result
            supported_versions = discover.supported_versions
    # Scope and results are synthetic; credentials and raw request payloads are omitted.
    return {
        "protocol_version": version,
        "supported_versions": supported_versions,
        "tool_names": sorted(DEFINITIONS),
        "scope": scope,
        "calls": responses,
        "call_ids": call_ids,
        "semantic_net_cents": expected_net,
        "sql_rows": sql_result["rows"] if sql_result else None,
        "session_recovered_after_denial": True,
    }


def verify_audit(data_dir, probes):
    ids = {identifier for probe in probes for identifier in probe["call_ids"]}
    events = []
    for path in (data_dir / "logs").glob("mcp-tools-*.jsonl*"):
        for line in path.read_text(encoding="utf-8").splitlines():
            item = json.loads(line)
            if item["call_id"] in ids:
                events.append(item)
    for identifier in ids:
        assert sorted(event["event"] for event in events if event["call_id"] == identifier) == [
            "finished",
            "started",
        ]
    assert all(
        not ({"sql", "arguments", "token", "database_url", "rows"} & set(event)) for event in events
    )
    return {"calls_with_start_and_finish": len(ids), "event_count": len(events)}


async def main():
    if Path.cwd().resolve() != ROOT:
        raise SystemExit("Run from the DataPilot project root")
    settings = Settings()
    records = {
        record.scope.principal_id: record for record in load_access(settings.semantic_access_file)
    }
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    engine = engine_for(settings.analytics_database_url.get_secret_value())
    try:
        with engine.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
            before = verify_rows(connection, dataset)
        period = Period(local_time("2026-09-01T00:00:00"), local_time("2026-10-01T00:00:00"))
        expected_east = summarize(
            selected(build_events(dataset), period, org_id="org_background", region_id="east")
        )["net_cents"]
        stderr = settings.data_dir / "verification/07-mcp-stderr.log"
        reference = await probe_stdio(bootstrap(settings, records["local-reference"]), stderr)
        east = await probe_stdio(
            bootstrap(settings, records["local-east"]),
            stderr,
            partial=True,
            expected_net=expected_east,
        )
        audit = verify_audit(settings.data_dir, [reference, east])
        with engine.connect() as connection:
            assert verify_rows(connection, dataset) == before
        record = {
            "verified_at": datetime.now(UTC).isoformat(),
            "reference": reference,
            "east": east,
            "audit": audit,
            "business_rows_unchanged": before,
            "transport": "stdio_subprocess",
            "api_used": False,
            "model_requests": 0,
        }
        destination = settings.data_dir / "verification/07-mcp-verification.json"
        destination.write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "calls": audit["calls_with_start_and_finish"],
                    "record": str(destination),
                }
            )
        )
    finally:
        engine.dispose()


if __name__ == "__main__":
    anyio.run(main)
