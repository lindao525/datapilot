"""Production client + platform journal acceptance. Business source remains read only."""

import json
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import anyio
import sqlalchemy as sa

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.factory import create_gateway
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_tools import call_events
from datapilot.query.examples import CHANNEL_NET_SQL
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import CURRENT_VERSION

ROOT = Path(__file__).resolve().parents[1]


def http_call(base, path, token=None, body=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = Request(
        base + path, headers=headers, data=json.dumps(body).encode() if body is not None else None
    )
    try:
        response = urlopen(request, timeout=30)
    except HTTPError as error:
        response = error
    with response:
        return response.status, json.load(response)


async def probe_gateway(settings, record, platform_engine, *, expected=25000):
    calls = []
    query = {
        "request": {
            "catalog_version": CURRENT_VERSION,
            "metrics": ["net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "group_by": ["channel"],
        }
    }
    client = create_gateway(settings, record.scope, platform_engine)
    async with client:
        assert client.state == "ready"
        for tool, arguments, expected_code in [
            ("plan_metrics", query, "ok"),
            ("query_metrics", query, "ok"),
            (
                "resolve_metric",
                {"catalog_version": CURRENT_VERSION, "term": "销售额"},
                "ambiguous_metric",
            ),
            (
                "get_catalog",
                {"catalog_version": CURRENT_VERSION, "org_id": "forged"},
                "invalid_tool_arguments",
            ),
            ("not-registered", {}, "tool_not_registered"),
            (
                "query_sql",
                {"catalog_version": CURRENT_VERSION, "sql": CHANNEL_NET_SQL},
                "ok" if expected == 25000 else "sql_access_not_granted",
            ),
            (
                "query_sql",
                {"catalog_version": CURRENT_VERSION, "sql": "DELETE FROM retail.orders"},
                "sql_not_allowed" if expected == 25000 else "sql_access_not_granted",
            ),
            ("query_metrics", query, "ok"),
        ]:
            result = await client.call(tool, arguments)
            assert result.code == expected_code, result.code
            if tool == "query_metrics":
                assert result.data["totals"]["net_sales"]["value"] == expected
            if result.code == "ok" and tool == "query_sql":
                assert result.data["rows"] == [
                    ["mall", "8000"],
                    ["online", "25000"],
                    ["store", "-8000"],
                ]
            calls.append(
                {
                    "client_call_id": result.client_call_id,
                    "code": result.code,
                    "category": result.category,
                    "dispatched": result.dispatched,
                    "server_call_id": result.server_call_id,
                }
            )
    assert client.cleanup_ok and client.state == "closed"
    with platform_engine.connect() as connection:
        events = [
            dict(row)
            for row in connection.execute(
                sa.select(call_events).where(call_events.c.connection_id == client.connection_id)
            ).mappings()
        ]
    ids = {str(event["client_call_id"]) for event in events}
    for identifier in ids:
        assert {
            event["phase"] for event in events if str(event["client_call_id"]) == identifier
        } == {"started", "finished"}
    assert len(events) == 18 and len(ids) == 9  # Includes the connection's identity probe.
    assert all(event["attempt"] == 1 for event in events)
    audited = []
    for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl*"):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("connection_id") == client.connection_id:
                audited.append(row)
    remote = [event for event in events if event["phase"] == "finished" and event["dispatched"]]
    for event in remote:
        matched = [
            row for row in audited if row.get("client_call_id") == str(event["client_call_id"])
        ]
        assert {row["event"] for row in matched} == {"started", "finished"}
        assert all(row["call_id"] == str(event["server_call_id"]) for row in matched)
    return {
        "connection_id": client.connection_id,
        "calls": calls,
        "journal_calls": len(ids),
        "journal_events": len(events),
        "expected_net_cents": expected,
        "cleanup_ok": True,
        "remote_audit_correlations": len(remote),
    }


def probe_http(settings, records):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    import os

    env = {key: value for key, value in os.environ.items() if not key.startswith("DATAPILOT_")}
    env.update(
        {
            "DATAPILOT_PORT": str(port),
            "PYTHONUTF8": "1",
            "TEMP": str(settings.data_dir / "tmp"),
            "TMP": str(settings.data_dir / "tmp"),
        }
    )
    logfile = settings.data_dir / "verification/08-api-process.log"
    with logfile.open("w", encoding="utf-8") as output:
        process = subprocess.Popen(
            [sys.executable, "-m", "datapilot.cli"], cwd=ROOT, env=env, stdout=output, stderr=output
        )
        base = f"http://127.0.0.1:{port}"
        try:
            for _ in range(100):
                try:
                    if http_call(base, "/health/ready")[0] == 200:
                        break
                except Exception:
                    pass
                if process.poll() is not None:
                    raise RuntimeError("verification API did not start")
                time.sleep(0.1)
            else:
                raise RuntimeError("verification API readiness timeout")
            full = records["local-reference"].token.get_secret_value()
            east = records["local-east"].token.get_secret_value()
            assert http_call(base, "/api/v1/tools")[0] == 401
            assert http_call(base, "/api/v1/tools", full)[0] == 200
            request = {
                "tool": "query_metrics",
                "arguments": {
                    "request": {
                        "catalog_version": CURRENT_VERSION,
                        "metrics": ["net_sales"],
                        "period": {
                            "kind": "calendar_month",
                            "start": "2026-09-01",
                            "end": "2026-10-01",
                        },
                    }
                },
            }
            status, result = http_call(base, "/api/v1/tool-calls", full, request)
            assert status == 200 and result["data"]["totals"]["net_sales"]["value"] == 25000
            identifier = result["client_call_id"]
            assert http_call(base, "/api/v1/tool-calls/" + identifier, full)[0] == 200
            assert http_call(base, "/api/v1/tool-calls/" + identifier, east)[0] == 404
            request["tool"], request["arguments"] = "not-registered", {}
            assert http_call(base, "/api/v1/tool-calls", full, request)[0] == 404
            return {
                "anonymous_registry": 401,
                "registry": 200,
                "query": status,
                "own_history": 200,
                "other_identity_history": 404,
                "unknown_tool": 404,
                "client_call_id": identifier,
            }
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


async def main():
    settings = Settings()
    records = {r.scope.principal_id: r for r in load_access(settings.semantic_access_file)}
    dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
    app = engine_for(settings.database_url.get_secret_value())
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    try:
        with reader.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
            before = verify_rows(connection, dataset)
        full = await probe_gateway(settings, records["local-reference"], app)
        east = await probe_gateway(settings, records["local-east"], app, expected=16182960)
        # HTTP bridge runs in its own process and event loop, outside this SDK context.
        http = await anyio.to_thread.run_sync(probe_http, settings, records)
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == before
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "full": full,
            "east": east,
            "http": http,
            "business_rows_unchanged": before,
            "model_requests": 0,
        }
        destination = settings.data_dir / "verification/08-client-verification.json"
        destination.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "client_sessions": 2,
                    "journal_events": 36,
                    "http": "passed",
                    "record": str(destination),
                }
            )
        )
    finally:
        app.dispose()
        reader.dispose()


if __name__ == "__main__":
    anyio.run(main)
