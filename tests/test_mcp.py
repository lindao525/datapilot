import json
import os
import subprocess
import sys
from threading import Event

import anyio
import pytest
from jsonschema import Draft202012Validator
from mcp import Client, MCPError

from datapilot.mcp_server.audit import AuditLog
from datapilot.mcp_server.contracts import DEFINITIONS, MAX_RESPONSE_BYTES, tool_definitions
from datapilot.mcp_server.server import CallBudget, ToolService, create_server
from datapilot.mcp_server.settings import MCPSettings, bind_scope
from datapilot.semantic.catalog import CURRENT_VERSION
from datapilot.semantic.models import DimensionFilter


class NoDatabase:
    disposed = False

    def connect(self):
        raise AssertionError("Metadata and denied candidates must not connect")

    def dispose(self):
        self.disposed = True


def test_audit_correlation_is_bounded_and_never_changes_scope(gateway_scope):
    from uuid import uuid4

    events = []
    identifier = str(uuid4())
    service = ToolService(gateway_scope, NoDatabase(), events.append)
    result = service.invoke(
        "get_catalog",
        {"catalog_version": CURRENT_VERSION},
        correlation={
            "client_call_id": identifier,
            "connection_id": "DO-NOT-ECHO",
            "principal_id": "forged",
            "token": "DO-NOT-ECHO",
        },
    )
    assert not result.is_error
    assert all(event["client_call_id"] == identifier for event in events)
    assert all(event["principal_id"] == gateway_scope.principal_id for event in events)
    assert "DO-NOT-ECHO" not in json.dumps(events)


def test_tool_schemas_are_strict_and_responses_conform(gateway_scope):
    events = []
    service = ToolService(gateway_scope, NoDatabase(), events.append)
    for tool in tool_definitions():
        Draft202012Validator.check_schema(tool.input_schema)
        Draft202012Validator.check_schema(tool.output_schema)
        assert tool.input_schema["additionalProperties"] is False
        assert tool.annotations.read_only_hint
        assert not {"org_id", "token", "database_url", "scope", "limits"} & set(
            tool.input_schema["properties"]
        )
    result = service.invoke("get_catalog", {"catalog_version": CURRENT_VERSION})
    assert not result.is_error
    assert result.structured_content["data"]["sql_policy"]["raw_sql_available"]
    assert json.loads(result.content[0].text) == result.structured_content
    assert [event["event"] for event in events] == ["started", "finished"]
    assert events[0]["call_id"] == result.structured_content["call_id"]


@pytest.mark.parametrize(
    "name,arguments,code",
    [
        ("get_catalog", {"catalog_version": "unpublished"}, "catalog_version_unavailable"),
        (
            "get_catalog",
            {"catalog_version": CURRENT_VERSION, "org_id": "org_background"},
            "invalid_arguments",
        ),
        (
            "get_catalog",
            {"catalog_version": CURRENT_VERSION, "database_url": "private-value"},
            "invalid_arguments",
        ),
        ("get_catalog", {}, "invalid_arguments"),
        (
            "resolve_metric",
            {"catalog_version": CURRENT_VERSION, "term": "销售额"},
            "ambiguous_metric",
        ),
        ("unknown-secret-name", {"private-key-name": "private-value"}, "unknown_tool"),
        ("get_catalog", {"large": "x" * 17000}, "request_too_large"),
        (
            "query_sql",
            {"catalog_version": CURRENT_VERSION, "sql": "DELETE FROM retail.orders"},
            "sql_not_allowed",
        ),
        (
            "query_sql",
            {
                "catalog_version": CURRENT_VERSION,
                "sql": "SELECT pg_sleep(1) FROM retail.metric_events",
            },
            "sql_not_allowed",
        ),
        (
            "validate_sql",
            {"catalog_version": CURRENT_VERSION, "sql": "SELECT org_id FROM retail.metric_events"},
            "column_not_allowed",
        ),
    ],
)
def test_tool_denials_do_not_touch_database_or_echo_input(gateway_scope, name, arguments, code):
    events = []
    service = ToolService(gateway_scope, NoDatabase(), events.append)
    result = service.invoke(name, arguments)
    assert result.is_error
    payload = result.structured_content
    assert payload["data"] is None and payload["error"]["code"] == code
    text = result.content[0].text + json.dumps(events)
    assert "private-value" not in text and "private-key-name" not in text
    assert "unknown-secret-name" not in text
    assert events[-1]["code"] == code


def test_partial_scope_and_static_sql_validation(gateway_scope):
    partial = gateway_scope.model_copy(
        update={
            "metric_ids": frozenset({"paid_amount"}),
            "dimension_ids": frozenset({"channel"}),
            "mandatory_filters": (DimensionFilter(dimension="region", values=("east",)),),
        }
    )
    service = ToolService(partial, NoDatabase(), lambda event: None)
    args = {"catalog_version": CURRENT_VERSION}
    data = service.invoke("get_catalog", args).structured_content["data"]
    assert [item["id"] for item in data["metrics"]] == ["paid_amount"]
    assert data["sql_policy"]["raw_sql_available"] is False
    assert "region_id" not in data["dataset"]["columns"]
    denied = service.invoke(
        "query_sql", args | {"sql": "SELECT count(*) FROM retail.metric_events"}
    )
    assert denied.structured_content["error"]["code"] == "sql_access_not_granted"
    full = ToolService(gateway_scope, NoDatabase(), lambda event: None)
    validated = full.invoke(
        "validate_sql", args | {"sql": "SELECT count(*) FROM retail.metric_events"}
    )
    assert not validated.is_error
    assert validated.structured_content["data"]["cost_checked"] is False


def test_failures_and_oversized_results_are_sanitized(gateway_scope, monkeypatch):
    service = ToolService(gateway_scope, NoDatabase(), lambda event: None)

    def fail(*args):
        raise RuntimeError("DO-NOT-EXPOSE-password-or-dsn")

    monkeypatch.setattr(service, "perform", fail)
    result = service.invoke("get_catalog", {})
    assert result.structured_content["error"]["code"] == "internal_error"
    assert "DO-NOT-EXPOSE" not in result.content[0].text
    monkeypatch.setattr(service, "perform", lambda *args: {"secret": "x" * MAX_RESPONSE_BYTES})
    result = service.invoke("get_catalog", {})
    assert result.structured_content["error"]["code"] == "tool_result_too_large"
    assert result.structured_content["data"] is None
    # Even sub-cap data can exceed the duplicated text + structured wire envelope.
    monkeypatch.setattr(service, "perform", lambda *args: {"secret": '"' * 100000})
    assert (
        service.invoke("get_catalog", {}).structured_content["error"]["code"]
        == "tool_result_too_large"
    )


def test_missing_audit_prevents_execution(gateway_scope):
    def unavailable(event):
        raise OSError("DO-NOT-EXPOSE-storage-details")

    result = ToolService(gateway_scope, NoDatabase(), unavailable).invoke("query_sql", {})
    assert result.is_error and result.structured_content["data"] is None
    assert "DO-NOT-EXPOSE" not in result.content[0].text


def test_bad_output_contract_has_terminal_audit_and_no_data(gateway_scope, monkeypatch):
    events = []
    service = ToolService(gateway_scope, NoDatabase(), events.append)
    monkeypatch.setattr(service, "perform", lambda *args: {"wrong": "DO-NOT-EXPOSE"})
    result = service.invoke("get_catalog", {"catalog_version": CURRENT_VERSION})
    assert result.is_error and result.structured_content["data"] is None
    assert result.structured_content["error"]["code"] == "result_contract_violation"
    assert events[-1]["event"] == "finished"
    assert events[-1]["code"] == "result_contract_violation"
    assert "DO-NOT-EXPOSE" not in result.content[0].text + json.dumps(events)


def test_audit_is_json_and_rotates_under_d_drive(tmp_path):
    audit = AuditLog(tmp_path)
    audit.handler.maxBytes = 300
    try:
        for index in range(15):
            audit({"call_id": str(index), "event": "finished", "code": "ok", "padding": "x" * 100})
    finally:
        audit.close()
    files = list(tmp_path.glob("mcp-tools-*.jsonl*"))
    assert 1 < len(files) <= 4
    for path in files:
        assert path.drive.upper() == "D:"
        for line in path.read_text(encoding="utf-8").splitlines():
            assert json.loads(line)["event"] == "finished"


def test_real_inprocess_protocol_metadata_cannot_claim_identity(gateway_scope):
    async def scenario():
        engine, events = NoDatabase(), []
        server = create_server(gateway_scope, engine, events.append)
        async with Client(server) as client:
            assert client.protocol_version == "2026-07-28"
            tools = await client.list_tools()
            assert {tool.name for tool in tools.tools} == set(DEFINITIONS)
            result = await client.call_tool(
                "get_catalog",
                {"catalog_version": CURRENT_VERSION},
                meta={"datapilot/org_id": "org_background"},
            )
            assert result.structured_content["data"]["scope"]["org_id"] == "org_reference"
            with pytest.raises(MCPError) as error:
                await client.call_tool("unknown", {})
            assert error.value.code == -32602 and error.value.data["code"] == "unknown_tool"
        assert engine.disposed

    anyio.run(scenario)


def test_concurrent_protocol_call_is_rejected_and_audited(gateway_scope, monkeypatch):
    entered, release = Event(), Event()
    original = ToolService.perform

    def hold(self, name, arguments):
        entered.set()
        assert release.wait(5)
        return original(self, name, arguments)

    monkeypatch.setattr(ToolService, "perform", hold)

    async def scenario():
        events, results = [], []
        async with Client(create_server(gateway_scope, NoDatabase(), events.append)) as client:

            async def first():
                results.append(
                    await client.call_tool("get_catalog", {"catalog_version": CURRENT_VERSION})
                )

            async with anyio.create_task_group() as group:
                group.start_soon(first)
                await anyio.to_thread.run_sync(entered.wait, 3)
                try:
                    busy = await client.call_tool(
                        "get_catalog", {"catalog_version": CURRENT_VERSION}
                    )
                    assert busy.structured_content["error"]["code"] == "tool_busy"
                finally:
                    release.set()
            assert not results[0].is_error
            assert sorted(event["code"] for event in events if event["event"] == "finished") == [
                "ok",
                "tool_busy",
            ]

    anyio.run(scenario)


def test_call_budget_uses_sliding_window_without_sleep():
    now = [10.0]
    budget = CallBudget(limit=2, clock=lambda: now[0])
    assert budget.allow() and budget.allow() and not budget.allow()
    now[0] = 70.0
    assert budget.allow()


def test_protocol_rate_limit_is_audited(gateway_scope):
    async def scenario():
        events = []
        async with Client(
            create_server(gateway_scope, NoDatabase(), events.append, rate_limit=1)
        ) as client:
            result = await client.call_tool("get_catalog", {"catalog_version": CURRENT_VERSION})
            assert not result.is_error
            denied = await client.call_tool("get_catalog", {"catalog_version": CURRENT_VERSION})
            assert denied.is_error
            assert denied.structured_content["error"]["code"] == "tool_rate_limited"
            assert events[-1]["code"] == "tool_rate_limited"

    anyio.run(scenario)


def test_bootstrap_settings_and_invalid_credential(tmp_path):
    access = tmp_path / "secrets/access.json"
    access.parent.mkdir()
    access.write_text('{"principals":[]}', encoding="utf-8")
    settings = MCPSettings(
        data_dir=tmp_path,
        database_url=(
            "postgresql+psycopg://datapilot_reader:" + "x" * 32 + "@127.0.0.1/datapilot_test"
        ),
        access_file=access,
        access_token="x" * 32,
    )
    with pytest.raises(ValueError):
        bind_scope(settings)
    with pytest.raises(ValueError):
        MCPSettings(**(settings.model_dump() | {"access_file": tmp_path / "outside.json"}))
    with pytest.raises(ValueError):
        MCPSettings(
            **(
                settings.model_dump()
                | {"database_url": "postgresql+psycopg://datapilot_owner:x@localhost/db"}
            )
        )


def test_mcp_bootstrap_does_not_read_application_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("DATAPILOT_DATABASE_ENABLED", "true")
    monkeypatch.setenv("DATAPILOT_DATABASE_URL", "do-not-read-unrelated-writer-credential")
    monkeypatch.setenv("DATAPILOT_PORT", "not-a-port")
    settings = MCPSettings(
        data_dir=tmp_path,
        database_url="postgresql+psycopg://datapilot_reader:fake-password@127.0.0.1/datapilot_test",
        access_file=tmp_path / "secrets/access.json",
        access_token="x" * 32,
    )
    assert settings.data_dir == tmp_path


def test_unconfigured_child_fails_without_stdout_or_secret_traceback(tmp_path):
    env = {key: value for key, value in os.environ.items() if not key.startswith("DATAPILOT_")}
    env.update(
        {
            "TEMP": str(tmp_path),
            "TMP": str(tmp_path),
            "PYTHONUTF8": "1",
            "DATAPILOT_MCP_ACCESS_TOKEN": "DO-NOT-EXPOSE",
        }
    )
    result = subprocess.run(
        [sys.executable, "-m", "datapilot.mcp_server"], env=env, capture_output=True, timeout=15
    )
    assert result.returncode == 2 and result.stdout == b""
    assert b"DO-NOT-EXPOSE" not in result.stderr and b"Traceback" not in result.stderr
