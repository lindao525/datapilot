import json
import sys
from pathlib import Path
from time import monotonic

import anyio
import pytest
from mcp.client.stdio import StdioServerParameters

from datapilot.mcp_client.client import ManagedMCPClient
from datapilot.mcp_client.registry import ContractFailure, ToolRegistry
from datapilot.mcp_server.contracts import tool_definitions
from datapilot.semantic.catalog import CURRENT_VERSION

ROOT = Path(__file__).resolve().parents[1]


class MemoryJournal:
    def __init__(self):
        self.events = []

    def append(self, event):
        self.events.append(event)


def parameters(tmp_path, scope, mode=None):
    secret = tmp_path / "secrets"
    secret.mkdir(exist_ok=True)
    access = secret / "access.json"
    token = "unit-test-access-token-" * 3
    access.write_text(
        json.dumps({"principals": [{"token": token, "scope": scope.model_dump(mode="json")}]}),
        encoding="utf-8",
    )
    return StdioServerParameters(
        command=sys.executable,
        args=[str(ROOT / "tests/mcp_fault_server.py"), mode]
        if mode
        else ["-m", "datapilot.mcp_server"],
        cwd=ROOT,
        env={
            "DATAPILOT_MCP_DATA_DIR": str(tmp_path),
            "DATAPILOT_MCP_DATABASE_URL": "postgresql+psycopg://datapilot_reader:fake-password@127.0.0.1/datapilot_test",
            "DATAPILOT_MCP_ACCESS_FILE": str(access),
            "DATAPILOT_MCP_ACCESS_TOKEN": token,
            "DATAPILOT_MCP_TEST_MARKER": str(tmp_path / "dispatches.jsonl"),
            "TEMP": str(tmp_path),
            "TMP": str(tmp_path),
            "PYTHONUTF8": "1",
        },
    )


def test_registry_rejects_missing_duplicate_or_changed_tools():
    registry = ToolRegistry()
    for tools in (tool_definitions()[:-1], tool_definitions() + [tool_definitions()[0]]):
        with pytest.raises(ContractFailure):
            registry.verify_discovery(tools)
    changed = tool_definitions()
    changed[0].input_schema["additionalProperties"] = True
    with pytest.raises(ContractFailure):
        registry.verify_discovery(changed)
    public = registry.public()
    public["tools"][0]["description"] = "mutated export"
    registry.verify_discovery(tool_definitions())


def test_real_client_reuses_connection_and_journals_local_denials(tmp_path, gateway_scope):
    async def run():
        journal = MemoryJournal()
        gateway = ManagedMCPClient(
            parameters(tmp_path, gateway_scope),
            gateway_scope,
            journal,
            tmp_path / "logs",
            max_calls=4,
        )
        async with gateway:
            assert gateway.state == "ready"
            result = await gateway.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
            )
            assert result.category == "success"
            assert result.connection_id == gateway.connection_id
            unknown = await gateway.call("DO-NOT-ECHO-unknown", {})
            assert unknown.code == "tool_not_registered" and not unknown.dispatched
            invalid = await gateway.call(
                "get_catalog", {"catalog_version": CURRENT_VERSION, "org_id": "forged"}
            )
            assert invalid.code == "invalid_tool_arguments" and not invalid.dispatched
            ambiguous = await gateway.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "销售额"}
            )
            assert ambiguous.code == "ambiguous_metric" and ambiguous.category == "tool"
            exhausted = await gateway.call("get_catalog", {"catalog_version": CURRENT_VERSION})
            assert exhausted.code == "client_call_budget_exceeded"
        assert gateway.state == "closed" and gateway.cleanup_ok
        assert len(journal.events) == 12
        assert "DO-NOT-ECHO" not in str(journal.events)
        after_close = await gateway.call("get_catalog", {"catalog_version": CURRENT_VERSION})
        assert after_close.code == "connection_closed" and not after_close.dispatched

    anyio.run(run)


def test_real_client_waits_for_delayed_bootstrap_without_retry(tmp_path, gateway_scope):
    async def run():
        journal = MemoryJournal()
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, "delayed_bootstrap"),
            gateway_scope,
            journal,
            tmp_path / "logs",
        )
        started = monotonic()
        async with client:
            assert monotonic() - started >= 6
            assert client.state == "ready"
            # Opening the connection performs one ordinary, identity-checked catalog call.
            assert len(journal.events) == 2
            assert {event["tool"] for event in journal.events} == {"get_catalog"}
            assert journal.events[-1]["category"] == "success"
            assert journal.events[-1]["code"] == "ok"
            assert journal.events[-1]["principal_id"] == gateway_scope.principal_id
            assert journal.events[-1]["org_id"] == gateway_scope.org_id
        assert client.state == "closed" and client.cleanup_ok
        events = [
            json.loads(line)
            for line in (tmp_path / "dispatches.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert events == [
            {"phase": "startup"},
            {"phase": "rpc", "method": "server/discover"},
            {"phase": "rpc", "method": "tools/list"},
            {"phase": "rpc", "method": "tools/call", "tool": "get_catalog"},
        ]

    anyio.run(run)


def test_local_discovery_waits_beyond_sdk_ten_second_default_without_retry(tmp_path, gateway_scope):
    async def run():
        journal = MemoryJournal()
        launch = parameters(tmp_path, gateway_scope, "delayed_bootstrap")
        launch.env["DATAPILOT_MCP_TEST_DELAY_SEC"] = "11"
        gateway = ManagedMCPClient(launch, gateway_scope, journal, tmp_path / "logs")
        with anyio.fail_after(60):
            async with gateway:
                assert gateway.state == "ready", {
                    "failure_kind": gateway.bootstrap_failure_kind,
                    "elapsed_ms": gateway.bootstrap_elapsed_ms,
                }
                assert gateway.bootstrap_elapsed_ms >= 11000
                assert len(journal.events) == 2
                assert journal.events[-1]["category"] == "success"
                assert journal.events[-1]["tool"] == "get_catalog"
        assert gateway.state == "closed" and gateway.cleanup_ok
        events = [
            json.loads(line)
            for line in (tmp_path / "dispatches.jsonl").read_text(encoding="utf-8").splitlines()
        ]
        assert events == [
            {"phase": "startup"},
            {"phase": "rpc", "method": "server/discover"},
            {"phase": "rpc", "method": "tools/list"},
            {"phase": "rpc", "method": "tools/call", "tool": "get_catalog"},
        ]

    anyio.run(run)


@pytest.mark.parametrize(
    "mode,category,code",
    [
        ("hang", "timeout", "mcp_call_timeout"),
        ("disconnect", "transport", "mcp_disconnected"),
        ("rpc_error", "protocol", "remote_tool_unavailable"),
        ("header_mismatch", "protocol", "mcp_protocol_error"),
        ("bad_reply", "contract", "invalid_tool_reply"),
        ("replay", "contract", "invalid_tool_reply"),
    ],
)
def test_actual_subprocess_faults_do_not_replay(tmp_path, gateway_scope, mode, category, code):
    async def run():
        journal = MemoryJournal()
        gateway = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, mode),
            gateway_scope,
            journal,
            tmp_path / "logs",
            # Only the hang case measures timeout. Other cases classify replies,
            # so a loaded Windows scheduler must not turn a protocol error into
            # an unrelated 200ms timing assertion. Production still caps at 20s.
            call_timeout=0.2 if mode == "hang" else 3.0,
        )
        async with gateway:
            assert gateway.state == "ready"
            result = await gateway.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
            )
            assert (result.category, result.code) == (category, code)
            assert result.data is None and result.dispatched and result.uncertain
            denied = await gateway.call("get_catalog", {"catalog_version": CURRENT_VERSION})
            assert denied.code == "connection_not_usable" and not denied.dispatched
        assert len((tmp_path / "dispatches.jsonl").read_text().splitlines()) == 1
        assert len(journal.events) == 6
        marker = json.loads((tmp_path / "dispatches.jsonl").read_text().splitlines()[0])
        assert marker["client_call_id"] == result.client_call_id
        assert "DO-NOT-EXPOSE" not in str(result.model_dump()) + str(journal.events)

    anyio.run(run)


@pytest.mark.parametrize(
    "mode,code", [("schema_drift", "registry_mismatch"), ("wrong_identity", "identity_mismatch")]
)
def test_connection_registration_checks_real_peer_identity(tmp_path, gateway_scope, mode, code):
    async def run():
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, mode),
            gateway_scope,
            MemoryJournal(),
            tmp_path / "logs",
        )
        async with client:
            assert client.state == "failed" and client.failure_code == code
            result = await client.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
            )
            assert not result.dispatched and result.data is None
        assert not (tmp_path / "dispatches.jsonl").exists()

    anyio.run(run)


def test_cancelled_real_call_is_recorded_and_not_replayed(tmp_path, gateway_scope):
    async def run():
        journal = MemoryJournal()
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, "hang"), gateway_scope, journal, tmp_path / "logs"
        )
        async with client:
            with anyio.move_on_after(0.2) as cancel_scope:
                await client.call(
                    "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
                )
            assert cancel_scope.cancel_called
            assert journal.events[-1]["code"] == "call_cancelled"
            assert journal.events[-1]["uncertain"]
            assert client.state == "failed"
        assert len((tmp_path / "dispatches.jsonl").read_text().splitlines()) == 1

    anyio.run(run)


def test_missing_journal_prevents_dispatch(tmp_path, gateway_scope):
    class BrokenJournal:
        def append(self, event):
            raise OSError("DO-NOT-EXPOSE")

    async def run():
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope), gateway_scope, BrokenJournal(), tmp_path / "logs"
        )
        async with client:
            assert client.state == "failed"
            result = await client.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
            )
            assert result.code == "journal_unavailable" and not result.dispatched

    anyio.run(run)


def test_terminal_journal_failure_discards_success_and_connection(tmp_path, gateway_scope):
    class FailsAfterStartup(MemoryJournal):
        def append(self, event):
            if event["phase"] == "finished" and len(self.events) >= 3:
                raise OSError("DO-NOT-EXPOSE")
            super().append(event)

    async def run():
        journal = FailsAfterStartup()
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope), gateway_scope, journal, tmp_path / "logs"
        )
        async with client:
            result = await client.call(
                "resolve_metric", {"catalog_version": CURRENT_VERSION, "term": "paid_amount"}
            )
            assert result.code == "journal_unavailable" and result.data is None
            assert result.dispatched and result.uncertain and client.state == "failed"

    anyio.run(run)


def test_api_registry_and_errors_do_not_echo_untrusted_keys(tmp_path, gateway_scope):
    from fastapi.testclient import TestClient

    from datapilot.app import create_app
    from datapilot.config import Settings

    params = parameters(tmp_path, gateway_scope)
    settings = Settings(
        _env_file=None, data_dir=tmp_path, semantic_access_file=tmp_path / "secrets/access.json"
    )
    with TestClient(create_app(settings)) as client:
        headers = {"Authorization": "Bearer " + params.env["DATAPILOT_MCP_ACCESS_TOKEN"]}
        assert client.get("/api/v1/tools").status_code == 401
        assert len(client.get("/api/v1/tools", headers=headers).json()["tools"]) == 6
        response = client.post(
            "/api/v1/tool-calls",
            headers=headers,
            json={
                "tool": "get_catalog",
                "arguments": {"catalog_version": CURRENT_VERSION},
                "DO-NOT-ECHO-this-secret-key": True,
            },
        )
        assert response.status_code == 422 and "DO-NOT-ECHO" not in response.text
        response = client.post(
            "/api/v1/tool-calls", headers=headers, json={"tool": "get_catalog", "arguments": {}}
        )
        assert response.status_code == 503


def test_factory_does_not_accept_forged_scope_or_inherit_model_keys(
    tmp_path, gateway_scope, monkeypatch
):
    from datapilot.config import Settings
    from datapilot.mcp_client.factory import create_gateway

    parameters(tmp_path, gateway_scope)
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path,
        semantic_access_file=tmp_path / "secrets/access.json",
        analytics_database_url="postgresql+psycopg://datapilot_reader:fake-password@127.0.0.1/datapilot_test",
    )
    monkeypatch.setenv("MODEL_API_KEY", "do-not-inherit-me")
    client = create_gateway(settings, gateway_scope, None)
    assert "MODEL_API_KEY" not in client._parameters.env
    assert client._parameters.args == ["-m", "datapilot.mcp_server"]
    with pytest.raises(ValueError):
        create_gateway(settings, gateway_scope.model_copy(update={"org_id": "forged"}), None)


def test_client_rejects_invalid_startup_credential(tmp_path, gateway_scope):
    async def run():
        params = parameters(tmp_path, gateway_scope)
        params.env["DATAPILOT_MCP_ACCESS_TOKEN"] = "invalid-bootstrap-token-" * 3
        client = ManagedMCPClient(params, gateway_scope, MemoryJournal(), tmp_path / "logs")
        async with client:
            assert client.state == "failed"
            result = await client.call("get_catalog", {"catalog_version": CURRENT_VERSION})
            assert result.code == "connection_failed" and not result.dispatched

    anyio.run(run)


def test_cancel_during_registration_closes_partial_sdk_context(tmp_path, gateway_scope):
    async def run():
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, "hang_registration"),
            gateway_scope,
            MemoryJournal(),
            tmp_path / "logs",
        )

        async def owner():
            async with client:
                pytest.fail("Registration should have been cancelled")

        async with anyio.create_task_group() as group:
            group.start_soon(owner)
            # This observes the registration marker, not a cold-start SLA.
            # Discovery itself now has a verified 45s budget; allow it to finish
            # before triggering the cancellation whose cleanup is under test.
            with anyio.fail_after(60):
                while not (tmp_path / "dispatches.jsonl").exists():
                    await anyio.sleep(0.02)
            group.cancel_scope.cancel()
        assert client.state == "closed" and client.cleanup_ok

    anyio.run(run)


def test_parallel_client_call_is_rejected_before_dispatch(tmp_path, gateway_scope):
    async def run():
        journal, outcomes = MemoryJournal(), []
        client = ManagedMCPClient(
            parameters(tmp_path, gateway_scope, "hang"),
            gateway_scope,
            journal,
            tmp_path / "logs",
            call_timeout=0.5,
        )
        async with client:

            async def first():
                outcomes.append(
                    await client.call(
                        "resolve_metric",
                        {"catalog_version": CURRENT_VERSION, "term": "paid_amount"},
                    )
                )

            async with anyio.create_task_group() as group:
                group.start_soon(first)
                with anyio.fail_after(3):
                    while not (tmp_path / "dispatches.jsonl").exists():
                        await anyio.sleep(0.01)
                rejected = await client.call("get_catalog", {"catalog_version": CURRENT_VERSION})
                assert rejected.code == "client_busy" and not rejected.dispatched
            assert outcomes[0].code == "mcp_call_timeout"
        assert len((tmp_path / "dispatches.jsonl").read_text().splitlines()) == 1

    anyio.run(run)


@pytest.mark.parametrize("mutation", ["unit", "extra_metric", "scope", "text"])
def test_client_checks_metric_units_selection_identity_and_content(gateway_scope, mutation):
    from uuid import uuid4

    from datapilot.mcp_server.server import pack_result
    from datapilot.semantic.catalog import load_catalog
    from datapilot.semantic.models import QueryRequest
    from datapilot.semantic.planner import plan_query

    arguments = {
        "request": {
            "catalog_version": CURRENT_VERSION,
            "metrics": ["net_sales"],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
        }
    }
    plan = plan_query(
        QueryRequest.model_validate(arguments["request"]), gateway_scope, load_catalog()
    )
    data = {
        "plan_id": plan.plan_id,
        "catalog_version": CURRENT_VERSION,
        "catalog_sha256": plan.catalog_sha256,
        "scope": {
            "principal_id": gateway_scope.principal_id,
            "org_id": gateway_scope.org_id,
            "label": gateway_scope.label,
        },
        "selection": plan.request.model_dump(mode="json"),
        "totals": {"net_sales": {"value": 25000, "unit": "CNY_cent", "unavailable_reason": None}},
        "rows": [],
        "row_count": 0,
        "truncated": False,
        "warnings": list(plan.warnings),
        "execution_source": "postgresql_compiled_semantics",
    }
    payload = {
        "contract_version": "datapilot-tools-v1",
        "call_id": str(uuid4()),
        "ok": True,
        "data": data,
        "error": None,
    }
    ToolRegistry().validate_reply("query_metrics", arguments, pack_result(payload), gateway_scope)
    if mutation == "unit":
        data["totals"]["net_sales"]["unit"] = "CNY"
    elif mutation == "extra_metric":
        data["totals"]["hidden"] = {"value": 1, "unit": "orders", "unavailable_reason": None}
    elif mutation == "scope":
        data["scope"]["org_id"] = "forged"
    reply = pack_result(payload)
    if mutation == "text":
        reply.content[0].text = "{}"
    with pytest.raises(ContractFailure):
        ToolRegistry().validate_reply("query_metrics", arguments, reply, gateway_scope)
