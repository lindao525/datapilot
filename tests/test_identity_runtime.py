"""Live identity gates use no PostgreSQL, provider, Redis, or subprocess IO."""

import asyncio
from contextlib import nullcontext
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import pytest
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import SecretStr

from datapilot.api import events
from datapilot.identity.models import IdentityError
from datapilot.identity.store import IdentityStore
from datapilot.mcp_client import factory
from datapilot.mcp_server.server import ToolService
from datapilot.mcp_server.settings import MCPSettings, bind_scope, resolve_delegation
from datapilot.semantic import access
from datapilot.semantic.catalog import CURRENT_VERSION, digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.worker import TaskWorker


def request_for(scope, role="analyst", method="GET"):
    context = SimpleNamespace(scope=scope, role=role)
    request = SimpleNamespace(
        app=SimpleNamespace(
            state=SimpleNamespace(
                settings=SimpleNamespace(auth_mode="database"), db_engine=object()
            )
        ),
        state=SimpleNamespace(),
        method=method,
        url=SimpleNamespace(path="/api/v1/analyses"),
    )
    return request, context


def test_database_authentication_records_server_context_and_never_reads_file(
    gateway_scope, monkeypatch
):
    request, context = request_for(gateway_scope)
    authenticate = Mock(return_value=context)
    monkeypatch.setattr(IdentityStore, "authenticate", authenticate)
    monkeypatch.setattr(access, "load_access", Mock(side_effect=AssertionError("legacy IO")))
    credentials = HTTPAuthorizationCredentials(scheme="Bearer", credentials="session-opaque")
    assert access.authenticate_request(request, credentials) == gateway_scope
    assert request.state.auth_context is context
    assert request.state.auth_token == "session-opaque"
    authenticate.assert_called_once_with("session-opaque")


def test_database_unavailable_fails_closed(gateway_scope, monkeypatch):
    request, _ = request_for(gateway_scope)
    monkeypatch.setattr(
        IdentityStore,
        "authenticate",
        Mock(side_effect=IdentityError("identity_unavailable", "身份服务不可用", status=503)),
    )
    legacy = Mock(side_effect=AssertionError("legacy IO"))
    monkeypatch.setattr(access, "load_access", legacy)
    with pytest.raises(SemanticError) as caught:
        access.authenticate_request(request, SimpleNamespace(credentials="opaque"))
    assert caught.value.code == "identity_unavailable"
    legacy.assert_not_called()


def test_unexpected_authentication_infrastructure_error_is_sanitized(gateway_scope, monkeypatch):
    request, _ = request_for(gateway_scope)
    monkeypatch.setattr(
        IdentityStore, "authenticate", Mock(side_effect=RuntimeError("private-driver-credential"))
    )
    with pytest.raises(SemanticError) as caught:
        access.authenticate_request(request, SimpleNamespace(credentials="opaque"))
    assert caught.value.code == "identity_unavailable"
    assert caught.value.status == 503
    assert "private-driver-credential" not in caught.value.message


def test_runtime_revocation_stops_before_new_paid_call(gateway_scope, monkeypatch):
    from datapilot.analysis.runtime import QueryRuntime

    runner = QueryRuntime.__new__(QueryRuntime)
    runner.settings = SimpleNamespace(auth_mode="database")
    runner.scope, runner.engine = gateway_scope, object()
    runner.model_attempts = 0
    runner.model = None
    runner.model_factory = Mock(side_effect=AssertionError("paid IO"))
    monkeypatch.setattr(
        IdentityStore,
        "authorize_scope",
        Mock(side_effect=IdentityError("identity_action_denied", "角色已撤销", status=403)),
    )
    with pytest.raises(SemanticError, match="角色已撤销"):
        asyncio.run(runner._propose("intent"))
    runner.model_factory.assert_not_called()
    assert runner.model_attempts == 0


def test_gateway_bootstrap_contains_only_reader_and_internal_delegation(
    gateway_scope, monkeypatch, tmp_path
):
    settings = SimpleNamespace(
        auth_mode="database",
        data_dir=tmp_path,
        analytics_database_url=SecretStr("postgresql+psycopg://datapilot_reader:p@db/data"),
    )
    delegate = Mock(return_value="delegation-" + "x" * 40)
    monkeypatch.setattr(IdentityStore, "delegate", delegate)
    capture = Mock(return_value=object())
    monkeypatch.setattr(factory, "ManagedMCPClient", capture)
    monkeypatch.setattr(factory, "CallJournal", Mock())
    monkeypatch.setattr(factory, "load_access", Mock(side_effect=AssertionError("legacy IO")))
    factory.create_gateway(settings, gateway_scope, object())
    env = capture.call_args.args[0].env
    assert env["DATAPILOT_MCP_DELEGATION"] == "delegation-" + "x" * 40
    assert env["DATAPILOT_MCP_AUTH_MODE"] == "database"
    assert "datapilot_reader" in env["DATAPILOT_MCP_DATABASE_URL"]
    assert not any(
        "SESSION" in name or "ACCESS_TOKEN" in name or "ACCESS_FILE" in name for name in env
    )
    delegate.assert_called_once_with(gateway_scope)


def test_delegation_resolver_validates_scope_digest(gateway_scope):
    connection = Mock()
    connection.execution_options.return_value = connection
    connection.scalar.return_value = {
        "scope": gateway_scope.model_dump(mode="json"),
        "scope_sha256": digest(gateway_scope),
        "role": "viewer",
    }
    engine = Mock()
    engine.connect.return_value.__enter__ = Mock(return_value=connection)
    engine.connect.return_value.__exit__ = Mock(return_value=False)
    assert resolve_delegation(engine, "opaque") == (gateway_scope, "viewer")
    connection.scalar.return_value["scope_sha256"] = "0" * 64
    with pytest.raises(SemanticError) as caught:
        resolve_delegation(engine, "opaque")
    assert caught.value.code == "access_revoked"


def test_database_bind_scope_marks_reader_engine(gateway_scope, monkeypatch):
    from datapilot.mcp_server import settings as module

    settings = MCPSettings.model_construct(auth_mode="database", delegation=SecretStr("opaque"))
    engine = SimpleNamespace()
    monkeypatch.setattr(module, "resolve_delegation", Mock(return_value=(gateway_scope, "analyst")))
    assert bind_scope(settings, engine) == gateway_scope
    assert engine._datapilot_delegation == "opaque"
    assert engine._datapilot_auth_mode == "database"


@pytest.mark.parametrize("second", ["viewer", "revoked", "scope_changed"])
def test_tool_result_is_withheld_when_identity_changes(gateway_scope, monkeypatch, second):
    from datapilot.mcp_server import server

    engine = SimpleNamespace(_datapilot_auth_mode="database", _datapilot_delegation="opaque")
    if second == "revoked":
        final = SemanticError("access_revoked", "身份已撤销", status=403)
    elif second == "scope_changed":
        final = (gateway_scope.model_copy(update={"label": "changed"}), "analyst")
    else:
        final = (gateway_scope, second)
    resolve = Mock(side_effect=[(gateway_scope, "analyst"), final])
    monkeypatch.setattr(server, "resolve_delegation", resolve)
    service = ToolService(gateway_scope, engine, Mock())
    monkeypatch.setattr(service, "_perform", Mock(return_value={"private": "facts"}))
    result = service.invoke("query_metrics", {})
    assert result.is_error
    assert result.structured_content["data"] is None
    assert "facts" not in result.content[0].text


def test_viewer_can_read_scoped_metadata(gateway_scope, monkeypatch):
    from datapilot.mcp_server import server

    engine = SimpleNamespace(_datapilot_auth_mode="database", _datapilot_delegation="opaque")
    monkeypatch.setattr(server, "resolve_delegation", Mock(return_value=(gateway_scope, "viewer")))
    result = ToolService(gateway_scope, engine, Mock()).invoke(
        "get_catalog", {"catalog_version": CURRENT_VERSION}
    )
    assert not result.is_error


def test_worker_reconstructs_scope_from_live_grant_without_session(gateway_scope, monkeypatch):
    authorize = Mock(return_value=SimpleNamespace(scope=gateway_scope))
    monkeypatch.setattr(IdentityStore, "authorize_binding", authorize)
    worker = TaskWorker(
        SimpleNamespace(auth_mode="database"),
        SimpleNamespace(engine=object()),
        object(),
        object(),
        scope_loader=Mock(side_effect=AssertionError("legacy IO")),
    )
    job = {
        "principal_id": gateway_scope.principal_id,
        "org_id": gateway_scope.org_id,
        "scope_sha256": digest(gateway_scope),
    }
    assert worker._scope(job) == gateway_scope
    authorize.assert_called_once_with(
        gateway_scope.principal_id, gateway_scope.org_id, digest(gateway_scope), action="analyze"
    )


def test_identity_outage_defers_queue_delivery_without_starting_analysis(
    gateway_scope, monkeypatch
):
    from test_task_worker import Broker, Store

    log = []
    store = Store(gateway_scope, log)
    store.engine = object()
    service = SimpleNamespace(resume=AsyncMock())
    worker = TaskWorker(SimpleNamespace(auth_mode="database"), store, Broker(log), service)
    monkeypatch.setattr(
        IdentityStore,
        "authorize_binding",
        Mock(side_effect=IdentityError("identity_unavailable", "身份服务暂时不可用", status=503)),
    )
    from uuid import uuid4

    asyncio.run(worker.process_message("1-0", str(uuid4())))
    assert ("defer", "identity_unavailable") in log
    assert not any(entry[0] == "reject" for entry in log)
    service.resume.assert_not_awaited()


@pytest.mark.parametrize("cached", [False, True])
def test_new_operations_require_live_role_but_cached_receipts_remain_adoptable(
    gateway_scope, monkeypatch, cached
):
    from datapilot.recovery.store import JobStore

    engine = SimpleNamespace(_datapilot_auth_mode="database")
    store = JobStore(engine)
    token = SimpleNamespace(
        principal_id=gateway_scope.principal_id,
        org_id=gateway_scope.org_id,
        scope_sha256=digest(gateway_scope),
        query_id="q",
    )
    existing = {"input_sha256": "a" * 64, "kind": "model", "status": "succeeded"}
    connection = Mock()
    connection.execute.return_value.mappings.return_value.one_or_none.return_value = (
        existing if cached else None
    )
    monkeypatch.setattr(store, "tx", lambda _: nullcontext(connection))
    monkeypatch.setattr(store, "_checked", Mock(return_value={}))
    authorize = Mock(side_effect=IdentityError("identity_forbidden", "授权已撤销", status=403))
    monkeypatch.setattr(IdentityStore, "authorize_binding", authorize)
    if cached:
        assert store.begin_operation(token, "key", "model", "a" * 64)["created"] is False
        authorize.assert_not_called()
    else:
        with pytest.raises(SemanticError, match="授权已撤销"):
            store.begin_operation(token, "key", "model", "a" * 64)
        assert connection.execute.call_count == 1
        authorize.assert_called_once_with(
            gateway_scope.principal_id,
            gateway_scope.org_id,
            digest(gateway_scope),
            action="analyze",
        )


def test_durable_tool_revocation_after_operation_admission_prevents_dispatch(
    gateway_scope, monkeypatch
):
    from datapilot.recovery.runtime import DurableRuntime

    runner = DurableRuntime.__new__(DurableRuntime)
    runner.settings = SimpleNamespace(auth_mode="database")
    runner.engine, runner.scope, runner.token = object(), gateway_scope, object()
    runner.latest = SimpleNamespace(active="step1")
    runner.store = SimpleNamespace(
        begin_operation=Mock(
            return_value={"status": "dispatching", "encrypted_result": None, "created": True}
        ),
        finish_operation=Mock(),
    )
    runner.vault = SimpleNamespace(seal=Mock(return_value="sealed-refusal"))
    runner.gateway = SimpleNamespace(call=AsyncMock())
    monkeypatch.setattr(runner, "check_cancelled", AsyncMock())
    monkeypatch.setattr(runner, "operation_binding", Mock(return_value={}))
    monkeypatch.setattr(
        IdentityStore,
        "authorize_scope",
        Mock(side_effect=IdentityError("identity_action_denied", "角色已撤销", status=403)),
    )
    with pytest.raises(SemanticError, match="角色已撤销"):
        asyncio.run(runner._call("query_metrics", {}))
    runner.gateway.call.assert_not_awaited()
    assert runner.store.finish_operation.call_args.kwargs == {"status": "failed"}


def test_durable_model_adopts_receipt_before_gate_but_checks_before_new_dispatch(
    gateway_scope, monkeypatch
):
    from datapilot.recovery import runtime

    runner = runtime.DurableRuntime.__new__(runtime.DurableRuntime)
    runner.settings = SimpleNamespace(auth_mode="database")
    runner.engine, runner.scope, runner.token = object(), gateway_scope, object()
    runner.vault = SimpleNamespace(seal=Mock(return_value="sealed-refusal"))
    runner.store = SimpleNamespace(
        begin_operation=Mock(
            return_value={"created": True, "model_call_id": None, "encrypted_result": None}
        ),
        finish_operation=Mock(),
    )
    runner.model = SimpleNamespace(plan=Mock(side_effect=AssertionError("paid IO")))
    state = SimpleNamespace(steps=(), done=(), results={}, revisions=0)
    monkeypatch.setattr(runner, "check_cancelled", AsyncMock())
    monkeypatch.setattr(runner, "refresh", AsyncMock())
    monkeypatch.setattr(runner, "fault_point", AsyncMock())
    monkeypatch.setattr(runner, "_adopt", AsyncMock(return_value=None))
    monkeypatch.setattr(runner, "model_context", Mock(return_value={}))
    monkeypatch.setattr(runner, "operation_binding", Mock(return_value={}))
    monkeypatch.setattr(runtime, "RecoveryModelReceipt", Mock())
    monkeypatch.setattr(
        IdentityStore,
        "authorize_scope",
        Mock(side_effect=IdentityError("identity_action_denied", "角色已撤销", status=403)),
    )
    with pytest.raises(SemanticError, match="角色已撤销"):
        asyncio.run(runner.propose(state, initial=True))
    runner._adopt.assert_awaited_once()
    runner.model.plan.assert_not_called()
    assert runner.store.finish_operation.call_args.kwargs == {"status": "failed"}


def test_unreserved_model_reclaim_requires_current_analysis_role(gateway_scope, monkeypatch):
    from datapilot.recovery.store import JobStore

    store = JobStore(SimpleNamespace(_datapilot_auth_mode="database"))
    token = SimpleNamespace(
        principal_id=gateway_scope.principal_id,
        org_id=gateway_scope.org_id,
        scope_sha256=digest(gateway_scope),
        query_id="q",
    )
    connection = Mock()
    connection.execute.return_value.mappings.return_value.one_or_none.return_value = {
        "kind": "model",
        "status": "dispatching",
        "model_call_id": None,
        "input_sha256": "a" * 64,
    }
    monkeypatch.setattr(store, "tx", lambda _: nullcontext(connection))
    monkeypatch.setattr(store, "_checked", Mock())
    monkeypatch.setattr(
        IdentityStore,
        "authorize_binding",
        Mock(side_effect=IdentityError("identity_forbidden", "授权已撤销", status=403)),
    )
    with pytest.raises(SemanticError, match="授权已撤销"):
        store.reclaim_unreserved_model(token, "key", "a" * 64)
    assert connection.execute.call_count == 1


def test_sse_checks_revocation_before_each_buffered_event(gateway_scope, monkeypatch):
    request, _ = request_for(gateway_scope)
    request.is_disconnected = AsyncMock(return_value=False)
    monkeypatch.setattr(events, "_fresh_access", Mock(side_effect=[True, True, True, False]))
    task_service = SimpleNamespace(status=AsyncMock())
    initial = {"events": [{"sequence": 1}, {"sequence": 2}], "terminal": True, "latest_sequence": 2}

    async def collect():
        return [
            frame
            async for frame in events._stream(
                request,
                task_service,
                object(),
                gateway_scope,
                "opaque",
                initial,
                {"query_id": "q"},
                0,
            )
        ]

    frames = asyncio.run(collect())
    assert len(frames) == 3
    assert "id: 1" in frames[1]
    assert "access_revoked" in frames[2]
    assert not any("id: 2" in frame for frame in frames)
    task_service.status.assert_not_awaited()
