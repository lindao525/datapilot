"""HTTP observability contracts with real auth guards and no external services."""

import logging
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import AsyncMock, Mock
from uuid import UUID, uuid4

import pytest
from test_identity_api import BODY, HEADERS, QUERY_ID, TOKEN, identity
from test_identity_api import identity_api as identity_api

from datapilot.observability.logging import SafeJSONFormatter
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

AUDIT_PATHS = [f"/api/v1/{kind}/{QUERY_ID}/audit" for kind in ("tasks", "queries")]
METRICS = "/api/v1/observability/metrics"


@pytest.fixture
def audit_api(identity_api, monkeypatch):
    api = identity_api
    reader = Mock()
    reader.audit.return_value = {
        "version": "audit.v1",
        "query_id": QUERY_ID,
        "trace_id": UUID(QUERY_ID).hex,
        "coverage": {"kind": "legacy_facts_only"},
        "spans": [],
    }
    reader.metrics.return_value = {"version": "metrics.v1", "window_hours": 24}
    factory = Mock(return_value=reader)
    monkeypatch.setattr("datapilot.api.observability.AuditReader", factory)
    api.reader, api.reader_factory = reader, factory
    return api


@pytest.mark.parametrize("path", AUDIT_PATHS)
def test_audit_aliases_pass_actual_trusted_scope_and_return_private_headers(audit_api, path):
    api = audit_api
    api.state.context = identity(role="viewer")
    response = api.client.get(
        path + "?org_id=forged&principal_id=forged",
        headers=HEADERS | {"X-Org-Id": "forged", "X-Role": "org_admin"},
    )
    assert response.status_code == 200
    assert response.json() == api.reader.audit.return_value
    api.reader_factory.assert_called_once_with(api.engine)
    api.reader.audit.assert_called_once_with(QUERY_ID, api.state.context.scope)
    assert isinstance(api.reader.audit.call_args.args[1], TrustedScope)
    assert api.reader.audit.call_args.args[1] is api.state.context.scope
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-task-trace-id"] == UUID(QUERY_ID).hex
    assert api.store.authenticate.call_count == 2


@pytest.mark.parametrize("path", AUDIT_PATHS)
def test_cross_scope_missing_audit_has_same_404_without_trace(audit_api, path):
    api = audit_api
    api.reader.audit.side_effect = SemanticError(
        "query_not_available", "查询记录不存在或不在当前范围", status=404
    )
    response = api.client.get(path, headers=HEADERS)
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "query_not_available"
    assert QUERY_ID not in response.text
    assert "x-task-trace-id" not in response.headers
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", AUDIT_PATHS + [METRICS])
def test_audit_and_metrics_disabled_database_are_controlled_503(audit_api, path):
    audit_api.app.state.db_engine = None
    try:
        response = audit_api.client.get(path, headers=HEADERS)
    finally:
        audit_api.app.state.db_engine = audit_api.engine
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "audit_unavailable"
    assert "x-task-trace-id" not in response.headers
    assert response.headers["cache-control"] == "no-store"
    audit_api.reader_factory.assert_not_called()


@pytest.mark.parametrize("hours", [1, 24, 168])
def test_metrics_window_passes_trusted_scope_and_labels_local_writer_health(audit_api, hours):
    response = audit_api.client.get(METRICS, params={"window_hours": hours}, headers=HEADERS)
    assert response.status_code == 200
    audit_api.reader.metrics.assert_called_once_with(
        audit_api.state.context.scope, window_hours=hours
    )
    result = response.json()
    assert result["version"] == "metrics.v1"
    assert result["writer_health"]["scope"] == "current_api_process_only"
    assert isinstance(result["writer_health"]["dropped"], dict)
    assert response.headers["cache-control"] == "no-store"
    assert "x-task-trace-id" not in response.headers


@pytest.mark.parametrize("value", ["0", "169", "-1", "1.5", "private-invalid-window"])
def test_metrics_out_of_bounds_or_wrong_type_stops_before_reader(audit_api, value):
    response = audit_api.client.get(METRICS, params={"window_hours": value}, headers=HEADERS)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert value not in response.text
    audit_api.reader_factory.assert_not_called()


@pytest.mark.parametrize("path", AUDIT_PATHS + [METRICS])
def test_observability_requires_live_identity_before_reader(audit_api, path):
    response = audit_api.client.get(path)
    assert response.status_code == 401
    audit_api.reader_factory.assert_not_called()


def test_audit_bad_uuid_is_422_without_echoing_identifier(audit_api):
    response = audit_api.client.get("/api/v1/tasks/private-query-id/audit", headers=HEADERS)
    assert response.status_code == 422
    assert "private-query-id" not in response.text
    audit_api.reader_factory.assert_not_called()


@pytest.mark.parametrize("path", [AUDIT_PATHS[0], METRICS])
@pytest.mark.parametrize("change", ["revoke", "scope", "role"])
def test_audit_and_metrics_recheck_authorization_before_returning(audit_api, path, change):
    api = audit_api
    entered, release = Event(), Event()

    def blocked_read(*args, **kwargs):
        entered.set()
        assert release.wait(10)
        return {"version": "audit.v1", "private": "inflight-scope-evidence"}

    target = api.reader.metrics if path == METRICS else api.reader.audit
    target.side_effect = blocked_read
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(api.client.get, path, headers=HEADERS)
        try:
            assert entered.wait(10)
            if change == "revoke":
                api.state.sessions.clear()
            elif change == "role":
                api.state.context = api.state.context.model_copy(update={"role": "viewer"})
            else:
                scope = api.state.context.scope.model_copy(update={"metric_ids": frozenset()})
                api.state.context = api.state.context.model_copy(update={"scope": scope})
        finally:
            release.set()
        response = pending.result(timeout=10)
    assert response.status_code == 401
    assert response.json()["error"]["code"] == (
        "unauthenticated" if change == "revoke" else "identity_changed"
    )
    assert "inflight-scope-evidence" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_request_ids_are_fresh_server_uuids_and_ignore_incoming_trace(audit_api):
    supplied_id = str(uuid4())
    headers = HEADERS | {
        "X-Request-ID": supplied_id,
        "X-Task-Trace-ID": "f" * 32,
        "traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
    }
    responses = [audit_api.client.get(AUDIT_PATHS[0], headers=headers) for _ in range(2)]
    identifiers = [response.headers["x-request-id"] for response in responses]
    assert len(set(identifiers + [supplied_id])) == 3
    assert all(str(UUID(value)) == value and UUID(value).version == 4 for value in identifiers)
    assert all(response.headers["x-task-trace-id"] == UUID(QUERY_ID).hex for response in responses)
    assert TOKEN not in " ".join(str(response.headers) for response in responses)


@pytest.mark.parametrize("kind", ["tasks", "queries"])
def test_successful_history_binds_only_service_returned_query_id(audit_api, monkeypatch, kind):
    result = {"query_id": QUERY_ID, "status": "completed"}
    if kind == "tasks":
        service = Mock(status=AsyncMock(return_value=result))
        monkeypatch.setattr("datapilot.api.tasks.TaskService", Mock(return_value=service))
    else:
        service = Mock(read=Mock(return_value=result))
        monkeypatch.setattr("datapilot.api.queries.QueryJournal", Mock(return_value=service))
    response = audit_api.client.get(f"/api/v1/{kind}/{QUERY_ID}", headers=HEADERS)
    assert response.status_code == 200
    assert response.json() == result
    assert response.headers["x-task-trace-id"] == UUID(QUERY_ID).hex


def test_admitted_task_202_logs_http_completion_without_claiming_task_completion(
    audit_api, monkeypatch, caplog
):
    result = {"query_id": QUERY_ID, "status": "ready"}
    service = Mock(start=AsyncMock(return_value=result))
    monkeypatch.setattr("datapilot.api.tasks.TaskService", Mock(return_value=service))
    with caplog.at_level(logging.INFO, logger="datapilot.http"):
        response = audit_api.client.post(
            "/api/v1/tasks",
            json=BODY,
            headers=HEADERS | {"Idempotency-Key": str(uuid4())},
        )
    assert response.status_code == 202
    assert response.json() == result
    records = [record for record in caplog.records if record.name == "datapilot.http"]
    assert len(records) == 1
    assert records[0].completion == "body_sent"
    assert records[0].http_status == 202
    assert records[0].query_id == QUERY_ID
    assert not hasattr(records[0], "task_status")


@pytest.mark.parametrize("matched", [True, False])
def test_app_declared_route_template_handles_lazy_routers_without_raw_input(
    audit_api, caplog, matched
):
    sentinel = "private-route-" + uuid4().hex
    path = AUDIT_PATHS[0] if matched else "/api/v1/private-unknown/" + sentinel
    headers = HEADERS | {
        "X-Request-ID": sentinel,
        "X-Task-Trace-ID": sentinel,
        "traceparent": sentinel,
        "X-Org-Id": sentinel,
    }
    with caplog.at_level(logging.INFO, logger="datapilot.http"):
        response = audit_api.client.get(
            path, params={"question": sentinel, "token": sentinel}, headers=headers
        )
    assert response.status_code == (200 if matched else 404)
    records = [record for record in caplog.records if record.name == "datapilot.http"]
    assert len(records) == 1
    expected = "/api/v1/tasks/{query_id}/audit" if matched else "/unmatched"
    assert records[0].route == expected
    output = SafeJSONFormatter().format(records[0])
    assert sentinel not in output and TOKEN not in output
    assert expected in output
    assert response.headers["x-request-id"] != sentinel
    if not matched:
        assert "x-task-trace-id" not in response.headers
