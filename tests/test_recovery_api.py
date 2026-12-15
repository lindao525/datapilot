"""Durable-job HTTP trust boundaries, without database or model execution."""

from datetime import date
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from test_analysis_api import BODY, FULL_TOKEN, PARTIAL_TOKEN, QUERY_ID, enable_generation
from test_analysis_api import analysis_api as analysis_api

from datapilot.analysis.plans import TaskInput
from datapilot.semantic.errors import SemanticError

BASE = "/api/v1/analysis-jobs"
IDEMPOTENCY_KEY = "4b9d76be-782e-47e6-850c-9c783303429a"
PRIVATE_MARKER = "private-recovery-input-marker"


@pytest.fixture
def recovery_api(analysis_api, monkeypatch):
    service = Mock()
    payload = {"query_id": QUERY_ID, "status": "completed", "checkpointed": True}
    for operation in ("start", "resume", "status"):
        setattr(service, operation, AsyncMock(return_value=payload.copy()))
    factory = Mock(return_value=service)
    monkeypatch.setattr("datapilot.api.recovery.DurablePlanningService", factory)
    return analysis_api | {"recovery_service": service, "recovery_factory": factory}


def send(api, operation, *, headers=None, query_id=QUERY_ID):
    client = api["client"]
    headers = api["full"] if headers is None else headers
    if operation == "start":
        return client.post(BASE, headers=headers | {"Idempotency-Key": IDEMPOTENCY_KEY}, json=BODY)
    if operation == "resume":
        return client.post(f"{BASE}/{query_id}/resume", headers=headers, json={})
    if operation == "workflow":
        return client.get(f"{BASE}/workflow", headers=headers)
    return client.get(f"{BASE}/{query_id}", headers=headers)


@pytest.mark.parametrize("operation", ["start", "resume", "status", "workflow"])
@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic invalid"}, {"Authorization": "Bearer " + PRIVATE_MARKER}],
)
def test_authentication_precedes_recovery_work(recovery_api, operation, headers):
    enable_generation(recovery_api)
    response = send(recovery_api, operation, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert PRIVATE_MARKER not in response.text
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("key", [None, "", "not-a-uuid", "0", PRIVATE_MARKER])
def test_creation_requires_uuid_idempotency_header_before_service(recovery_api, key):
    enable_generation(recovery_api)
    headers = recovery_api["full"]
    if key is not None:
        headers = headers | {"Idempotency-Key": key}
    response = recovery_api["client"].post(BASE, headers=headers, json=BODY)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE_MARKER not in response.text
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize(
    "field,value",
    [
        ("sql", "SELECT " + PRIVATE_MARKER),
        ("mode", "sql"),
        ("org_id", PRIVATE_MARKER),
        ("principal_id", PRIVATE_MARKER),
        ("scope", {"role": "admin", "credential": PRIVATE_MARKER}),
        ("checkpoint", {"state": PRIVATE_MARKER}),
        ("checkpoint_id", PRIVATE_MARKER),
        ("thread_id", PRIVATE_MARKER),
        ("fence", 99),
        ("attempt_id", PRIVATE_MARKER),
        ("configurable", {"thread_id": PRIVATE_MARKER}),
        ("results", {"s1": PRIVATE_MARKER}),
        ("api_key", PRIVATE_MARKER),
        ("question", ""),
        ("question", "数" * 667),
        ("reference_date", "2026-10-23T00:00:00"),
        ("limits", {"max_tool_calls": 13}),
        ("limits", {"max_model_calls": True}),
        ("limits", {"checkpoint": PRIVATE_MARKER}),
    ],
)
def test_creation_rejects_sql_identity_checkpoint_and_invalid_contract(recovery_api, field, value):
    enable_generation(recovery_api)
    response = recovery_api["client"].post(
        BASE,
        headers=recovery_api["full"] | {"Idempotency-Key": IDEMPOTENCY_KEY},
        json=BODY | {field: value},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE_MARKER not in response.text
    assert FULL_TOKEN not in response.text
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("identity", ["full", "partial"])
def test_creation_passes_validated_task_uuid_and_entire_authenticated_scope(recovery_api, identity):
    sentinel = enable_generation(recovery_api)
    limits = {"max_steps": 3, "max_model_calls": 4, "admission_seconds": 90}
    response = recovery_api["client"].post(
        BASE + "?org_id=forged-org&principal_id=forged-principal&thread_id=forged-thread",
        headers=recovery_api[identity]
        | {"Idempotency-Key": IDEMPOTENCY_KEY.upper(), "X-Org-Id": "forged-org", "X-Role": "admin"},
        json=BODY | {"limits": limits},
    )
    assert response.status_code == 200
    recovery_api["recovery_factory"].assert_called_once_with(recovery_api["settings"], sentinel)
    recovery_api["recovery_service"].start.assert_awaited_once()
    body, scope, key = recovery_api["recovery_service"].start.call_args.args
    assert isinstance(body, TaskInput)
    assert body.question == BODY["question"]
    assert body.reference_date == date(2026, 10, 23)
    assert body.mode == "intent"
    assert body.limits.max_steps == 3
    assert body.limits.max_model_calls == 4
    assert body.limits.admission_seconds == 90
    assert scope == recovery_api[identity + "_scope"]
    assert key == UUID(IDEMPOTENCY_KEY)
    assert isinstance(key, UUID)
    recovery_api["recovery_service"].resume.assert_not_awaited()


@pytest.mark.parametrize("operation", ["start", "resume", "status"])
def test_recovery_requires_platform_database_before_service(recovery_api, operation):
    recovery_api["settings"].model_enabled = True
    response = send(recovery_api, operation)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["start", "resume"])
def test_disabled_model_error_from_service_has_explicit_http_semantics(recovery_api, operation):
    recovery_api["app"].state.db_engine = object()
    assert not recovery_api["settings"].model_enabled
    getattr(recovery_api["recovery_service"], operation).side_effect = SemanticError(
        "model_not_enabled", "模型调用尚未启用", status=503
    )
    response = send(recovery_api, operation)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "model_not_enabled"
    getattr(recovery_api["recovery_service"], operation).assert_awaited_once()


@pytest.mark.parametrize("body", [None, {}])
def test_resume_accepts_no_body_or_empty_object(recovery_api, body):
    enable_generation(recovery_api)
    kwargs = {} if body is None else {"json": body}
    response = recovery_api["client"].post(
        f"{BASE}/{QUERY_ID}/resume", headers=recovery_api["full"], **kwargs
    )
    assert response.status_code == 200
    recovery_api["recovery_service"].resume.assert_awaited_once_with(
        QUERY_ID, recovery_api["full_scope"]
    )


@pytest.mark.parametrize(
    "body",
    [
        {"checkpoint": {"state": PRIVATE_MARKER}},
        {"checkpoint_id": PRIVATE_MARKER},
        {"thread_id": PRIVATE_MARKER},
        {"checkpoint_ns": PRIVATE_MARKER},
        {"configurable": {"thread_id": PRIVATE_MARKER}},
        {"fence": 99},
        {"attempt_id": PRIVATE_MARKER},
        {"scope": {"role": "admin"}},
        {"org_id": PRIVATE_MARKER},
        {"sql": "SELECT " + PRIVATE_MARKER},
        {"question": PRIVATE_MARKER},
        {"limits": {"max_tool_calls": 99}},
        [],
        PRIVATE_MARKER,
    ],
)
def test_resume_forbids_external_state_and_execution_input(recovery_api, body):
    enable_generation(recovery_api)
    response = recovery_api["client"].post(
        f"{BASE}/{QUERY_ID}/resume", headers=recovery_api["full"], json=body
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE_MARKER not in response.text
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["resume", "status"])
@pytest.mark.parametrize("identity", ["full", "partial"])
def test_existing_job_uses_canonical_uuid_and_registered_scope(recovery_api, operation, identity):
    sentinel = enable_generation(recovery_api)
    path = f"{BASE}/{QUERY_ID.upper()}"
    if operation == "resume":
        path += "/resume"
    headers = recovery_api[identity] | {"X-Org-Id": "forged-org", "X-Role": "admin"}
    method = recovery_api["client"].post if operation == "resume" else recovery_api["client"].get
    response = method(
        path + "?org_id=forged-org&fence=999&thread_id=forged-thread", headers=headers
    )
    assert response.status_code == 200
    recovery_api["recovery_factory"].assert_called_once_with(recovery_api["settings"], sentinel)
    getattr(recovery_api["recovery_service"], operation).assert_awaited_once_with(
        QUERY_ID, recovery_api[identity + "_scope"]
    )


@pytest.mark.parametrize("operation", ["resume", "status"])
@pytest.mark.parametrize("query_id", ["not-a-uuid", "0", PRIVATE_MARKER])
def test_existing_job_rejects_invalid_identifier_before_service(recovery_api, operation, query_id):
    enable_generation(recovery_api)
    response = send(recovery_api, operation, query_id=query_id)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert PRIVATE_MARKER not in response.text
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["start", "resume"])
@pytest.mark.parametrize(
    "status,http_status",
    [
        ("completed", 200),
        ("failed", 502),
        ("blocked", 409),
        ("ready", 202),
        ("running", 202),
        ("suspended", 202),
        ("cancelled", 409),
    ],
)
def test_creation_and_resume_map_durable_states_to_http(
    recovery_api, operation, status, http_status
):
    enable_generation(recovery_api)
    payload = {"query_id": QUERY_ID, "status": status, "checkpointed": True}
    getattr(recovery_api["recovery_service"], operation).return_value = payload
    response = send(recovery_api, operation)
    assert response.status_code == http_status
    assert response.json() == payload


def test_status_remains_readable_when_model_is_disabled(recovery_api):
    recovery_api["app"].state.db_engine = object()
    assert not recovery_api["settings"].model_enabled
    response = send(recovery_api, "status")
    assert response.status_code == 200
    recovery_api["recovery_service"].status.assert_awaited_once_with(
        QUERY_ID, recovery_api["full_scope"]
    )
    recovery_api["recovery_service"].start.assert_not_awaited()
    recovery_api["recovery_service"].resume.assert_not_awaited()


def test_static_workflow_route_precedes_uuid_route_and_needs_no_database_or_model(
    recovery_api, monkeypatch
):
    model_factory = Mock(side_effect=AssertionError("workflow must not construct a model"))
    monkeypatch.setattr("datapilot.recovery.service.ModelService", model_factory)
    assert recovery_api["app"].state.db_engine is None
    assert not recovery_api["settings"].model_enabled
    response = send(recovery_api, "workflow")
    assert response.status_code == 200
    payload = response.json()
    assert payload["engine"] == "langgraph"
    assert payload["checkpointed"] is True
    assert payload["durability"] == "sync"
    assert payload["automatic_redispatch"] is False
    assert "plan_initial" in payload["node_names"]
    assert "compose" in payload["node_names"]
    assert "plan_initial" in payload["mermaid"]
    assert payload["state_version"]
    assert payload["graph_version"]
    model_factory.assert_not_called()
    recovery_api["recovery_factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["resume", "status"])
def test_other_scope_is_reported_as_not_found_without_identity_disclosure(recovery_api, operation):
    enable_generation(recovery_api)
    getattr(recovery_api["recovery_service"], operation).side_effect = SemanticError(
        "recovery_not_found", "未找到当前身份可见的任务", status=404
    )
    response = send(recovery_api, operation, headers=recovery_api["partial"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "recovery_not_found"
    getattr(recovery_api["recovery_service"], operation).assert_awaited_once_with(
        QUERY_ID, recovery_api["partial_scope"]
    )
    assert "org_reference" not in response.text
    assert FULL_TOKEN not in response.text
    assert PARTIAL_TOKEN not in response.text


@pytest.mark.parametrize("operation", ["start", "resume", "status"])
def test_unexpected_errors_do_not_disclose_internals(recovery_api, operation):
    enable_generation(recovery_api)
    getattr(recovery_api["recovery_service"], operation).side_effect = RuntimeError(PRIVATE_MARKER)
    response = send(recovery_api, operation)
    assert response.status_code == 500
    assert PRIVATE_MARKER not in response.text
    assert FULL_TOKEN not in response.text
    assert PARTIAL_TOKEN not in response.text
