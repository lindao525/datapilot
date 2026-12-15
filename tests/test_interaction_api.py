"""Workbench HTTP, live access changes and interaction admission without services."""

import json
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from test_analysis_api import BODY, FULL_TOKEN, PARTIAL_TOKEN, QUERY_ID, enable_generation
from test_analysis_api import analysis_api as analysis_api

from datapilot.semantic.errors import SemanticError

BASE = "/api/v1/tasks"
KEY = "6eb768de-04a7-4324-a216-4e820d7d5997"
PRIVATE = "interaction-private-input-marker"


@pytest.fixture
def interaction_api(analysis_api, monkeypatch):
    service = Mock()
    service.list = AsyncMock(return_value={"items": [], "next_cursor": None})
    service.cancel = AsyncMock(
        return_value={
            "query_id": QUERY_ID,
            "status": "running",
            "cancellation": {"state": "requested"},
        }
    )
    service.clarify = AsyncMock(return_value={"query_id": QUERY_ID, "status": "ready"})
    factory = Mock(return_value=service)
    monkeypatch.setattr("datapilot.api.tasks.TaskService", factory)
    enable_generation(analysis_api)
    return analysis_api | {"tasks": service, "factory": factory}


def request(api, operation, *, headers=None, body=None, key=KEY, query_id=QUERY_ID):
    headers = api["partial"] if headers is None else headers
    if operation == "list":
        return api["client"].get(BASE, headers=headers)
    if operation == "clarify":
        if key is not None:
            headers = headers | {"Idempotency-Key": key}
        return api["client"].post(
            f"{BASE}/{query_id}/clarifications",
            headers=headers,
            json={"answer": "净销售额，2026年9月"} if body is None else body,
        )
    return api["client"].post(
        f"{BASE}/{query_id}/cancel", headers=headers, **({} if body is None else {"json": body})
    )


@pytest.mark.parametrize("operation", ["list", "cancel", "clarify"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + PRIVATE}])
def test_interaction_requires_registered_identity_before_constructing_service(
    interaction_api, operation, headers
):
    response = request(interaction_api, operation, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.headers["cache-control"] == "no-store"
    assert PRIVATE not in response.text
    interaction_api["factory"].assert_not_called()


def test_list_uses_validated_pagination_and_entire_registered_scope(interaction_api):
    api = interaction_api
    response = api["client"].get(
        f"{BASE}?limit=3&before={QUERY_ID.upper()}&org_id=forged",
        headers=api["partial"] | {"X-Org-Id": "forged", "X-Role": "admin"},
    )
    assert response.status_code == 200
    assert response.json() == {"items": [], "next_cursor": None}
    api["tasks"].list.assert_awaited_once_with(api["partial_scope"], limit=3, before=UUID(QUERY_ID))


@pytest.mark.parametrize("query", ["limit=0", "limit=101", "limit=true", "before=invalid"])
def test_list_rejects_unbounded_or_invalid_cursor_before_service(interaction_api, query):
    response = interaction_api["client"].get(BASE + "?" + query, headers=interaction_api["full"])
    assert response.status_code == 422
    interaction_api["factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["cancel", "clarify"])
def test_interaction_passes_canonical_identifier_and_trusted_scope(interaction_api, operation):
    api = interaction_api
    response = request(
        api,
        operation,
        query_id=QUERY_ID.upper(),
        headers=api["partial"] | {"X-Org-Id": "forged", "X-Role": "admin"},
    )
    assert response.status_code == 202
    if operation == "cancel":
        api["tasks"].cancel.assert_awaited_once_with(QUERY_ID, api["partial_scope"])
    else:
        api["tasks"].clarify.assert_awaited_once_with(
            QUERY_ID, api["partial_scope"], "净销售额，2026年9月", UUID(KEY)
        )


@pytest.mark.parametrize("state,status", [("requested", 202), ("confirmed", 200), ("none", 200)])
@pytest.mark.parametrize("body", [None, {}])
def test_cancel_accepts_empty_body_and_preserves_acknowledgement_semantics(
    interaction_api, state, status, body
):
    payload = {"query_id": QUERY_ID, "status": "completed", "cancellation": {"state": state}}
    interaction_api["tasks"].cancel.return_value = payload
    response = request(interaction_api, "cancel", body=body)
    assert response.status_code == status
    assert response.json() == payload


@pytest.mark.parametrize("body", [{"fence": 2}, {"question": PRIVATE}, {"scope": {}}, []])
def test_cancel_cannot_supply_execution_state_or_input(interaction_api, body):
    response = request(interaction_api, "cancel", body=body)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    interaction_api["factory"].assert_not_called()


@pytest.mark.parametrize("key", [None, "", PRIVATE])
def test_clarification_requires_uuid_idempotency_key(interaction_api, key):
    response = request(interaction_api, "clarify", key=key)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    interaction_api["factory"].assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"answer": ""},
        {"answer": " \n\t"},
        {"answer": "a" * 1001},
        {"answer": "数" * 334},
        {"answer": 12},
        {"answer": None},
        {"answer": "ok", "question": PRIVATE},
        {"answer": "ok", "limits": {}},
        {"answer": "ok", "parent_query_id": QUERY_ID},
        {"answer": "ok", "scope": {}},
    ],
)
def test_clarification_rejects_invalid_answer_and_client_state(interaction_api, body):
    response = request(interaction_api, "clarify", body=body)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    interaction_api["factory"].assert_not_called()


@pytest.mark.parametrize("answer", ["a" * 1000, "数" * 333])
def test_clarification_accepts_utf8_byte_boundary(interaction_api, answer):
    response = request(interaction_api, "clarify", body={"answer": answer})
    assert response.status_code == 202
    assert interaction_api["tasks"].clarify.call_args.args[2] == answer


def test_clarification_rejects_unpaired_unicode_surrogate(interaction_api):
    api = interaction_api
    response = api["client"].post(
        f"{BASE}/{QUERY_ID}/clarifications",
        headers=api["full"] | {"Idempotency-Key": KEY, "Content-Type": "application/json"},
        content=json.dumps({"answer": "\ud800"}),
    )
    assert response.status_code == 422
    api["factory"].assert_not_called()


@pytest.mark.parametrize("operation", ["list", "cancel", "clarify"])
def test_interaction_requires_database_and_hides_foreign_tasks(interaction_api, operation):
    api = interaction_api
    api["app"].state.db_engine = None
    assert request(api, operation).status_code == 503
    api["factory"].assert_not_called()
    enable_generation(api)
    getattr(api["tasks"], operation).side_effect = SemanticError(
        "queue_task_not_found", "未找到当前身份可见的后台任务", status=404
    )
    response = request(api, operation)
    assert response.status_code == 404
    for secret in (FULL_TOKEN, PARTIAL_TOKEN, "org_reference"):
        assert secret not in response.text


def test_access_revocation_and_scope_change_are_effective_without_restart(interaction_api):
    api = interaction_api
    path = api["settings"].semantic_access_file
    config = json.loads(path.read_text(encoding="utf-8"))
    assert request(api, "list", headers=api["full"]).status_code == 200
    config["principals"][0]["scope"]["label"] = "updated access scope"
    path.write_text(json.dumps(config), encoding="utf-8")
    assert request(api, "list", headers=api["full"]).status_code == 200
    assert api["tasks"].list.call_args.args[0].label == "updated access scope"
    config["principals"] = config["principals"][1:]
    path.write_text(json.dumps(config), encoding="utf-8")
    api["factory"].reset_mock()
    response = request(api, "list", headers=api["full"])
    assert response.status_code == 401
    assert FULL_TOKEN not in response.text
    api["factory"].assert_not_called()


def test_invalid_access_reload_fails_closed_without_leaking_file_or_token(interaction_api):
    api = interaction_api
    path = api["settings"].semantic_access_file
    path.write_text('{"private": "' + FULL_TOKEN, encoding="utf-8")
    response = request(api, "list", headers=api["full"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "semantic_access_not_configured"
    assert FULL_TOKEN not in response.text and str(path) not in response.text
    api["factory"].assert_not_called()


def test_workbench_and_whitelisted_assets_are_delivered_with_browser_security(analysis_api):
    client = analysis_api["client"]
    redirect = client.get("/", follow_redirects=False)
    assert redirect.status_code == 307 and redirect.headers["location"] == "/workbench"
    page = client.get("/workbench")
    assert page.status_code == 200 and "<html" in page.text.lower()
    assert 'type="module"' in page.text and "/workbench/assets/app.js" in page.text
    csp = page.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert "frame-ancestors 'none'" in csp
    for asset in ("styles.css", "app.js", "event-stream.js", "render.js"):
        response = client.get("/workbench/assets/" + asset)
        assert response.status_code == 200 and response.content
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert (
            "text/css" in response.headers["content-type"]
            if asset.endswith("css")
            else ("javascript" in response.headers["content-type"])
        )
    for name in ("index.html", "event-stream.test.mjs", "missing.js", "..%2Fapp.py"):
        assert client.get("/workbench/assets/" + name).status_code == 404
    for secret in (FULL_TOKEN, PARTIAL_TOKEN, BODY["question"]):
        assert secret not in page.text
