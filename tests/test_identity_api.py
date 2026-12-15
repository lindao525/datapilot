"""Database identity HTTP contracts and response rechecks without external IO."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Event
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import anyio
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from datapilot.api.auth import LoginInput
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.identity.models import (
    AuthContext,
    IdentityError,
    MembershipDTO,
    OrgDTO,
    SessionDTO,
    UserDTO,
)
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import TrustedScope

BASE = "/api/v1/auth"
TOKEN = "identity-http-test-only-opaque-session-0000000000"
SWITCH_TOKEN = "identity-http-test-only-switched-session-000000"
PASSWORD = "identity-http-test-only-private-password"
PRIVATE = "private-identity-database-provider-detail"
QUERY_ID = "8b637a6c-61c6-4631-8c89-4e663a690035"
REPORT_ID = "550e8400-e29b-41d4-a716-446655440000"
HEADERS = {"Authorization": "Bearer " + TOKEN}
TASK_PATH = f"/api/v1/tasks/{QUERY_ID}"
REPORT_PATH = f"{TASK_PATH}/reports/{REPORT_ID}/files/html"
BODY = {"question": "2026年9月净销售额", "reference_date": "2026-10-23"}


def identity(*, role="analyst", org_id="org_reference"):
    catalog = load_catalog()
    scope = TrustedScope(
        principal_id="http-identity-user-" + org_id,
        label="身份接口模拟组织",
        org_id=org_id,
        metric_ids=frozenset(item.id for item in catalog.metrics),
        dimension_ids=frozenset(item.id for item in catalog.dimensions),
    )
    return AuthContext(
        user=UserDTO(user_id="http-test-user", username="analyst"),
        org=OrgDTO(org_id=org_id, name=scope.label),
        role=role,
        scope=scope,
        orgs=(
            MembershipDTO(org_id="org_reference", name="模拟组织一", role=role),
            MembershipDTO(org_id="org_background", name="模拟组织二", role="viewer"),
        ),
        expires_at=datetime.now(UTC) + timedelta(hours=1),
    )


@pytest.fixture
def identity_api(tmp_path, monkeypatch):
    context = identity()
    state = SimpleNamespace(context=context, sessions={TOKEN}, error=None)
    engine = SimpleNamespace(dispose=Mock())
    store = Mock()

    def authenticate(token):
        if state.error is not None:
            raise state.error
        if token not in state.sessions:
            raise IdentityError("unauthenticated", "会话已失效", status=401)
        return state.context

    def login(username, password, org_id):
        if state.error is not None:
            raise state.error
        if username != "analyst" or password != PASSWORD:
            raise IdentityError("unauthenticated", "登录凭据无效", status=401)
        state.sessions.add(TOKEN)
        return SessionDTO(token=TOKEN, context=state.context)

    def switch(token, org_id):
        authenticate(token)
        if org_id != "org_background":
            raise IdentityError("identity_forbidden", "组织不可用", status=403)
        state.sessions.discard(token)
        state.sessions.add(SWITCH_TOKEN)
        state.context = identity(role="viewer", org_id=org_id)
        return SessionDTO(token=SWITCH_TOKEN, context=state.context)

    store.authenticate.side_effect = authenticate
    store.login.side_effect = login
    store.switch.side_effect = switch
    store.logout.side_effect = lambda token: state.sessions.discard(token)
    factory = Mock(return_value=store)
    monkeypatch.setattr("datapilot.identity.store.IdentityStore", factory)
    monkeypatch.setattr("datapilot.identity.middleware.IdentityStore", factory)
    monkeypatch.setattr("datapilot.api.auth.IdentityStore", factory)
    monkeypatch.setattr("datapilot.app.create_runtime_engine", Mock(return_value=engine))
    monkeypatch.setattr("datapilot.app.record_lifecycle", Mock())
    legacy = Mock(side_effect=AssertionError("database authentication read legacy file"))
    monkeypatch.setattr("datapilot.semantic.access.load_access", legacy)
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path,
        environment="test",
        auth_mode="database",
        database_enabled=True,
        database_url="postgresql+psycopg://datapilot_app:fake@127.0.0.1/fakeapp",
        analytics_database_url="postgresql+psycopg://datapilot_reader:fake@127.0.0.1/fakeapp",
        model_enabled=True,
    )
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield SimpleNamespace(
            client=client,
            app=app,
            settings=settings,
            state=state,
            store=store,
            legacy=legacy,
            engine=engine,
        )
    engine.dispose.assert_called_once_with()


def assert_private_error(response, status, code):
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert PRIVATE not in response.text
    assert PASSWORD not in response.text
    assert TOKEN not in response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    if status == 401:
        assert response.headers["www-authenticate"] == "Bearer"


def test_database_login_me_switch_logout_and_public_configuration(identity_api):
    api = identity_api
    config = api.client.get(BASE + "/config")
    assert config.json() == {"mode": "database"}
    response = api.client.post(BASE + "/login", json={"username": "analyst", "password": PASSWORD})
    assert response.status_code == 200
    payload = response.json()
    assert payload["access_token"] == TOKEN
    assert payload["token_type"] == "Bearer"
    assert payload["expires_at"]
    assert payload["identity"]["role"] == "analyst"
    assert set(payload["identity"]) == {"user", "org", "role", "scope", "orgs"}
    assert PASSWORD not in response.text
    assert response.headers["cache-control"] == "no-store"
    api.store.login.assert_called_once_with("analyst", PASSWORD, None)
    assert api.client.get(BASE + "/me", headers=HEADERS).json() == payload["identity"]
    switched = api.client.post(
        BASE + "/organization", headers=HEADERS, json={"org_id": "org_background"}
    )
    assert switched.status_code == 200
    assert switched.json()["access_token"] == SWITCH_TOKEN
    assert switched.json()["identity"]["org"]["org_id"] == "org_background"
    assert_private_error(api.client.get(BASE + "/me", headers=HEADERS), 401, "unauthenticated")
    headers = {"Authorization": "Bearer " + SWITCH_TOKEN}
    assert api.client.get(BASE + "/me", headers=headers).json()["role"] == "viewer"
    assert api.client.post(BASE + "/logout", headers=headers).status_code == 204
    assert_private_error(api.client.get(BASE + "/me", headers=headers), 401, "unauthenticated")
    api.legacy.assert_not_called()


def test_password_contract_masks_secret_in_representations():
    body = LoginInput(username="analyst", password=PASSWORD)
    assert PASSWORD not in repr(body)
    assert PASSWORD not in body.model_dump_json()
    assert body.password.get_secret_value() == PASSWORD


@pytest.mark.parametrize(
    "body",
    [
        {"username": "analyst", "password": PASSWORD, "role": PRIVATE},
        {"username": PRIVATE, "password": ""},
        {"username": {"credential": PRIVATE}, "password": PASSWORD},
        {"username": "analyst", "password": PASSWORD, "scope": {"org_id": PRIVATE}},
    ],
)
def test_login_validation_returns_only_field_types_without_inputs(identity_api, body):
    response = identity_api.client.post(BASE + "/login", json=body)
    assert_private_error(response, 422, "invalid_request")
    fields = response.json()["error"]["fields"]
    assert fields and all(set(field) == {"type"} for field in fields)
    identity_api.store.login.assert_not_called()


def test_login_identity_database_failure_is_503_without_legacy_fallback(identity_api):
    identity_api.state.error = IdentityError(
        "identity_unavailable", "身份服务暂时不可用", status=503
    )
    response = identity_api.client.post(
        BASE + "/login", json={"username": "analyst", "password": PASSWORD}
    )
    assert_private_error(response, 503, "identity_unavailable")
    identity_api.legacy.assert_not_called()


@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + PRIVATE}])
def test_me_requires_live_session(identity_api, headers):
    assert_private_error(
        identity_api.client.get(BASE + "/me", headers=headers), 401, "unauthenticated"
    )


@pytest.mark.parametrize(
    "path,body,target",
    [
        ("/api/v1/tasks", BODY, "datapilot.api.tasks.TaskService"),
        ("/api/v1/queries", BODY, "datapilot.api.queries.AnalysisService"),
        (
            "/api/v1/tool-calls",
            {"tool": "query_metrics", "arguments": {}},
            "datapilot.api.tools.create_gateway",
        ),
    ],
)
def test_viewer_cannot_start_analysis_before_service_or_gateway(
    identity_api, monkeypatch, path, body, target
):
    identity_api.state.context = identity(role="viewer")
    side_effect = Mock(side_effect=AssertionError("operation must be denied before side effects"))
    monkeypatch.setattr(target, side_effect)
    response = identity_api.client.post(
        path,
        json=body,
        headers=HEADERS | {"Idempotency-Key": "4b9d76be-782e-47e6-850c-9c783303429a"},
    )
    assert_private_error(response, 403, "identity_action_denied")
    assert "www-authenticate" not in response.headers
    side_effect.assert_not_called()


def test_viewer_can_read_metadata_without_forged_role_changing_identity(identity_api):
    identity_api.state.context = identity(role="viewer")
    response = identity_api.client.get(
        "/api/v1/semantic/catalog?org_id=forged&role=org_admin",
        headers=HEADERS | {"X-Org-Id": "forged", "X-Role": "org_admin"},
    )
    assert response.status_code == 200
    assert response.json()["metrics"]
    assert identity_api.state.context.role == "viewer"
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("path", [TASK_PATH, REPORT_PATH])
@pytest.mark.parametrize("change", ["role", "scope", "logout", "revoke", "infrastructure"])
def test_response_recheck_blocks_inflight_json_and_report_bytes(
    identity_api, monkeypatch, path, change
):
    entered, release = Event(), Event()

    async def slow(*args):
        entered.set()
        assert await anyio.to_thread.run_sync(lambda: release.wait(10))
        if path == REPORT_PATH:
            return (PRIVATE.encode(), "text/html", "report.html", "default-src 'none'")
        return {"query_id": QUERY_ID, "status": "completed", "answer": PRIVATE}

    service = Mock(status=AsyncMock(side_effect=slow), download=AsyncMock(side_effect=slow))
    target = (
        "datapilot.api.reports.ReportService"
        if path == REPORT_PATH
        else ("datapilot.api.tasks.TaskService")
    )
    monkeypatch.setattr(target, Mock(return_value=service))
    with ThreadPoolExecutor(max_workers=1) as executor:
        future = executor.submit(identity_api.client.get, path, headers=HEADERS)
        try:
            assert entered.wait(10), "handler did not reach its awaited service"
            state = identity_api.state
            if change == "role":
                state.context = state.context.model_copy(update={"role": "viewer"})
            elif change == "scope":
                scope = state.context.scope.model_copy(update={"metric_ids": frozenset()})
                state.context = state.context.model_copy(update={"scope": scope})
            elif change == "logout":
                logout = identity_api.client.post(BASE + "/logout", headers=HEADERS)
                assert logout.status_code == 204
            elif change == "revoke":
                state.sessions.clear()
            else:
                state.error = RuntimeError(PRIVATE)
        finally:
            release.set()
        response = future.result(timeout=10)
    code = "identity_changed" if change in {"role", "scope"} else "unauthenticated"
    status = 401
    if change == "infrastructure":
        code, status = "identity_unavailable", 503
    assert_private_error(response, status, code)
    assert "content-disposition" not in response.headers


def test_authentication_infrastructure_error_is_controlled_before_handler(identity_api):
    identity_api.state.error = RuntimeError(PRIVATE)
    response = identity_api.client.get(BASE + "/me", headers=HEADERS)
    assert_private_error(response, 503, "identity_unavailable")
    identity_api.legacy.assert_not_called()


def test_unchanged_report_response_retains_privacy_and_report_csp(identity_api, monkeypatch):
    service = Mock(
        download=AsyncMock(
            return_value=(b"authorized report", "text/html", "report.html", "default-src 'none'")
        )
    )
    monkeypatch.setattr("datapilot.api.reports.ReportService", Mock(return_value=service))
    response = identity_api.client.get(REPORT_PATH, headers=HEADERS)
    assert response.status_code == 200
    assert response.content == b"authorized report"
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["content-security-policy"].startswith("sandbox; frame-ancestors 'none'")
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"


def test_explicit_local_mode_me_identifies_developer_and_workbench_csp(tmp_path):
    context = identity()
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    access_file = secrets / "local.json"
    access_file.write_text(
        json.dumps(
            {"principals": [{"token": TOKEN, "scope": context.scope.model_dump(mode="json")}]}
        ),
        encoding="utf-8",
    )
    settings = Settings(
        _env_file=None,
        data_dir=tmp_path,
        auth_mode="local_tokens",
        semantic_access_file=access_file,
    )
    with TestClient(create_app(settings)) as client:
        assert client.get(BASE + "/config").json() == {"mode": "local_tokens"}
        response = client.get(BASE + "/me", headers=HEADERS)
        assert response.status_code == 200
        assert response.json()["role"] == "developer"
        assert response.json()["orgs"][0]["role"] == "developer"
        assert TOKEN not in response.text
        workbench = client.get("/workbench")
        assert workbench.status_code == 200
        assert workbench.headers["cache-control"] == "no-store"
        assert "script-src 'self'" in workbench.headers["content-security-policy"]


def test_production_disallows_explicit_local_token_mode(tmp_path):
    with pytest.raises(ValidationError, match="production requires database user authentication"):
        Settings(
            _env_file=None, data_dir=tmp_path, environment="production", auth_mode="local_tokens"
        )
