"""HTTP admission seams with synthetic identity and no Redis, database or model IO."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.persistence.runtime import create_runtime_engine
from datapilot.semantic import access
from datapilot.semantic.errors import SemanticError

TOKEN = "lesson22-only-synthetic-identity-credential-000000"
QUERY_ID = "a13490da-322b-4cea-ad7e-42ed063ac123"
BODY = {"question": "2026年9月净销售额", "reference_date": "2026-10-23"}
CREATE_REQUESTS = (
    ("/api/v1/queries", BODY),
    ("/api/v1/tool-calls", {"tool": "semantic_query", "arguments": {}}),
    ("/api/v1/model/proposals", BODY),
)


@pytest.fixture
def performance_api(tmp_path, monkeypatch, gateway_scope):
    private = tmp_path / "secrets"
    private.mkdir()
    access_file = private / "access22.json"
    access_file.write_text(
        json.dumps(
            {"principals": [{"token": TOKEN, "scope": gateway_scope.model_dump()}]}, default=list
        ),
        encoding="utf-8",
    )
    settings = Settings(
        data_dir=tmp_path,
        semantic_access_file=access_file,
        governance_enabled=True,
        model_enabled=True,
        _env_file=None,
    )
    events = []
    original = access.authenticate_request

    def authenticate(request, credentials):
        scope = original(request, credentials)
        events.append("identity")
        return scope

    monkeypatch.setattr(access, "authenticate_request", authenticate)
    limiter = Mock()
    limiter.check.side_effect = lambda scope: events.append("admission")
    factory = Mock(return_value=limiter)
    monkeypatch.setattr("datapilot.app.AdmissionLimiter.from_settings", factory)
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        app.state.db_engine = object()
        yield SimpleNamespace(
            client=client,
            app=app,
            settings=settings,
            scope=gateway_scope,
            limiter=limiter,
            factory=factory,
            events=events,
            headers={"Authorization": "Bearer " + TOKEN},
        )
        app.state.db_engine = None


def test_authenticated_creation_resolves_identity_once_before_admission_and_execution(
    performance_api,
    monkeypatch,
):
    api = performance_api
    query_service = Mock(run=AsyncMock(return_value={"status": "completed"}))
    model_service = Mock(propose=Mock(return_value={"execution_status": "proposed_not_executed"}))
    gateway = MagicMock()
    gateway.__aenter__ = AsyncMock(return_value=gateway)
    gateway.__aexit__ = AsyncMock(return_value=False)
    gateway.call = AsyncMock(
        return_value=SimpleNamespace(
            category="success",
            model_dump=lambda **kwargs: {"status": "success"},
        )
    )
    for path, value, label in (
        ("datapilot.api.queries.AnalysisService", query_service, "query"),
        ("datapilot.api.model.ModelService", model_service, "proposal"),
        ("datapilot.api.tools.create_gateway", gateway, "tool"),
    ):

        def construct(*args, _value=value, _label=label, **kwargs):
            api.events.append(_label)
            return _value

        monkeypatch.setattr(path, construct)
    for (url, payload), label in zip(CREATE_REQUESTS, ("query", "tool", "proposal"), strict=True):
        api.events.clear()
        api.limiter.check.reset_mock()
        response = api.client.post(
            url + "?org_id=forged", json=payload, headers=api.headers | {"X-Org-Id": "forged"}
        )
        assert response.status_code == 200
        assert api.events == ["identity", "admission", label]
        api.limiter.check.assert_called_once_with(api.scope)


def test_unauthorized_creation_never_uses_limiter_or_execution(performance_api, monkeypatch):
    api = performance_api
    factories = [Mock() for _ in range(3)]
    for path, factory in zip(
        (
            "datapilot.api.queries.AnalysisService",
            "datapilot.api.tools.create_gateway",
            "datapilot.api.model.ModelService",
        ),
        factories,
        strict=True,
    ):
        monkeypatch.setattr(path, factory)
    for url, payload in CREATE_REQUESTS:
        response = api.client.post(
            url, json=payload, headers={"Authorization": "Bearer unregistered-private-marker"}
        )
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"
        assert "unregistered-private-marker" not in response.text
    api.limiter.check.assert_not_called()
    assert not api.events
    for factory in factories:
        factory.assert_not_called()


def test_limit_rejection_returns_bounded_retry_after_and_does_not_execute(
    performance_api,
    monkeypatch,
):
    api = performance_api
    execution = Mock()
    monkeypatch.setattr("datapilot.api.queries.AnalysisService", execution)
    api.limiter.check.side_effect = SemanticError(
        "analysis_rate_limited",
        "请求过于频繁",
        status=429,
        details={"retry_after_seconds": 3},
    )
    response = api.client.post("/api/v1/queries", headers=api.headers, json=BODY)
    assert response.status_code == 429
    assert response.headers["retry-after"] == "3"
    assert response.json()["error"]["code"] == "analysis_rate_limited"
    execution.assert_not_called()


def test_retry_after_header_ignores_untrusted_and_out_of_bounds_values(performance_api):
    api = performance_api
    for retry in ("1\r\nX-Injected: marker", "Infinity", True, 0, 3601):
        error = SemanticError(
            "analysis_rate_limited",
            "请求过于频繁",
            status=429,
            details={"retry_after_seconds": retry},
        )
        api.limiter.check.side_effect = error
        response = api.client.post("/api/v1/queries", headers=api.headers, json=BODY)
        assert response.status_code == 429
        assert "retry-after" not in response.headers
        assert "x-injected" not in response.headers


def test_limiter_failure_blocks_new_work_but_reads_cancel_and_logout_remain_available(
    performance_api,
    monkeypatch,
):
    api = performance_api
    api.limiter.check.side_effect = RuntimeError("private-runtime-failure")
    task = Mock(
        status=AsyncMock(return_value={"status": "running"}),
        cancel=AsyncMock(return_value={"cancellation": {"state": "requested"}}),
    )
    monkeypatch.setattr("datapilot.api.tasks.TaskService", Mock(return_value=task))
    identity = Mock()
    monkeypatch.setattr("datapilot.api.auth._store", Mock(return_value=identity))
    for url, payload in CREATE_REQUESTS:
        response = api.client.post(url, headers=api.headers, json=payload)
        assert response.status_code == 503
        assert response.json()["error"]["code"] == "governance_unavailable"
        assert "private-runtime-failure" not in response.text
    api.limiter.check.reset_mock()
    assert api.client.get("/api/v1/queries/workflow", headers=api.headers).status_code == 200
    assert api.client.get("/api/v1/tools", headers=api.headers).status_code == 200
    assert api.client.get(f"/api/v1/tasks/{QUERY_ID}", headers=api.headers).status_code == 200
    assert (
        api.client.post(
            f"/api/v1/tasks/{QUERY_ID}/cancel", headers=api.headers, json={}
        ).status_code
        == 202
    )
    assert api.client.post("/api/v1/auth/logout", headers=api.headers).status_code == 204
    api.limiter.check.assert_not_called()
    task.cancel.assert_awaited_once_with(QUERY_ID, api.scope)
    identity.logout.assert_called_once_with(TOKEN)


def test_disabled_governance_does_not_construct_redis_resources(tmp_path, monkeypatch):
    factory = Mock(side_effect=AssertionError("disabled admission constructed resources"))
    redis_client = Mock(side_effect=AssertionError("disabled runtime constructed Redis"))
    monkeypatch.setattr("datapilot.app.AdmissionLimiter.from_settings", factory)
    monkeypatch.setattr("datapilot.runtime_resources.new_client", redis_client)
    settings = Settings(data_dir=tmp_path, _env_file=None)
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/v1/auth/config").status_code == 200
        assert client.app.state.governance_limiter is None
    factory.assert_not_called()
    redis_client.assert_not_called()


def test_settings_keep_runtime_bounds_and_engine_receives_governance_flag(tmp_path, monkeypatch):
    for field, invalid in (
        ("runtime_redis_port", 1023),
        ("runtime_redis_port", 65536),
        ("query_cache_ttl_seconds", 0),
        ("query_cache_ttl_seconds", 61),
    ):
        with pytest.raises(ValidationError):
            Settings(data_dir=tmp_path, _env_file=None, **{field: invalid})
    engines = []

    def make_engine(*args, **kwargs):
        engines.append(SimpleNamespace())
        return engines[-1]

    monkeypatch.setattr("datapilot.persistence.runtime.engine_for", make_engine)
    for enabled in (False, True):
        settings = Settings(
            data_dir=tmp_path,
            governance_enabled=enabled,
            query_cache_enabled=True,
            database_url="postgresql+psycopg://datapilot_app:synthetic@localhost/fake",
            _env_file=None,
        )
        engine = create_runtime_engine(settings)
        assert engine._datapilot_governance_enabled is enabled
        assert engine._datapilot_auth_mode == settings.auth_mode
    assert len(engines) == 2
