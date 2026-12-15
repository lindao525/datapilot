"""Natural-language query HTTP boundaries, without model or database connections."""

import json
from datetime import date
from unittest.mock import AsyncMock, Mock
from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.model.errors import ModelError
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import DimensionFilter, TrustedScope

FULL_TOKEN = "analysis-api-unit-only-full-credential-000000"
PARTIAL_TOKEN = "analysis-api-unit-only-partial-credential-000"
QUERY_ID = "8b637a6c-61c6-4631-8c89-4e663a690035"
BODY = {"question": "2026年9月按渠道统计净销售额", "reference_date": "2026-10-23"}


@pytest.fixture
def analysis_api(tmp_path, monkeypatch):
    catalog = load_catalog()
    full = TrustedScope(
        principal_id="analysis-api-full",
        label="查询接口完整权限测试",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
    )
    partial = TrustedScope(
        principal_id="analysis-api-east",
        label="查询接口区域权限测试",
        org_id="org_background",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel", "region"}),
        mandatory_filters=(DimensionFilter(dimension="region", values=("east",)),),
    )
    secrets = tmp_path / "secrets"
    secrets.mkdir()
    access = secrets / "access-unit.json"
    access.write_text(
        json.dumps(
            {
                "principals": [
                    {"token": FULL_TOKEN, "scope": full.model_dump(mode="json")},
                    {"token": PARTIAL_TOKEN, "scope": partial.model_dump(mode="json")},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    settings = Settings(data_dir=tmp_path, semantic_access_file=access, _env_file=None)
    app = create_app(settings)
    service = Mock()
    service.run = AsyncMock(return_value={"query_id": QUERY_ID, "status": "completed"})
    service_factory = Mock(return_value=service)
    journal = Mock()
    journal.read.return_value = {"query_id": QUERY_ID, "status": "completed"}
    journal_factory = Mock(return_value=journal)
    monkeypatch.setattr("datapilot.api.queries.AnalysisService", service_factory)
    monkeypatch.setattr("datapilot.api.queries.QueryJournal", journal_factory)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield {
            "client": client,
            "app": app,
            "settings": settings,
            "full": {"Authorization": "Bearer " + FULL_TOKEN},
            "partial": {"Authorization": "Bearer " + PARTIAL_TOKEN},
            "full_scope": full,
            "partial_scope": partial,
            "service": service,
            "service_factory": service_factory,
            "journal": journal,
            "journal_factory": journal_factory,
        }
        app.state.db_engine = None


def enable_generation(api):
    api["settings"].model_enabled = True
    sentinel = object()
    api["app"].state.db_engine = sentinel
    return sentinel


@pytest.mark.parametrize("method", ["post", "get"])
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic invalid"},
        {"Authorization": "Bearer unknown-query-identity-private-marker"},
    ],
)
def test_query_endpoints_require_registered_bearer_before_work(analysis_api, method, headers):
    enable_generation(analysis_api)
    client = analysis_api["client"]
    if method == "post":
        response = client.post("/api/v1/queries", headers=headers, json=BODY)
    else:
        response = client.get(f"/api/v1/queries/{QUERY_ID}", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "private-marker" not in response.text
    analysis_api["service_factory"].assert_not_called()
    analysis_api["journal_factory"].assert_not_called()


@pytest.mark.parametrize(
    "enabled,has_database,code",
    [
        (False, False, "platform_database_unavailable"),
        (False, True, "model_not_enabled"),
        (True, False, "platform_database_unavailable"),
    ],
)
def test_query_creation_denies_disabled_dependencies_before_service(
    analysis_api, enabled, has_database, code
):
    analysis_api["settings"].model_enabled = enabled
    analysis_api["app"].state.db_engine = object() if has_database else None
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == code
    analysis_api["service_factory"].assert_not_called()


def test_partial_metric_sql_is_denied_before_constructing_analysis_service(analysis_api):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries?org_id=org_reference&role=admin",
        headers=analysis_api["partial"] | {"X-Org-Id": "org_reference", "X-Role": "admin"},
        json=BODY | {"mode": "sql"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "sql_access_not_granted"
    analysis_api["service_factory"].assert_not_called()


@pytest.mark.parametrize(
    "identity,mode", [("full", "intent"), ("partial", "intent"), ("full", "sql")]
)
def test_query_uses_entire_authenticated_scope_and_explicit_date(analysis_api, identity, mode):
    sentinel = enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries?org_id=forged-org&principal_id=forged-principal",
        headers=analysis_api[identity] | {"X-Org-Id": "forged-org", "X-Role": "admin"},
        json=BODY | {"mode": mode},
    )
    assert response.status_code == 200
    assert response.json() == {"query_id": QUERY_ID, "status": "completed"}
    analysis_api["service_factory"].assert_called_once_with(analysis_api["settings"], sentinel)
    analysis_api["service"].run.assert_awaited_once()
    request_body, scope = analysis_api["service"].run.call_args.args
    assert request_body.question == BODY["question"]
    assert type(request_body.reference_date) is date
    assert request_body.reference_date == date(2026, 10, 23)
    assert request_body.mode == mode
    assert scope == analysis_api[identity + "_scope"]
    analysis_api["journal_factory"].assert_not_called()


def test_query_intent_mode_is_the_default(analysis_api):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY
    )
    assert response.status_code == 200
    assert analysis_api["service"].run.call_args.args[0].mode == "intent"


@pytest.mark.parametrize(
    "reference_date",
    [
        0,
        1792713600,
        20261023,
        True,
        None,
        "2026-10-23T00:00:00",
        "2026-10-23T00:00:00+08:00",
        "2026-10-23 00:00:00",
        "2026-02-30",
        "2026-1-3",
    ],
)
def test_query_reference_date_rejects_timestamp_and_non_calendar_values(
    analysis_api, reference_date
):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries",
        headers=analysis_api["full"],
        json=BODY | {"reference_date": reference_date},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    analysis_api["service_factory"].assert_not_called()


@pytest.mark.parametrize(
    "field,value",
    [
        ("question", ""),
        ("question", " \t\n"),
        ("question", "x" * 2001),
        ("question", "数" * 667),
        ("question", None),
        ("question", 123),
        ("mode", "arbitrary_sql"),
        ("mode", None),
        ("sql", "SELECT private-request-value-marker"),
        ("org_id", "private-request-value-marker"),
        ("principal_id", "private-request-value-marker"),
        ("scope", {"role": "admin", "token": "private-request-value-marker"}),
        ("api_key", "private-request-value-marker"),
    ],
)
def test_query_rejects_invalid_contract_and_identity_or_sql_injection(analysis_api, field, value):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY | {field: value}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    assert "private-request-value-marker" not in response.text
    assert FULL_TOKEN not in response.text
    analysis_api["service_factory"].assert_not_called()


def test_query_rejects_an_escaped_unpaired_unicode_surrogate(analysis_api):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries",
        headers=analysis_api["full"] | {"Content-Type": "application/json"},
        content=json.dumps(BODY | {"question": "\ud800"}),
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    analysis_api["service_factory"].assert_not_called()


@pytest.mark.parametrize("missing", ["question", "reference_date"])
def test_query_requires_question_and_reference_date(analysis_api, missing):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries",
        headers=analysis_api["full"],
        json={key: value for key, value in BODY.items() if key != missing},
    )
    assert response.status_code == 422
    analysis_api["service_factory"].assert_not_called()


@pytest.mark.parametrize("question", ["x" * 2000, "数" * 666])
def test_query_accepts_valid_questions_within_the_utf8_boundary(analysis_api, question):
    enable_generation(analysis_api)
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY | {"question": question}
    )
    assert response.status_code == 200
    assert analysis_api["service"].run.call_args.args[0].question == question


@pytest.mark.parametrize(
    "status,http_status",
    [
        ("completed", 200),
        ("clarification_required", 200),
        ("unsupported", 200),
        ("failed", 502),
        ("cancelled", 409),
    ],
)
def test_query_terminal_states_have_explicit_http_semantics(analysis_api, status, http_status):
    enable_generation(analysis_api)
    payload = {"query_id": QUERY_ID, "status": status}
    analysis_api["service"].run.return_value = payload
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY
    )
    assert response.status_code == http_status
    assert response.json() == payload


def test_query_creation_preserves_typed_public_error_without_input_echo(analysis_api):
    enable_generation(analysis_api)
    analysis_api["service"].run.side_effect = ModelError(
        "model_budget_exceeded",
        "模型预算不足",
        status=429,
        details={"model_call_id": "unit-model-call"},
    )
    response = analysis_api["client"].post(
        "/api/v1/queries", headers=analysis_api["full"], json=BODY
    )
    assert response.status_code == 429
    assert response.json()["error"] == {
        "code": "model_budget_exceeded",
        "message": "模型预算不足",
        "details": {"model_call_id": "unit-model-call"},
    }
    assert BODY["question"] not in response.text


def test_query_history_requires_platform_database(analysis_api):
    response = analysis_api["client"].get(
        f"/api/v1/queries/{QUERY_ID}", headers=analysis_api["full"]
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    analysis_api["journal_factory"].assert_not_called()


@pytest.mark.parametrize("identity", ["full", "partial"])
def test_query_history_reads_with_entire_scope_even_if_model_is_disabled(analysis_api, identity):
    sentinel = object()
    analysis_api["app"].state.db_engine = sentinel
    assert not analysis_api["settings"].model_enabled
    response = analysis_api["client"].get(
        f"/api/v1/queries/{QUERY_ID.upper()}?org_id=forged-org&role=admin",
        headers=analysis_api[identity] | {"X-Org-Id": "forged-org"},
    )
    assert response.status_code == 200
    assert response.json() == {"query_id": QUERY_ID, "status": "completed"}
    analysis_api["journal_factory"].assert_called_once_with(sentinel)
    analysis_api["journal"].read.assert_called_once_with(
        str(UUID(QUERY_ID)), analysis_api[identity + "_scope"]
    )
    analysis_api["service_factory"].assert_not_called()


@pytest.mark.parametrize("query_id", ["not-a-query-id", "0", "8b637a6c61c6x6318c894e663a690035"])
def test_query_history_rejects_non_uuid_identifiers_before_journal(analysis_api, query_id):
    enable_generation(analysis_api)
    response = analysis_api["client"].get(
        f"/api/v1/queries/{query_id}", headers=analysis_api["full"]
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    analysis_api["journal_factory"].assert_not_called()


def test_query_history_other_scope_is_not_distinguishable_from_missing_query(analysis_api):
    enable_generation(analysis_api)
    analysis_api["journal"].read.return_value = None
    response = analysis_api["client"].get(
        f"/api/v1/queries/{QUERY_ID}?org_id=org_reference",
        headers=analysis_api["partial"] | {"X-Org-Id": "org_reference", "X-Role": "admin"},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "query_not_available"
    analysis_api["journal"].read.assert_called_once_with(QUERY_ID, analysis_api["partial_scope"])
    assert "org_reference" not in response.text
    assert FULL_TOKEN not in response.text


@pytest.mark.parametrize("method", ["post", "get"])
def test_query_unexpected_errors_do_not_expose_provider_or_database_secrets(analysis_api, method):
    enable_generation(analysis_api)
    exception = RuntimeError("private-provider-database-exception-marker")
    if method == "post":
        analysis_api["service"].run.side_effect = exception
        response = analysis_api["client"].post(
            "/api/v1/queries", headers=analysis_api["full"], json=BODY
        )
    else:
        analysis_api["journal"].read.side_effect = exception
        response = analysis_api["client"].get(
            f"/api/v1/queries/{QUERY_ID}", headers=analysis_api["full"]
        )
    assert response.status_code in {500, 503}
    assert "private-provider-database-exception-marker" not in response.text
    assert FULL_TOKEN not in response.text
    assert PARTIAL_TOKEN not in response.text
