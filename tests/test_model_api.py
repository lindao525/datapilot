"""HTTP boundary checks using local synthetic scopes and no database/model connections."""

import json
from datetime import date, datetime
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from datapilot.api.model import ProposalRequest
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.model.errors import ModelError
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import TrustedScope

FULL_TOKEN = "model-api-unit-only-full-credential-00000000"
PARTIAL_TOKEN = "model-api-unit-only-partial-credential-00000"
BODY = {"question": "2026年9月净销售额是多少", "reference_date": "2026-10-23"}


@pytest.fixture
def model_api(tmp_path, monkeypatch):
    catalog = load_catalog()
    full = TrustedScope(
        principal_id="model-api-full",
        label="模型接口单元测试",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
    )
    partial = full.model_copy(
        update={"principal_id": "model-api-partial", "metric_ids": frozenset({"net_sales"})}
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
    service.propose.return_value = {"execution_status": "proposed_not_executed"}
    service_factory = Mock(return_value=service)
    ledger = Mock()
    ledger.snapshot.return_value = {"total_actual_micro": 0, "reserved_micro": 0}
    ledger_factory = Mock(return_value=ledger)
    monkeypatch.setattr("datapilot.api.model.ModelService", service_factory)
    monkeypatch.setattr("datapilot.api.model.BudgetLedger", ledger_factory)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield {
            "client": client,
            "app": app,
            "settings": settings,
            "full": {"Authorization": "Bearer " + FULL_TOKEN},
            "partial": {"Authorization": "Bearer " + PARTIAL_TOKEN},
            "service": service,
            "service_factory": service_factory,
            "ledger": ledger,
            "ledger_factory": ledger_factory,
            "full_scope": full,
        }
        # The sentinel has no engine methods; lifecycle must never touch a real database.
        app.state.db_engine = None


@pytest.mark.parametrize("endpoint", ["proposals", "budget"])
@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic invalid"},
        {"Authorization": "Bearer unknown-identity-private-marker"},
    ],
)
def test_model_endpoints_require_a_registered_bearer_identity(model_api, endpoint, headers):
    client = model_api["client"]
    if endpoint == "proposals":
        response = client.post("/api/v1/model/proposals", headers=headers, json=BODY)
    else:
        response = client.get("/api/v1/model/budget", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "unknown-identity-private-marker" not in response.text
    model_api["service_factory"].assert_not_called()
    model_api["ledger_factory"].assert_not_called()


@pytest.mark.parametrize("enabled,has_database", [(False, False), (False, True), (True, False)])
def test_disabled_model_or_missing_database_denies_before_service(model_api, enabled, has_database):
    model_api["settings"].model_enabled = enabled
    model_api["app"].state.db_engine = object() if has_database else None
    response = model_api["client"].post(
        "/api/v1/model/proposals", headers=model_api["full"], json=BODY
    )
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "model_not_enabled"
    model_api["service_factory"].assert_not_called()


def test_partial_metric_sql_is_forbidden_before_constructing_service(model_api):
    model_api["settings"].model_enabled = True
    model_api["app"].state.db_engine = object()
    response = model_api["client"].post(
        "/api/v1/model/proposals",
        headers=model_api["partial"] | {"X-Org-Id": "forged-org", "X-Role": "admin"},
        json=BODY | {"mode": "sql"},
    )
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "sql_access_not_granted"
    model_api["service_factory"].assert_not_called()


@pytest.mark.parametrize(
    "mode,identity", [("intent", "full"), ("sql", "full"), ("intent", "partial")]
)
def test_allowed_proposal_passes_server_identity_and_explicit_calendar_date(
    model_api, mode, identity
):
    model_api["settings"].model_enabled = True
    sentinel = object()
    model_api["app"].state.db_engine = sentinel
    response = model_api["client"].post(
        "/api/v1/model/proposals?org_id=forged-org",
        headers=model_api[identity] | {"X-Org-Id": "forged-org"},
        json=BODY | {"mode": mode},
    )
    assert response.status_code == 200
    assert response.json()["execution_status"] == "proposed_not_executed"
    model_api["service_factory"].assert_called_once_with(model_api["settings"], sentinel)
    question, scope, reference_date, actual_mode = model_api["service"].propose.call_args.args
    assert question == BODY["question"]
    assert scope.org_id == "org_reference"
    assert scope.principal_id == f"model-api-{identity}"
    assert type(reference_date) is date and reference_date == date(2026, 10, 23)
    assert actual_mode == mode
    model_api["ledger_factory"].assert_not_called()


@pytest.mark.parametrize(
    "value",
    [
        0,
        1792713600,
        20261023,
        True,
        None,
        "2026-10-23T00:00:00",
        "2026-10-23T00:00:00+08:00",
        "2026-10-23 00:00:00",
    ],
)
def test_model_api_reference_date_rejects_timestamp_coercion(model_api, value):
    model_api["settings"].model_enabled = True
    model_api["app"].state.db_engine = object()
    response = model_api["client"].post(
        "/api/v1/model/proposals",
        headers=model_api["full"],
        json=BODY | {"reference_date": value},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"
    model_api["service_factory"].assert_not_called()


def test_model_request_reference_date_rejects_a_python_datetime():
    with pytest.raises(ValidationError):
        ProposalRequest.model_validate(BODY | {"reference_date": datetime(2026, 10, 23)})


def test_model_request_validation_does_not_echo_extra_values(model_api):
    response = model_api["client"].post(
        "/api/v1/model/proposals",
        headers=model_api["full"],
        json=BODY | {"api_key": "private-input-marker-that-must-not-echo"},
    )
    assert response.status_code == 422
    assert "private-input-marker" not in response.text
    assert "api_key" not in response.text
    model_api["service_factory"].assert_not_called()


def test_model_budget_requires_platform_database(model_api):
    response = model_api["client"].get("/api/v1/model/budget", headers=model_api["full"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    model_api["ledger_factory"].assert_not_called()


def test_budget_snapshot_uses_platform_engine_even_when_generation_is_disabled(model_api):
    sentinel = object()
    model_api["app"].state.db_engine = sentinel
    response = model_api["client"].get("/api/v1/model/budget", headers=model_api["partial"])
    assert response.status_code == 200
    assert response.json() == {"total_actual_micro": 0, "reserved_micro": 0}
    model_api["ledger_factory"].assert_called_once_with(sentinel)
    model_api["ledger"].snapshot.assert_called_once_with()
    model_api["service_factory"].assert_not_called()


def test_typed_model_failure_preserves_public_error_contract(model_api):
    model_api["settings"].model_enabled = True
    model_api["app"].state.db_engine = object()
    model_api["service"].propose.side_effect = ModelError(
        "model_timeout",
        "模型调用超时，等待核对",
        status=504,
        details={"model_call_id": "unit-test-call"},
    )
    response = model_api["client"].post(
        "/api/v1/model/proposals", headers=model_api["full"], json=BODY
    )
    assert response.status_code == 504
    assert response.json()["error"] == {
        "code": "model_timeout",
        "message": "模型调用超时，等待核对",
        "details": {"model_call_id": "unit-test-call"},
    }


@pytest.mark.parametrize("endpoint", ["proposals", "budget"])
def test_unexpected_failure_does_not_expose_exception_text(model_api, endpoint):
    model_api["settings"].model_enabled = True
    model_api["app"].state.db_engine = object()
    exception = RuntimeError("private-provider-connection-marker")
    if endpoint == "proposals":
        model_api["service"].propose.side_effect = exception
        response = model_api["client"].post(
            "/api/v1/model/proposals", headers=model_api["full"], json=BODY
        )
    else:
        model_api["ledger"].snapshot.side_effect = exception
        response = model_api["client"].get("/api/v1/model/budget", headers=model_api["full"])
    assert response.status_code == 500
    assert "private-provider-connection-marker" not in response.text
    assert FULL_TOKEN not in response.text
