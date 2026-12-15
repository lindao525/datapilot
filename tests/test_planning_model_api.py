"""Planning HTTPS contract and HTTP boundaries, with no paid requests."""

import json
from unittest.mock import AsyncMock, Mock

import httpx2
import pytest
from test_analysis_api import (
    BODY,
    QUERY_ID,
    enable_generation,
)
from test_analysis_api import (
    analysis_api as analysis_api,
)
from test_model_provider import (
    FAKE_KEY,
    REFERENCE_DATE,
    envelope,
)
from test_model_provider import (
    service_factory as service_factory,
)
from test_planning import decision, task

from datapilot.model.errors import ModelError
from datapilot.model.planning import parse_decision, planning_body
from datapilot.semantic.catalog import digest


def test_plan_transport_uses_same_budget_and_new_profile(service_factory, gateway_scope):
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx2.Response(200, json=envelope(json.dumps(decision(task()))))

    service = service_factory(handler)
    context = {"phase": "initial", "approved_steps": [], "observations": []}
    result = service.plan("2026年9月净销售额", gateway_scope, REFERENCE_DATE, context=context)
    assert result["proposal"]["outcome"] == "plan"
    assert len(service.ledger.reservations) == len(service.ledger.settlements) == len(sent) == 1
    assert result["receipt"]["cost_micro_cny"] == 180
    assert result["receipt"]["profile_sha256"] != digest(service.profile)
    user = json.loads(sent[0]["input"]["messages"][1]["content"])
    assert user["execution_context"] == context
    assert user["schema"]["title"] == "PlanDecision"
    assert sent[0]["parameters"]["enable_search"] is False
    assert "org_id" not in user["authorized_catalog"]


def test_planning_context_cannot_hide_known_credentials(service_factory, gateway_scope):
    sent = []
    service = service_factory(lambda request: sent.append(request))
    with pytest.raises(ModelError) as error:
        service.plan(
            "净销售额",
            gateway_scope,
            REFERENCE_DATE,
            context={"observations": [{"filter_value": FAKE_KEY}]},
        )
    assert error.value.code == "model_sensitive_input"
    assert not sent and not service.ledger.reservations


def test_invalid_planning_output_is_charged_and_never_retried(service_factory, gateway_scope):
    sent = []

    def handler(request):
        sent.append(request)
        return httpx2.Response(
            200, json=envelope('{"outcome":"complete","steps":[]}', inputs=100, outputs=50)
        )

    service = service_factory(handler)
    with pytest.raises(ModelError) as error:
        service.plan("净销售额", gateway_scope, REFERENCE_DATE, context={})
    assert error.value.code == "model_invalid_plan"
    assert error.value.details["model_call_id"]
    assert error.value.details["execution_uncertain"] is False
    assert len(sent) == len(service.ledger.settlements) == 1
    assert service.ledger.settlements[0][1]["actual_micro"] == 180


@pytest.mark.parametrize(
    "payload",
    [
        '{"outcome":"plan","outcome":"complete","steps":[],"clarification":null}',
        '{"outcome":"continue","steps":[],"clarification":NaN}',
        json.dumps(decision(task(tool="shell"))),
        json.dumps(decision(task()) | {"sql": "SELECT 1"}),
    ],
)
def test_planning_parser_rejects_unsafe_shapes(payload):
    with pytest.raises(ModelError) as error:
        parse_decision(payload)
    assert error.value.code == "model_invalid_plan"


def test_planning_context_has_hard_request_size_limit(gateway_scope):
    with pytest.raises(ModelError) as error:
        planning_body("净销售额", gateway_scope, REFERENCE_DATE, {"observations": ["x" * 25000]})
    assert error.value.code == "model_input_limit"


@pytest.mark.parametrize(
    "path,method", [("", "post"), ("/workflow", "get"), (f"/{QUERY_ID}", "get")]
)
def test_analysis_endpoints_require_authentication(analysis_api, path, method, monkeypatch):
    factory = Mock()
    monkeypatch.setattr("datapilot.api.analyses.PlanningService", factory)
    response = getattr(analysis_api["client"], method)("/api/v1/analyses" + path)
    assert response.status_code == 401 and "Bearer" in response.headers["www-authenticate"]
    factory.assert_not_called()


def test_new_analysis_route_passes_trusted_scope_and_limits(analysis_api, monkeypatch):
    enable_generation(analysis_api)
    service = Mock(run=AsyncMock(return_value={"query_id": QUERY_ID, "status": "completed"}))
    factory = Mock(return_value=service)
    monkeypatch.setattr("datapilot.api.analyses.PlanningService", factory)
    response = analysis_api["client"].post(
        "/api/v1/analyses?org_id=forged",
        headers=analysis_api["partial"] | {"X-Org-Id": "forged"},
        json=BODY | {"limits": {"max_steps": 2}},
    )
    assert response.status_code == 200
    body, scope = service.run.call_args.args
    assert body.limits.max_steps == 2 and scope == analysis_api["partial_scope"]


@pytest.mark.parametrize(
    "extra",
    [
        {"plan": []},
        {"sql": "SELECT 1"},
        {"org_id": "forged"},
        {"mode": "sql"},
        {"limits": {"max_steps": 7}},
        {"results": {}},
    ],
)
def test_callers_cannot_submit_plan_identity_or_results(analysis_api, extra, monkeypatch):
    enable_generation(analysis_api)
    factory = Mock()
    monkeypatch.setattr("datapilot.api.analyses.PlanningService", factory)
    response = analysis_api["client"].post(
        "/api/v1/analyses", headers=analysis_api["full"], json=BODY | extra
    )
    assert response.status_code == 422
    factory.assert_not_called()


@pytest.mark.parametrize(
    "engine,enabled,code",
    [(None, True, "platform_database_unavailable"), (object(), False, "model_not_enabled")],
)
def test_disabled_services_fail_before_planning(analysis_api, engine, enabled, code, monkeypatch):
    analysis_api["settings"].model_enabled = enabled
    analysis_api["app"].state.db_engine = engine
    factory = Mock()
    monkeypatch.setattr("datapilot.api.analyses.PlanningService", factory)
    response = analysis_api["client"].post(
        "/api/v1/analyses", headers=analysis_api["full"], json=BODY
    )
    assert response.status_code == 503 and response.json()["error"]["code"] == code
    factory.assert_not_called()


def test_analysis_topology_is_authenticated_metadata_without_model(analysis_api, monkeypatch):
    factory = Mock()
    monkeypatch.setattr("datapilot.api.analyses.PlanningService", factory)
    response = analysis_api["client"].get("/api/v1/analyses/workflow", headers=analysis_api["full"])
    assert response.status_code == 200 and response.json()["checkpointed"] is False
    assert "review" in response.json()["child_node_names"]
    factory.assert_not_called()


def test_history_uses_current_scope_and_rejects_other_kind(analysis_api, monkeypatch):
    enable_generation(analysis_api)
    journal = Mock()
    monkeypatch.setattr("datapilot.api.analyses.QueryJournal", Mock(return_value=journal))
    journal.read.return_value = {"result": {"kind": "single_query"}}
    url = "/api/v1/analyses/" + QUERY_ID
    assert analysis_api["client"].get(url, headers=analysis_api["full"]).status_code == 404
    journal.read.return_value = {"result": {"kind": "multi_step_analysis"}, "status": "completed"}
    assert analysis_api["client"].get(url, headers=analysis_api["full"]).status_code == 200
    assert journal.read.call_args.args == (QUERY_ID, analysis_api["full_scope"])
