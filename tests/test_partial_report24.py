"""Offline guards for the fixed lesson 24 experiment; no database or paid model."""

import json
from unittest.mock import AsyncMock, Mock
from uuid import uuid4

import anyio
import httpx2
import pytest

from datapilot.analysis.plans import PlanDecision
from datapilot.mcp_client.models import CallResult
from datapilot.semantic.models import QueryRequest
from scripts import verify_partial_report24 as partial


def arguments(month):
    return {
        "request": QueryRequest.model_validate(partial.request_for(month)).model_dump(mode="json")
    }


def model_request(context):
    return httpx2.Request(
        "POST",
        "https://example.invalid",
        json={
            "input": {"messages": [{}, {"content": json.dumps({"execution_context": context})}]},
        },
    )


def decision(context):
    response = partial.model_dispatch(model_request(context))
    return PlanDecision.model_validate_json(
        response.json()["output"]["choices"][0]["message"]["content"]
    )


def test_deterministic_http_substitute_plans_dependency_and_reviews_only_completed_first_step():
    initial = decision({"phase": "initial"})
    assert [step.step_id for step in initial.steps] == ["s1", "s2"]
    assert initial.steps[1].depends_on == ("s1",)
    assert initial.steps[0].request.period.start.isoformat() == "2026-09-01"
    assert decision({"phase": "review", "completed_steps": ["s1"]}).outcome == "continue"
    with pytest.raises(ValueError, match="unexpected"):
        decision({"phase": "review", "completed_steps": []})


def test_fault_requires_three_successful_real_calls_and_never_claims_dispatch():
    real = Mock(cleanup_ok=True)
    real.call = AsyncMock(
        return_value=CallResult(
            client_call_id=str(uuid4()),
            connection_id=str(uuid4()),
            server_call_id=str(uuid4()),
            tool="query_metrics",
            category="success",
            code="ok",
            dispatched=True,
            data={"value": 1},
        )
    )
    observations = []
    gateway = partial.FixedFaultGateway(real, observations)
    with pytest.raises(ValueError, match="three successful"):
        anyio.run(gateway.call, "query_metrics", arguments(8))
    real.call.assert_not_awaited()
    for tool, month in (("plan_metrics", 9), ("query_metrics", 9), ("plan_metrics", 8)):
        anyio.run(gateway.call, tool, arguments(month))
    reply = anyio.run(gateway.call, "query_metrics", arguments(8))
    assert real.call.await_count == 3
    assert reply.category == "tool" and reply.code == partial.FAULT_CODE
    assert reply.dispatched is reply.uncertain is reply.retryable is False
    assert reply.server_call_id is None and reply.data is None
    assert observations[-1]["injected"] is True
    assert gateway.cleanup_ok is True


@pytest.mark.parametrize(
    "tool,payload",
    [
        ("run_sql", {"sql": "SELECT 1"}),
        ("query_metrics", {"request": partial.request_for(8), "inject_failure": True}),
        ("query_metrics", {"request": partial.request_for(7)}),
    ],
)
def test_no_request_controlled_fault_or_arbitrary_tool_input(tool, payload):
    real = Mock(call=AsyncMock())
    gateway = partial.FixedFaultGateway(real, [])
    with pytest.raises(ValueError, match="fixed acceptance"):
        anyio.run(gateway.call, tool, payload)
    real.call.assert_not_awaited()


def test_experiment_refuses_ordinary_project_or_legacy_test_storage(tmp_path):
    with pytest.raises(ValueError, match="acceptance24/partial-report"):
        partial.checked_root(tmp_path)


def test_file_snapshot_detects_report_addition_and_content_change(tmp_path):
    (tmp_path / "reports").mkdir()
    (tmp_path / "charts").mkdir()
    assert partial.file_snapshot(tmp_path) == {}
    report = tmp_path / "reports/report.html"
    report.write_text("partial", "utf-8")
    before = partial.file_snapshot(tmp_path)
    report.write_text("ready", "utf-8")
    assert partial.file_snapshot(tmp_path) != before


def test_runner_factory_is_outside_production_configuration(tmp_path, monkeypatch):
    settings = partial.Settings.model_fields
    assert not any("fault" in name or "mock" in name for name in settings)
    private_model = tmp_path / "data/acceptance24/partial-report/secrets/model-local.json"
    private_model.parent.mkdir(parents=True)
    monkeypatch.setattr(partial, "ROOT", tmp_path)
    with pytest.raises(ValueError, match="prepared first"):
        partial.fake_key()
    key = partial.fake_key(create=True)
    private_model.write_text(json.dumps({"api_key": key}), "utf-8")
    assert partial.fake_key() == key
    assert partial.fake_key(create=True) == key


def test_private_settings_are_explicit_and_ignore_foreign_execution_environment(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(partial, "fake_key", lambda: "unit-stub-private-config-only")
    monkeypatch.setattr(partial, "ACCEPTANCE", tmp_path)
    root = tmp_path / "partial-report"
    (root / "secrets").mkdir(parents=True)
    (tmp_path / "secrets").mkdir()
    credentials = tmp_path / "secrets/db-local.json"
    credentials.write_text(
        json.dumps(
            {
                "port": 55435,
                "passwords": {role: "x" * 36 for role in ("app", "reader", "owner")},
            }
        ),
        "utf-8",
    )
    (root / "experiment.json").write_text(
        json.dumps(
            {
                "credentials_file": str(credentials),
                "database": "datapilot",
                "port": 55435,
            }
        ),
        "utf-8",
    )
    (root / "secrets/model-local.json").write_text(
        json.dumps(
            {
                "host": "https://dashscope.aliyuncs.com",
                "api_key": partial.fake_key(),
            }
        ),
        "utf-8",
    )
    monkeypatch.setenv("DATAPILOT_SEMANTIC_ACCESS_FILE", "D:/foreign/private.json")
    monkeypatch.setenv("DATAPILOT_QUEUE_ENABLED", "true")
    monkeypatch.setenv("DATAPILOT_RESTORE_QUARANTINE", "true")
    settings, urls = partial.load_settings(root)
    assert settings.auth_mode == "database" and settings.semantic_access_file is None
    assert settings.queue_enabled is settings.restore_quarantine is False
    assert all(url.host == "127.0.0.1" and url.database == "datapilot" for url in urls.values())
    assert urls["reader"].username == "datapilot_reader"
    credentials.write_text(
        json.dumps(
            {
                "port": 55433,
                "passwords": {role: "x" * 36 for role in ("app", "reader", "owner")},
            }
        ),
        "utf-8",
    )
    with pytest.raises(ValueError, match="other PostgreSQL"):
        partial.load_settings(root)


def test_failed_source_report_contract_rejects_post_and_listing_with_same_409():
    body = {"error": {"code": "report_source_not_completed"}}
    partial.validate_report_contract(409, body, 409, body)
    with pytest.raises(AssertionError):
        partial.validate_report_contract(409, body, 200, {"items": []})
