"""Chart HTTP trust boundaries; no database, Redis, MCP or provider connection."""

import asyncio
import json
from datetime import UTC, datetime
from threading import get_ident
from types import SimpleNamespace
from unittest.mock import Mock

import anyio
import pytest
from test_analysis_api import FULL_TOKEN, PARTIAL_TOKEN, QUERY_ID, enable_generation
from test_analysis_api import analysis_api as analysis_api

from datapilot.api import charts
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.service import TaskService

PATH = f"/api/v1/tasks/{QUERY_ID}/charts"
PRIVATE = "private-chart-source-never-public"


@pytest.fixture
def chart_api(analysis_api, monkeypatch):
    enable_generation(analysis_api)
    result = {"query_id": QUERY_ID, "status": "completed", "answer": {"summary": "fixture"}}
    snapshot = {
        "job": {
            "status": "completed",
            "result_sha256": digest(result),
            "encrypted_body": PRIVATE,
            "binding": {"secret": PRIVATE},
        },
        "result": result,
    }
    reader = Mock()
    reader.snapshot.return_value = snapshot
    factory = Mock(return_value=reader)
    builder = Mock(return_value={"query_id": QUERY_ID, "result_sha256": digest(result)})
    monkeypatch.setattr(charts, "TaskReader", factory)
    monkeypatch.setattr(charts, "build_charts", builder)
    return analysis_api | {
        "reader": reader,
        "reader_factory": factory,
        "builder": builder,
        "snapshot": snapshot,
    }


@pytest.mark.parametrize(
    "headers",
    [{}, {"Authorization": "Basic invalid"}, {"Authorization": "Bearer " + PRIVATE}],
)
def test_charts_authenticates_before_reading_or_projecting(chart_api, headers):
    response = chart_api["client"].get(PATH, headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert PRIVATE not in response.text
    chart_api["reader_factory"].assert_not_called()
    chart_api["builder"].assert_not_called()


def test_charts_requires_database_before_reader(chart_api):
    chart_api["app"].state.db_engine = None
    response = chart_api["client"].get(PATH, headers=chart_api["full"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    chart_api["reader_factory"].assert_not_called()


def test_charts_rejects_invalid_uuid_without_echoing_input(chart_api):
    response = chart_api["client"].get(f"/api/v1/tasks/{PRIVATE}/charts", headers=chart_api["full"])
    assert response.status_code == 422
    assert PRIVATE not in response.text
    chart_api["reader_factory"].assert_not_called()


def test_chart_read_works_with_generation_and_queue_disabled(chart_api):
    api = chart_api
    api["settings"].model_enabled = False
    api["settings"].queue_enabled = False
    response = api["client"].get(PATH, headers=api["full"])
    assert response.status_code == 200
    assert response.json() == api["builder"].return_value
    assert response.headers["cache-control"] == "no-store"
    api["service_factory"].assert_not_called()
    api["journal_factory"].assert_not_called()
    assert api["reader"].method_calls == [("snapshot", (QUERY_ID, api["full_scope"]), {})]


def test_charts_uses_canonical_identifier_and_entire_current_scope(chart_api):
    api = chart_api
    response = api["client"].get(
        PATH.replace(QUERY_ID, QUERY_ID.upper()) + "?org_id=forged&principal_id=forged",
        headers=api["partial"] | {"X-Org-Id": "forged", "X-Role": "admin"},
    )
    assert response.status_code == 200
    api["reader_factory"].assert_called_once_with(api["app"].state.db_engine)
    api["reader"].snapshot.assert_called_once_with(QUERY_ID, api["partial_scope"])
    api["builder"].assert_called_once_with(
        api["snapshot"]["result"], api["partial_scope"], api["snapshot"]["job"]["result_sha256"]
    )
    for secret in (PRIVATE, FULL_TOKEN, PARTIAL_TOKEN):
        assert secret not in response.text


def test_chart_projection_and_snapshot_run_outside_the_event_loop(chart_api):
    def off_thread(*_):
        assert get_ident() != anyio.from_thread.run_sync(get_ident)
        return chart_api["snapshot"]

    def project(*_):
        assert get_ident() != anyio.from_thread.run_sync(get_ident)
        return {"query_id": QUERY_ID}

    chart_api["reader"].snapshot.side_effect = off_thread
    chart_api["builder"].side_effect = project
    assert chart_api["client"].get(PATH, headers=chart_api["full"]).status_code == 200


def test_foreign_or_changed_scope_is_not_found_before_builder(chart_api):
    chart_api["reader"].snapshot.side_effect = SemanticError(
        "queue_task_not_found", "未找到当前身份可见的后台任务", status=404
    )
    response = chart_api["client"].get(PATH, headers=chart_api["partial"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "queue_task_not_found"
    assert "org_reference" not in response.text
    chart_api["builder"].assert_not_called()


@pytest.mark.parametrize(
    "job_status,result_status",
    [
        ("ready", None),
        ("running", "completed"),
        ("suspended", "completed"),
        ("blocked", "completed"),
        ("failed", "failed"),
        ("cancelled", "cancelled"),
        ("completed", None),
        ("completed", "clarification_required"),
        ("completed", "unsupported"),
        ("completed", "failed"),
    ],
)
def test_charts_requires_both_execution_and_business_completion(
    chart_api, job_status, result_status
):
    snapshot = chart_api["snapshot"]
    snapshot["job"]["status"] = job_status
    snapshot["result"] = {"query_id": QUERY_ID, "status": result_status} if result_status else None
    response = chart_api["client"].get(PATH, headers=chart_api["full"])
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "chart_result_not_completed"
    chart_api["builder"].assert_not_called()


@pytest.mark.parametrize("corruption", ["digest", "query_id", "missing_query_id"])
def test_invalid_source_never_reaches_chart_builder(chart_api, corruption):
    snapshot = chart_api["snapshot"]
    if corruption == "digest":
        snapshot["result"]["answer"]["summary"] = PRIVATE
    elif corruption == "query_id":
        snapshot["result"]["query_id"] = "3bd4a65c-3740-405c-a7ed-27cb4bff28ff"
        snapshot["job"]["result_sha256"] = digest(snapshot["result"])
    else:
        del snapshot["result"]["query_id"]
        snapshot["job"]["result_sha256"] = digest(snapshot["result"])
    response = chart_api["client"].get(PATH, headers=chart_api["full"])
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "chart_source_invalid"
    assert PRIVATE not in response.text
    chart_api["builder"].assert_not_called()


def test_access_changes_and_revocation_apply_to_each_chart_request(chart_api):
    api = chart_api
    path = api["settings"].semantic_access_file
    config = json.loads(path.read_text(encoding="utf-8"))
    config["principals"][0]["scope"]["label"] = "updated chart scope"
    path.write_text(json.dumps(config), encoding="utf-8")
    assert api["client"].get(PATH, headers=api["full"]).status_code == 200
    assert api["reader"].snapshot.call_args.args[1].label == "updated chart scope"
    config["principals"] = config["principals"][1:]
    path.write_text(json.dumps(config), encoding="utf-8")
    api["reader_factory"].reset_mock()
    api["builder"].reset_mock()
    assert api["client"].get(PATH, headers=api["full"]).status_code == 401
    api["reader_factory"].assert_not_called()
    api["builder"].assert_not_called()


def test_invalid_access_file_fails_closed_without_exposing_path(chart_api):
    path = chart_api["settings"].semantic_access_file
    path.write_text('{"token":"' + FULL_TOKEN, encoding="utf-8")
    response = chart_api["client"].get(PATH, headers=chart_api["full"])
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "semantic_access_not_configured"
    assert FULL_TOKEN not in response.text and str(path) not in response.text
    chart_api["reader_factory"].assert_not_called()


def test_task_status_refuses_a_snapshot_with_a_changed_result_hash(chart_api, monkeypatch):
    service = object.__new__(TaskService)
    service.engine = object()
    service.store = SimpleNamespace(cancellation=Mock())
    service.input_body = Mock(side_effect=AssertionError("must verify before opening input"))
    factory = Mock(return_value=chart_api["reader"])
    monkeypatch.setattr("datapilot.tasks.service.TaskReader", factory)
    chart_api["snapshot"]["result"]["answer"]["summary"] = PRIVATE
    with pytest.raises(SemanticError) as error:
        asyncio.run(service.status(QUERY_ID, chart_api["full_scope"]))
    assert (error.value.code, error.value.status) == ("task_result_integrity", 409)
    service.input_body.assert_not_called()


def test_task_status_returns_the_verified_result_hash(chart_api, monkeypatch):
    api = chart_api
    service = object.__new__(TaskService)
    service.engine = object()
    service.store = SimpleNamespace(cancellation=Mock())
    service.input_body = Mock(return_value=SimpleNamespace(question="模拟查询"))
    snapshot = api["snapshot"]
    snapshot["job"] |= {
        "query_id": QUERY_ID,
        "code": "ok",
        "fence": 1,
        "attempt_id": None,
        "lease_until": None,
        "deadline": datetime(2026, 10, 26, tzinfo=UTC),
        "model_count": 2,
        "tool_count": 2,
        "cost_micro": 360,
        "reserved_micro": 0,
    }
    snapshot |= {
        "reference_date": "2026-10-23",
        "created_at": "2026-10-26T00:00:00+00:00",
        "dispatch": {},
        "cancellation": {},
        "parent_query_id": None,
    }
    monkeypatch.setattr("datapilot.tasks.service.TaskReader", Mock(return_value=api["reader"]))
    result = asyncio.run(service.status(QUERY_ID, api["full_scope"]))
    assert result["result_sha256"] == digest(result["result"])
    assert not {"encrypted_body", "binding", "request_sha256"} & result.keys()


def test_chart_assets_have_exact_allowlist_and_existing_csp(analysis_api):
    from datapilot.api.workbench import ASSETS

    expected = {
        "styles.css",
        "app.js",
        "event-stream.js",
        "render.js",
        "submission.js",
        "charts.js",
        "charts.css",
        "reports.js",
        "reports.css",
    }
    assert set(ASSETS) == expected
    client = analysis_api["client"]
    page = client.get("/workbench")
    assert page.status_code == 200
    assert "/workbench/assets/charts.css" in page.text
    assert page.headers["content-security-policy"] == (
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
    )
    for name in expected:
        response = client.get("/workbench/assets/" + name)
        assert response.status_code == 200 and response.content
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert (
            response.headers["content-security-policy"] == page.headers["content-security-policy"]
        )
    for name in ("charts.test.mjs", "build.py", "missing.js", "..%2Fapp.py"):
        assert client.get("/workbench/assets/" + name).status_code == 404
