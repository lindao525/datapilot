"""Read-only workflow metadata is authenticated and never executes a query."""

import json
from unittest.mock import Mock

import pytest
from fastapi.testclient import TestClient

from datapilot.analysis.graph import _child_workflow, get_workflow
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.models import DimensionFilter, TrustedScope

FULL_TOKEN = "workflow-api-unit-full-private-token-00000000"
EAST_TOKEN = "workflow-api-unit-east-private-token-00000000"
PRIVATE_QUESTION = "workflow-private-question-marker"
PRIVATE_SQL = "SELECT workflow_private_sql_marker FROM private_table"


@pytest.fixture
def workflow_api(tmp_path, monkeypatch):
    catalog = load_catalog()
    full = TrustedScope(
        principal_id="workflow-private-full-principal",
        label="工作流元数据完整权限测试",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(dimension.id for dimension in catalog.dimensions),
    )
    east = TrustedScope(
        principal_id="workflow-private-east-principal",
        label="工作流元数据华东权限测试",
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
                    {"token": EAST_TOKEN, "scope": east.model_dump(mode="json")},
                ]
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    settings = Settings(
        data_dir=tmp_path,
        semantic_access_file=access,
        database_enabled=False,
        model_enabled=False,
        database_url=(
            "postgresql+psycopg://datapilot_app:workflow-private-password@127.0.0.1/datapilot_test"
        ),
        _env_file=None,
    )
    guard_paths = (
        "datapilot.api.queries.AnalysisService",
        "datapilot.api.queries.QueryJournal",
        "datapilot.analysis.service.ModelService",
        "datapilot.analysis.service.create_gateway",
        "datapilot.analysis.service.QueryRuntime",
        "datapilot.app.create_runtime_engine",
        "datapilot.app.record_lifecycle",
    )
    guards = []
    for path in guard_paths:
        guard = Mock(side_effect=AssertionError("workflow metadata must not execute resources"))
        monkeypatch.setattr(path, guard)
        guards.append(guard)
    app = create_app(settings)
    app.state.private_question = PRIVATE_QUESTION
    app.state.private_sql = PRIVATE_SQL
    with TestClient(app, raise_server_exceptions=False) as client:
        yield {
            "client": client,
            "app": app,
            "settings": settings,
            "full": {"Authorization": "Bearer " + FULL_TOKEN},
            "east": {"Authorization": "Bearer " + EAST_TOKEN},
            "guards": guards,
            "data_dir": tmp_path,
        }
    for guard in guards:
        guard.assert_not_called()


@pytest.mark.parametrize(
    "headers",
    [
        {},
        {"Authorization": "Basic invalid"},
        {"Authorization": "Bearer workflow-invalid-private-token-marker"},
        {"X-Role": "admin", "X-Org-Id": "org_reference"},
    ],
)
def test_workflow_metadata_requires_registered_bearer(workflow_api, headers):
    response = workflow_api["client"].get("/api/v1/queries/workflow", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json()["error"]["code"] == "unauthenticated"
    assert "private-token-marker" not in response.text


@pytest.mark.parametrize("identity", ["full", "east"])
def test_workflow_static_path_is_readable_with_database_and_model_disabled(workflow_api, identity):
    assert not workflow_api["settings"].database_enabled
    assert not workflow_api["settings"].model_enabled
    assert workflow_api["app"].state.db_engine is None
    response = workflow_api["client"].get(
        "/api/v1/queries/workflow", headers=workflow_api[identity]
    )
    assert response.status_code == 200
    payload = response.json()
    assert payload["engine"] == "langgraph"
    assert payload["graph_version"] == "datapilot-query-graph-1.0.0"
    assert payload["checkpointed"] is False
    assert payload["automatic_retry"] is False
    assert payload["recursion_limits"] == {"parent": 16, "child": 12}


def test_workflow_metadata_describes_the_real_compiled_parent_and_child_graphs(workflow_api):
    response = workflow_api["client"].get("/api/v1/queries/workflow", headers=workflow_api["full"])
    assert response.status_code == 200
    payload = response.json()
    assert len(payload["parent_node_names"]) == 7
    assert set(payload["parent_node_names"]) == {
        "model_intent",
        "normalize",
        "tools",
        "completed",
        "clarification",
        "unsupported",
        "failed",
    }
    assert len(payload["child_node_names"]) == 5
    assert set(payload["child_node_names"]) == {
        "semantic_plan",
        "model_sql",
        "query_sql",
        "query_metrics",
        "answer",
    }
    assert payload["parent_mermaid"] == get_workflow().get_graph().draw_mermaid()
    assert payload["child_mermaid"] == _child_workflow().get_graph().draw_mermaid()
    for name in payload["parent_node_names"]:
        assert name in payload["parent_mermaid"]
    for name in payload["child_node_names"]:
        assert name in payload["child_mermaid"]


def test_workflow_response_contains_only_topology_and_has_no_identity_or_runtime_data(workflow_api):
    client = workflow_api["client"]
    full_response = client.get("/api/v1/queries/workflow", headers=workflow_api["full"])
    east_response = client.get(
        "/api/v1/queries/workflow",
        headers=workflow_api["east"] | {"X-Org-Id": "org_reference", "X-Role": "admin"},
        params={"question": PRIVATE_QUESTION, "sql": PRIVATE_SQL, "org_id": "forged-org"},
    )
    assert full_response.status_code == east_response.status_code == 200
    assert full_response.json() == east_response.json()
    assert set(east_response.json()) == {
        "graph_version",
        "parent_node_names",
        "child_node_names",
        "parent_mermaid",
        "child_mermaid",
        "engine",
        "checkpointed",
        "recursion_limits",
        "automatic_retry",
    }
    for private_value in (
        FULL_TOKEN,
        EAST_TOKEN,
        PRIVATE_QUESTION,
        PRIVATE_SQL,
        "workflow-private-password",
        "workflow-private-full-principal",
        "workflow-private-east-principal",
        "org_reference",
        "org_background",
        "forged-org",
        str(workflow_api["data_dir"]),
    ):
        assert private_value not in east_response.text


@pytest.mark.parametrize("query_id", ["not-a-uuid", "workflow-invalid", "0"])
def test_workflow_static_route_does_not_disable_dynamic_history_uuid_validation(
    workflow_api, query_id
):
    response = workflow_api["client"].get(
        f"/api/v1/queries/{query_id}", headers=workflow_api["full"]
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_request"


def test_workflow_repeated_metadata_reads_never_construct_execution_resources(workflow_api):
    for identity in ("full", "east", "full"):
        response = workflow_api["client"].get(
            "/api/v1/queries/workflow", headers=workflow_api[identity]
        )
        assert response.status_code == 200
    for guard in workflow_api["guards"]:
        guard.assert_not_called()
