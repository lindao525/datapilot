"""Immutable chart projections from real PostgreSQL/LangGraph/stdio MCP results.

Only provider HTTP is simulated. The imported fixture resets datapilot_test only;
retail business rows and their reference amounts are never rewritten by this module.
"""

import json
from copy import deepcopy
from functools import partial
from uuid import UUID, uuid4

import anyio
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from sqlalchemy.exc import DBAPIError
from test_postgres import postgres as postgres
from test_recovery_runtime import FAKE_BEARER, FAKE_KEY, rows, step
from test_recovery_runtime import recovery_rig as recovery_rig

from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.app import create_app
from datapilot.charts import ChartBundle
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_checkpoints,
    analysis_jobs,
    analysis_model_receipts,
    analysis_operations,
)
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.persistence.schema_tools import call_events
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import InteractiveStore
from datapilot.tasks.service import TaskService

pytestmark = pytest.mark.postgres
FOREIGN_BEARER = "chart-foreign-unit-credential-never-production-0000"


@pytest.fixture
def chart_rig(recovery_rig):
    rig = recovery_rig
    rig.settings.queue_enabled = True
    rig.scope = rig.scope.model_copy(update={"principal_id": "chart-" + uuid4().hex})
    foreign = rig.scope.model_copy(update={"principal_id": "chart-foreign-" + uuid4().hex})
    rig.settings.semantic_access_file.write_text(
        json.dumps(
            {
                "principals": [
                    {"token": FAKE_BEARER, "scope": rig.scope.model_dump(mode="json")},
                    {"token": FOREIGN_BEARER, "scope": foreign.model_dump(mode="json")},
                ]
            }
        ),
        encoding="utf-8",
    )
    factories = rig.service()
    rig.store = InteractiveStore(rig.engine)
    rig.tasks = TaskService(
        rig.settings,
        rig.engine,
        store=rig.store,
        model_factory=factories.model_factory,
        gateway_factory=factories.gateway_factory,
    )
    rig.headers = {"Authorization": "Bearer " + FAKE_BEARER}
    return rig


def admit(rig):
    return anyio.run(rig.tasks.start, rig.body, rig.scope, uuid4())["query_id"]


def ledger(rig, query_id):
    """Compare rows as well as global bill/tool counts before and after projection."""
    with rig.engine.connect() as connection:
        counts = {
            table.fullname: connection.scalar(sa.select(sa.func.count()).select_from(table))
            for table in (model_calls, call_events)
        }
    return {
        "rows": {
            table.fullname: rows(rig, table, query_id)
            for table in (
                analysis_jobs,
                analysis_attempts,
                analysis_operations,
                analysis_model_receipts,
                analysis_checkpoints,
                query_runs,
                query_events,
                task_dispatches,
            )
        },
        "counts": counts,
        "provider_requests": deepcopy(rig.requests),
        "tool_dispatches": list(rig.tool_dispatches),
        "gateway_count": len(rig.gateways),
    }


def assert_no_private_fields(value):
    if isinstance(value, dict):
        assert (
            not {
                "encrypted_body",
                "encrypted_result",
                "binding",
                "binding_sha256",
                "request_sha256",
                "scope_sha256",
                "api_key",
                "token",
                "password",
                "authorization",
                "database_url",
                "sql",
                "prompt",
                "raw_response",
            }
            & value.keys()
        )
        for item in value.values():
            assert_no_private_fields(item)
    elif isinstance(value, list):
        for item in value:
            assert_no_private_fields(item)


def test_real_completed_task_projects_exact_tables_and_series_without_external_calls(chart_rig):
    rig = chart_rig
    rig.steps = [step("s1", month=8), step("s2", month=9, depends_on=("s1",))]
    rig.body = TaskInput(
        question="2026年8月与9月分别按渠道查询净销售额", reference_date=rig.body.reference_date
    )
    query_id = admit(rig)
    completed = anyio.run(
        partial(rig.service(store=rig.store).resume, query_id, rig.scope, worker_mode=True)
    )
    assert completed["status"] == completed["result"]["status"] == "completed"
    status = anyio.run(rig.tasks.status, query_id, rig.scope)
    source = deepcopy(status["result"])
    assert status["result_sha256"] == digest(source)
    section = source["answer"]["sections"][1]["answer"]
    table = section["table"]["rows"]
    assert {row["dimensions"]["channel"]: row["values"]["net_sales"]["value"] for row in table} == {
        "mall": 8000,
        "online": 25000,
        "store": -8000,
    }
    with TestClient(create_app(rig.settings)) as client:
        before = ledger(rig, query_id)
        path = f"/api/v1/tasks/{query_id}/charts"
        first = client.get(path, headers=rig.headers)
        assert first.status_code == 200, first.text
        bundle = first.json()
        ChartBundle.model_validate_json(first.content)
        assert bundle["query_id"] == query_id
        assert bundle["result_sha256"] == status["result_sha256"]
        grouped = next(
            chart
            for chart in bundle["charts"]
            if chart["type"] == "grouped_bar"
            and chart["points"][0]["evidence"][0]["step_id"] == "s2"
        )
        assert {p["dimensions"]["channel"]: p["exact"] for p in grouped["points"]} == {
            "mall": "8000",
            "online": "25000",
            "store": "-8000",
        }
        assert {p["dimensions"]["channel"]: p["display"] for p in grouped["points"]} == {
            "mall": "80.00元",
            "online": "250.00元",
            "store": "-80.00元",
        }
        axis = grouped["axis"]
        assert (axis["min_exact"], axis["max_exact"]) == ("-8000", "25000")
        assert axis["zero"] == pytest.approx(8000 / 33000)
        assert [(tick["exact"], tick["label"]) for tick in axis["ticks"]] == [
            ("-8000", "-80.00元"),
            ("0", "0.00元"),
            ("25000", "250.00元"),
        ]
        series = next(chart for chart in bundle["charts"] if chart["type"] == "time_series")
        assert [point["exact"] for point in series["points"]] == ["47000", "25000"]
        assert [point["period"]["start"] for point in series["points"]] == [
            "2026-08-01",
            "2026-09-01",
        ]
        assert len(series["links"]) == 1
        assert "independent_transactions" in series["warnings"]
        assert bundle["source"]["step_ids"] == ["s1", "s2"]
        assert bundle["source"]["data_batch"] == source["evidence"]["data_batch"]
        assert len(bundle["source"]["plan_ids"]) == 2
        assert_no_private_fields(bundle)
        for secret in (FAKE_BEARER, FOREIGN_BEARER, FAKE_KEY):
            assert secret not in first.text
        rig.settings.model_enabled = rig.settings.queue_enabled = False
        second = client.get(path, headers=rig.headers)
        assert second.status_code == 200
        assert second.json() == bundle and digest(second.json()) == digest(bundle)
        assert ledger(rig, query_id) == before
        assert QueryJournal(rig.engine).read(query_id, rig.scope)["result"] == source
        hidden = client.get(path, headers={"Authorization": "Bearer " + FOREIGN_BEARER})
        assert hidden.status_code == 404
        assert hidden.json()["error"]["code"] == "queue_task_not_found"
        assert ledger(rig, query_id) == before


def test_real_chart_reads_hide_changed_scope_and_revoked_token_without_restarting(chart_rig):
    rig = chart_rig
    query_id = admit(rig)
    path = f"/api/v1/tasks/{query_id}/charts"
    with TestClient(create_app(rig.settings)) as client:
        assert client.get(path, headers=rig.headers).status_code == 409
        access = rig.settings.semantic_access_file
        config = json.loads(access.read_text(encoding="utf-8"))
        config["principals"][0]["scope"]["label"] = "changed scope digest"
        access.write_text(json.dumps(config), encoding="utf-8")
        response = client.get(path, headers=rig.headers)
        assert response.status_code == 404
        config["principals"] = config["principals"][1:]
        access.write_text(json.dumps(config), encoding="utf-8")
        assert client.get(path, headers=rig.headers).status_code == 401
    assert not rig.requests and not rig.gateways and not rig.tool_dispatches


@pytest.mark.parametrize("outcome", ["ready", "cancelled", "clarification_required"])
def test_real_noncompleted_business_outcomes_have_no_charts_or_execution_side_effects(
    chart_rig, outcome
):
    rig = chart_rig
    query_id = admit(rig)
    if outcome == "cancelled":
        rig.store.request_cancel(query_id, rig.scope)
    elif outcome == "clarification_required":
        job = rig.store.get(query_id, rig.scope)
        token = rig.store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])[
            "token"
        ]
        rig.store.finalize(
            token,
            rig.scope,
            {
                "query_id": query_id,
                "status": outcome,
                "clarification": "请明确指标和时间范围",
            },
        )
    with TestClient(create_app(rig.settings)) as client:
        before = ledger(rig, query_id)
        response = client.get(f"/api/v1/tasks/{query_id}/charts", headers=rig.headers)
        assert response.status_code == 409
        assert response.json()["error"]["code"] == "chart_result_not_completed"
        assert ledger(rig, query_id) == before
    assert not rig.requests and not rig.gateways and not rig.tool_dispatches


def test_finalized_postgres_chart_source_cannot_be_rewritten_through_journal_or_sql(chart_rig):
    rig = chart_rig
    query_id = admit(rig)
    job = rig.store.get(query_id, rig.scope)
    token = rig.store.claim(query_id, rig.scope, job["binding_sha256"], job["data_version"])[
        "token"
    ]
    source = {"query_id": query_id, "status": "clarification_required", "clarification": "请说明"}
    rig.store.finalize(token, rig.scope, source)
    before = ledger(rig, query_id)
    journal = QueryJournal(rig.engine)
    with pytest.raises(SemanticError):
        journal.finish(query_id, rig.scope, source | {"clarification": "changed"})
    with pytest.raises(DBAPIError) as denied:
        with rig.engine.begin() as connection:
            connection.execute(
                sa.update(query_runs)
                .where(query_runs.c.query_id == UUID(query_id))
                .values(result=source | {"clarification": "changed"})
            )
    assert getattr(denied.value.orig, "sqlstate", None) == "23514"
    assert ledger(rig, query_id) == before
    assert journal.read(query_id, rig.scope)["result"] == source
