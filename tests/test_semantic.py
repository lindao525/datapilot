import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.dialects import postgresql

from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.semantic import catalog as catalog_module
from datapilot.semantic.catalog import CURRENT_VERSION, load_catalog, public_catalog, resolve_metric
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import compile_query, execute_plan
from datapilot.semantic.models import PeriodSpec, QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query, public_plan


def full_scope():
    catalog = load_catalog()
    return TrustedScope(
        principal_id="test-reference",
        label="参考组织范围",
        org_id="org_reference",
        metric_ids=frozenset(metric.id for metric in catalog.metrics),
        dimension_ids=frozenset(item.id for item in catalog.dimensions),
    )


def request_for(**changes):
    values = {
        "catalog_version": CURRENT_VERSION,
        "metrics": ["net_sales"],
        "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
    }
    return QueryRequest.model_validate(values | changes)


def test_catalog_aliases_versions_and_authorized_candidates():
    scope = full_scope()
    catalog = load_catalog()
    assert len(catalog.metrics) == 8
    assert resolve_metric(" 净销售额 ", scope, catalog).id == "net_sales"
    assert resolve_metric("ＰＡＩＤ＿ＡＭＯＵＮＴ", scope, catalog).id == "paid_amount"
    with pytest.raises(SemanticError) as error:
        resolve_metric("销售额", scope, catalog)
    assert error.value.code == "ambiguous_metric"
    assert {item["id"] for item in error.value.details["candidates"]} == {
        "paid_amount",
        "net_sales",
    }
    restricted = scope.model_copy(update={"metric_ids": frozenset({"paid_amount"})})
    with pytest.raises(SemanticError) as error:
        resolve_metric("销售额", restricted, catalog)
    assert error.value.details["candidates"] == [{"id": "paid_amount", "title": "支付商品金额"}]
    assert "net_sales" not in json.dumps(public_catalog(catalog, restricted), ensure_ascii=False)
    with pytest.raises(SemanticError) as error:
        load_catalog("../../private")
    assert error.value.code == "catalog_version_unavailable"


def test_published_digest_rejects_definition_drift(monkeypatch):
    load_catalog.cache_clear()
    original = catalog_module.PUBLISHED_SHA256[CURRENT_VERSION]
    try:
        monkeypatch.setitem(catalog_module.PUBLISHED_SHA256, CURRENT_VERSION, "0" * 64)
        with pytest.raises(RuntimeError, match="integrity"):
            load_catalog()
    finally:
        monkeypatch.setitem(catalog_module.PUBLISHED_SHA256, CURRENT_VERSION, original)
        load_catalog.cache_clear()


def test_alias_plan_is_pinned_and_has_explicit_utc_boundaries():
    scope = full_scope()
    catalog = load_catalog()
    canonical = plan_query(request_for(), scope, catalog)
    alias = plan_query(request_for(metrics=["净销售额"]), scope, catalog)
    assert canonical.plan_id == alias.plan_id
    output = public_plan(alias, scope, catalog)
    assert output["execution_status"] == "planned_not_executed"
    assert output["utc_period"]["start_inclusive"] == "2026-08-31T16:00:00+00:00"
    assert "sql" not in output
    assert scope.model_dump(mode="json")["metric_ids"] == sorted(scope.metric_ids)


@pytest.mark.parametrize(
    "changes,code",
    [
        ({"metrics": ["net_sales_growth"]}, "comparison_required"),
        (
            {
                "metrics": ["net_sales_contribution"],
                "comparison": {
                    "basis": "previous_period",
                    "period": {
                        "kind": "calendar_month",
                        "start": "2026-08-01",
                        "end": "2026-09-01",
                    },
                },
            },
            "grouping_required",
        ),
        ({"group_by": ["customer"]}, "dimension_not_available"),
        ({"metrics": ["net_sales", "净销售额"]}, "duplicate_metric"),
        ({"group_by": ["channel", "channel"]}, "duplicate_dimension"),
        (
            {"period": {"kind": "calendar_month", "start": "2026-09-02", "end": "2026-10-01"}},
            "invalid_calendar_month",
        ),
        (
            {"period": {"kind": "date_range", "start": "2026-10-01", "end": "2026-09-01"}},
            "invalid_period",
        ),
        (
            {
                "comparison": {
                    "basis": "previous_period",
                    "period": {
                        "kind": "calendar_month",
                        "start": "2026-07-01",
                        "end": "2026-08-01",
                    },
                }
            },
            "incomparable_periods",
        ),
        (
            {
                "period": {"kind": "month_to_date", "start": "2026-09-01", "end": "2026-09-15"},
                "comparison": {
                    "basis": "previous_period",
                    "period": {
                        "kind": "calendar_month",
                        "start": "2026-08-01",
                        "end": "2026-09-01",
                    },
                },
            },
            "incomparable_periods",
        ),
        (
            {
                "metrics": ["净销售额环比"],
                "comparison": {
                    "basis": "year_over_year",
                    "period": {
                        "kind": "calendar_month",
                        "start": "2025-09-01",
                        "end": "2025-10-01",
                    },
                },
            },
            "comparison_basis_mismatch",
        ),
    ],
)
def test_semantic_invalid_requests_require_correction(changes, code):
    with pytest.raises(SemanticError) as error:
        plan_query(request_for(**changes), full_scope(), load_catalog())
    assert error.value.code == code


def test_mtd_and_calendar_month_comparisons_use_different_alignment_rules():
    scope, catalog = full_scope(), load_catalog()
    comparison = {
        "basis": "previous_period",
        "period": {"kind": "calendar_month", "start": "2026-08-01", "end": "2026-09-01"},
    }
    assert plan_query(request_for(comparison=comparison), scope, catalog)
    mtd = {"kind": "month_to_date", "start": "2026-09-01", "end": "2026-09-15"}
    comparison["period"] = {"kind": "month_to_date", "start": "2026-08-01", "end": "2026-08-15"}
    assert plan_query(request_for(period=mtd, comparison=comparison), scope, catalog)


@pytest.mark.parametrize(
    "period",
    [
        {"kind": "calendar_month", "start": "9999-12-01", "end": "9999-12-31"},
        {"kind": "date_range", "start": "0001-01-01", "end": "0001-01-02"},
    ],
)
def test_calendar_or_utc_overflow_is_a_domain_error_not_a_server_failure(period):
    with pytest.raises(SemanticError) as error:
        plan_query(request_for(period=period), full_scope(), load_catalog())
    assert error.value.code == "invalid_period"


@pytest.mark.parametrize("value", ["2026-09-01T00:00:00Z", 1790000000, True])
def test_calendar_dates_cannot_silently_drop_a_timestamp(value):
    with pytest.raises(ValidationError):
        PeriodSpec(kind="calendar_month", start=value, end="2026-10-01")


def test_structured_filter_is_bound_and_trusted_org_is_not_client_controlled():
    scope, catalog = full_scope(), load_catalog()
    injection = "online') OR true --"
    with pytest.raises(SemanticError) as error:
        plan_query(
            request_for(filters=[{"dimension": "channel", "values": [injection]}]), scope, catalog
        )
    assert error.value.code == "invalid_filter_value"
    plan = plan_query(
        request_for(filters=[{"dimension": "channel", "values": ["线上商城"]}]), scope, catalog
    )
    query, parameters = compile_query(
        plan, scope, catalog, plan.request.period, grouped=False, max_groups=50
    )
    sql = str(query.compile(dialect=postgresql.dialect()))
    assert injection not in sql
    assert parameters["filter_0"] == ["online"]
    assert parameters["scope_org_id"] == "org_reference"


def test_changed_scope_or_mutated_plan_is_rejected_before_connecting():
    scope, catalog = full_scope(), load_catalog()
    plan = plan_query(request_for(), scope, catalog)
    other = scope.model_copy(update={"org_id": "org_background"})
    with pytest.raises(SemanticError) as error:
        execute_plan(object(), plan, other, catalog)
    assert error.value.code == "stale_or_tampered_plan"
    with pytest.raises(SemanticError):
        execute_plan(object(), plan.model_copy(update={"plan_id": "0" * 64}), scope, catalog)


@pytest.fixture
def semantic_client(tmp_path: Path):
    scope = full_scope().model_copy(
        update={
            "metric_ids": frozenset({"paid_amount", "net_sales"}),
            "dimension_ids": frozenset({"channel"}),
        }
    )
    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    path = secret_dir / "access.json"
    token = "unit-test-only-credential-not-a-real-service-key"
    path.write_text(
        json.dumps(
            {"principals": [{"token": token, "scope": scope.model_dump(mode="json")}]},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    app = create_app(Settings(data_dir=tmp_path, semantic_access_file=path, _env_file=None))
    with TestClient(app) as client:
        yield client, {"Authorization": "Bearer " + token}


def test_metadata_api_is_authenticated_cropped_and_rejects_forged_scope(semantic_client):
    client, headers = semantic_client
    assert client.get("/api/v1/semantic/catalog").status_code == 401
    assert (
        client.get(
            "/api/v1/semantic/catalog", headers={"Authorization": "Bearer invalid"}
        ).status_code
        == 401
    )
    response = client.get(
        "/api/v1/semantic/catalog?org_id=org_background",
        headers=headers | {"X-Org-Id": "org_background"},
    )
    assert response.status_code == 200
    data = response.json()
    assert data["scope"]["org_id"] == "org_reference"
    assert {metric["id"] for metric in data["metrics"]} == {"paid_amount", "net_sales"}
    assert [dimension["id"] for dimension in data["dimensions"]] == ["channel"]
    assert all(item["dimensions"] == ["channel"] for item in data["metrics"])
    assert "region_id" not in data["dataset"]["columns"]
    assert "relation_paths" not in data["dataset"]
    assert client.get("/api/v1/semantic/metrics/paid_aov", headers=headers).status_code == 404
    assert client.get("/api/v1/semantic/datasets/platform", headers=headers).status_code == 404
    ambiguous = client.get("/api/v1/semantic/metrics/销售额", headers=headers)
    assert ambiguous.status_code == 409
    body = request_for().model_dump(mode="json") | {
        "org_id": "org_background",
        "sql": "sensitive-marker",
    }
    refused = client.post("/api/v1/semantic/plans", headers=headers, json=body)
    assert refused.status_code == 422
    assert "sensitive-marker" not in refused.text and "org_background" not in refused.text


def test_planning_api_returns_no_execution_or_credentials(semantic_client):
    client, headers = semantic_client
    response = client.post(
        "/api/v1/semantic/plans", headers=headers, json=request_for().model_dump(mode="json")
    )
    assert response.status_code == 200
    assert response.json()["execution_status"] == "planned_not_executed"
    assert "unit-test-only-credential" not in response.text
    assert client.post("/api/v1/semantic/execute", headers=headers, json={}).status_code == 404
