"""Authorized metadata and planning only; no arbitrary SQL or execution endpoint."""

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from datapilot.semantic.access import trusted_scope
from datapilot.semantic.catalog import (
    CURRENT_VERSION,
    load_catalog,
    public_catalog,
    public_metric,
    resolve_metric,
)
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query, public_plan

router = APIRouter(prefix="/api/v1/semantic", tags=["semantic"])
Scope = Annotated[TrustedScope, Depends(trusted_scope)]
Version = Annotated[str, Query(min_length=1, max_length=64)]


@router.get("/catalog")
def catalog(scope: Scope, version: Version = CURRENT_VERSION):
    return public_catalog(load_catalog(version), scope)


@router.get("/metrics/{term}")
def metric(term: str, scope: Scope, version: Version = CURRENT_VERSION):
    if len(term) > 64:
        raise SemanticError("metric_not_available", "指标不存在或不在当前授权范围", status=404)
    definition = load_catalog(version)
    return {
        "version": definition.version,
        "metric": public_metric(resolve_metric(term, scope, definition), scope),
    }


@router.get("/datasets/{dataset_id}")
def dataset(dataset_id: str, scope: Scope, version: Version = CURRENT_VERSION):
    definition = load_catalog(version)
    if dataset_id != definition.dataset.id:
        raise SemanticError("dataset_not_available", "数据集不存在或不在当前授权范围", status=404)
    return {"version": definition.version, "dataset": public_catalog(definition, scope)["dataset"]}


@router.post("/plans")
def plan(request: QueryRequest, scope: Scope):
    definition = load_catalog(request.catalog_version)
    result = plan_query(request, scope, definition)
    return public_plan(result, scope, definition)
