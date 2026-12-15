"""Authenticated natural-language single-turn query and scope-bound history."""

from typing import Annotated
from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from datapilot.analysis.graph import topology
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.models import QueryInput
from datapilot.analysis.service import AnalysisService
from datapilot.governance.middleware import governed_scope
from datapilot.observability.request_context import bind_request_task
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

router = APIRouter(prefix="/api/v1/queries", tags=["queries"])
Scope = Annotated[TrustedScope, Depends(governed_scope)]


@router.post("")
async def query(body: QueryInput, request: Request, scope: Scope):
    settings, engine = request.app.state.settings, request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    if not settings.model_enabled:
        raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
    if body.mode == "sql" and scope.metric_ids != frozenset(m.id for m in load_catalog().metrics):
        raise SemanticError("sql_access_not_granted", "当前身份应使用结构化指标模式", status=403)
    result = bind_request_task(request, await AnalysisService(settings, engine).run(body, scope))
    status = {"failed": 502, "cancelled": 409}.get(result["status"], 200)
    return JSONResponse(status_code=status, content=result)


@router.get("/workflow")
def workflow(scope: Scope):
    return topology() | {
        "engine": "langgraph",
        "checkpointed": False,
        "recursion_limits": {"parent": 16, "child": 12},
        "automatic_retry": False,
    }


@router.get("/{query_id}")
async def history(query_id: UUID, request: Request, scope: Scope):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    result = await anyio.to_thread.run_sync(QueryJournal(engine).read, str(query_id), scope)
    if result is None:
        raise SemanticError("query_not_available", "查询记录不存在或不在当前范围", status=404)
    return bind_request_task(request, result)
