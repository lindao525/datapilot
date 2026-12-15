"""Authenticated multi-step analysis; callers cannot supply plans or tool results."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from datapilot.analysis.dynamic import PlanningService, planning_topology
from datapilot.analysis.journal import QueryJournal
from datapilot.analysis.plans import TaskInput
from datapilot.api.queries import Scope
from datapilot.observability.request_context import bind_request_task
from datapilot.semantic.errors import SemanticError

router = APIRouter(prefix="/api/v1/analyses", tags=["analyses"])


@router.post("")
async def analyse(body: TaskInput, request: Request, scope: Scope):
    settings, engine = request.app.state.settings, request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    if not settings.model_enabled:
        raise SemanticError("model_not_enabled", "模型调用尚未启用", status=503)
    result = bind_request_task(request, await PlanningService(settings, engine).run(body, scope))
    return JSONResponse(
        status_code={"failed": 502, "cancelled": 409}.get(result["status"], 200), content=result
    )


@router.get("/workflow")
def workflow(scope: Scope):
    return planning_topology()


@router.get("/{query_id}")
async def history(query_id: UUID, request: Request, scope: Scope):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    record = await anyio.to_thread.run_sync(QueryJournal(engine).read, str(query_id), scope)
    if (
        record is None
        or not record["result"]
        or record["result"].get("kind") != "multi_step_analysis"
    ):
        raise SemanticError("query_not_available", "分析记录不存在或不在当前范围", status=404)
    return bind_request_task(request, record)
