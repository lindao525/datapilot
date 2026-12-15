"""Build chart read models from scoped, immutable and verified analysis results."""

from uuid import UUID

import anyio
from fastapi import APIRouter, Request

from datapilot.api.queries import Scope
from datapilot.charts.build import build_charts
from datapilot.charts.models import ChartBundle
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.reader import TaskReader

router = APIRouter(prefix="/api/v1/tasks", tags=["charts"])


@router.get("/{query_id}/charts", responses={200: {"model": ChartBundle}})
async def charts(query_id: UUID, request: Request, scope: Scope):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    snapshot = await anyio.to_thread.run_sync(TaskReader(engine).snapshot, str(query_id), scope)
    job, result = snapshot["job"], snapshot["result"]
    if job["status"] != "completed" or result is None or result.get("status") != "completed":
        raise SemanticError(
            "chart_result_not_completed", "当前任务没有可视化的完成结果", status=409
        )
    if digest(result) != job["result_sha256"] or result.get("query_id") != str(query_id):
        raise SemanticError("chart_source_invalid", "结果完整性校验失败，未生成图表", status=409)
    return await anyio.to_thread.run_sync(build_charts, result, scope, job["result_sha256"])
