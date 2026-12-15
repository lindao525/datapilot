"""Read-only task evidence and current-scope window metrics."""

from functools import partial
from typing import Annotated
from uuid import UUID

import anyio
from fastapi import APIRouter, Query, Request

from datapilot.api.queries import Scope
from datapilot.observability import drop_counts
from datapilot.observability.logging import log_drop_counts
from datapilot.observability.reader import AuditReader
from datapilot.semantic.errors import SemanticError

router = APIRouter(prefix="/api/v1", tags=["observability"])


def reader(request):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("audit_unavailable", "审计数据服务暂时不可用", status=503)
    return AuditReader(engine)


@router.get("/tasks/{query_id}/audit")
@router.get("/queries/{query_id}/audit")
async def audit(query_id: UUID, request: Request, scope: Scope):
    result = await anyio.to_thread.run_sync(reader(request).audit, str(query_id), scope)
    request.state.observability_query_id = str(query_id)
    return result


@router.get("/observability/metrics")
async def metrics(
    request: Request, scope: Scope, window_hours: Annotated[int, Query(ge=1, le=168)] = 24
):
    result = await anyio.to_thread.run_sync(
        partial(reader(request).metrics, scope, window_hours=window_hours)
    )
    return result | {
        "writer_health": {
            "scope": "current_api_process_only",
            "dropped": drop_counts(),
            "log_sink_dropped": log_drop_counts(),
        }
    }
