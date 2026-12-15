"""Recovery jobs are fenced server-side; HTTP never accepts checkpoint configs."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse

from datapilot.analysis.plans import TaskInput
from datapilot.api.queries import Scope
from datapilot.recovery.service import DurablePlanningService, durable_topology
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Contract

router = APIRouter(prefix="/api/v1/analysis-jobs", tags=["analysis-jobs"])


class ResumeInput(Contract):
    pass


def service(request):
    settings, engine = request.app.state.settings, request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    return DurablePlanningService(settings, engine)


def response(result):
    status = (
        409
        if result["status"] == "blocked"
        else 202
        if result["status"] in {"ready", "running", "suspended"}
        else 502
        if result["status"] == "failed"
        else 409
        if result["status"] == "cancelled"
        else 200
    )
    return JSONResponse(status_code=status, content=jsonable_encoder(result))


@router.post("")
async def create(
    body: TaskInput,
    request: Request,
    scope: Scope,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
):
    return response(await service(request).start(body, scope, idempotency_key))


@router.get("/workflow")
def workflow(scope: Scope):
    return durable_topology()


@router.get("/{query_id}")
async def status(query_id: UUID, request: Request, scope: Scope):
    return await service(request).status(str(query_id), scope)


@router.post("/{query_id}/resume")
async def resume(query_id: UUID, request: Request, scope: Scope, body: ResumeInput | None = None):
    return response(await service(request).resume(str(query_id), scope))
