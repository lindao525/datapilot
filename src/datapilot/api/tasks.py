"""Asynchronous analysis tasks. No Redis or graph work occurs inside requests."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import Field, field_validator

from datapilot.analysis.plans import TaskInput
from datapilot.api.queries import Scope
from datapilot.api.recovery import ResumeInput, response
from datapilot.observability.request_context import bind_request_task
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import Contract
from datapilot.tasks.service import TaskService

router = APIRouter(prefix="/api/v1/tasks", tags=["tasks"])


class ClarificationInput(Contract):
    answer: str = Field(min_length=1, max_length=1000)

    @field_validator("answer")
    @classmethod
    def bounded_answer(cls, value):
        if not value.strip() or len(value.encode("utf-8")) > 1000:
            raise ValueError("answer must be nonempty and at most 1000 UTF-8 bytes")
        return value


def service(request):
    settings, engine = request.app.state.settings, request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    return TaskService(settings, engine)


@router.post("")
async def create(
    body: TaskInput,
    request: Request,
    scope: Scope,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
):
    return response(
        bind_request_task(request, await service(request).start(body, scope, idempotency_key))
    )


@router.get("/{query_id}")
async def status(query_id: UUID, request: Request, scope: Scope):
    return bind_request_task(request, await service(request).status(str(query_id), scope))


@router.post("/{query_id}/resume")
async def resume(query_id: UUID, request: Request, scope: Scope, body: ResumeInput | None = None):
    return response(bind_request_task(request, await service(request).resume(str(query_id), scope)))


@router.post("/{query_id}/cancel")
async def cancel(query_id: UUID, request: Request, scope: Scope, body: ResumeInput | None = None):
    result = bind_request_task(request, await service(request).cancel(str(query_id), scope))
    return JSONResponse(
        status_code=202 if result["cancellation"]["state"] == "requested" else 200,
        content=jsonable_encoder(result),
    )


@router.post("/{query_id}/clarifications")
async def clarify(
    query_id: UUID,
    body: ClarificationInput,
    request: Request,
    scope: Scope,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
):
    return response(
        bind_request_task(
            request,
            await service(request).clarify(str(query_id), scope, body.answer, idempotency_key),
        )
    )
