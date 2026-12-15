"""Scope-bound publication and verified-byte downloads; no filesystem paths in input."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Header, Path, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, Response

from datapilot.api.queries import Scope
from datapilot.api.recovery import ResumeInput
from datapilot.reports.service import ReportService
from datapilot.semantic.errors import SemanticError

router = APIRouter(prefix="/api/v1/tasks", tags=["reports"])
FileID = Annotated[str, Path(pattern=r"^(?:html|csv|evidence|charts|manifest|svg-[0-9a-f]{64})$")]


def service(request):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台数据库未启用", status=503)
    return ReportService(request.app.state.settings, engine)


@router.post("/{query_id}/reports")
async def generate(
    query_id: UUID,
    request: Request,
    scope: Scope,
    idempotency_key: Annotated[UUID, Header(alias="Idempotency-Key")],
    body: ResumeInput | None = None,
):
    result = await service(request).generate(str(query_id), scope, idempotency_key)
    return JSONResponse(
        status_code=202 if result["status"] == "building" else 200, content=jsonable_encoder(result)
    )


@router.get("/{query_id}/reports")
async def listing(query_id: UUID, request: Request, scope: Scope):
    return await service(request).list(str(query_id), scope)


@router.get("/{query_id}/reports/{report_id}")
async def status(query_id: UUID, report_id: UUID, request: Request, scope: Scope):
    return await service(request).read(str(query_id), str(report_id), scope)


@router.get("/{query_id}/reports/{report_id}/files/{file_id}")
async def download(
    query_id: UUID, report_id: UUID, file_id: FileID, request: Request, scope: Scope
):
    content, media_type, name, policy = await service(request).download(
        str(query_id), str(report_id), file_id, scope
    )
    return Response(
        content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="datapilot-{report_id}-{name}"',
            "Content-Security-Policy": "sandbox; frame-ancestors 'none'; " + policy,
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
        },
    )
