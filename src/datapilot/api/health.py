"""Health endpoints for capabilities that actually exist at this stage."""

from typing import Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError

from datapilot import __version__
from datapilot.persistence.runtime import probe_database
from datapilot.storage import probe_directory

router = APIRouter(prefix="/health", tags=["health"])


class LivenessResponse(BaseModel):
    status: Literal["alive"] = "alive"
    service: Literal["datapilot"] = "datapilot"
    version: str = __version__


class ReadinessResponse(BaseModel):
    status: Literal["ready", "not_ready"]
    service: Literal["datapilot"] = "datapilot"
    checks: dict[str, Literal["ok", "unavailable"]]


@router.get("/live", response_model=LivenessResponse)
async def live() -> LivenessResponse:
    return LivenessResponse()


@router.get(
    "/ready",
    response_model=ReadinessResponse,
    responses={
        503: {"model": ReadinessResponse, "description": "Storage or platform database unavailable"}
    },
)
def ready(request: Request) -> ReadinessResponse | JSONResponse:
    # A sync endpoint keeps filesystem IO off the async event loop.
    checks = {}
    try:
        probe_directory(request.app.state.settings.data_dir)
        checks["storage"] = "ok"
    except OSError:
        checks["storage"] = "unavailable"
    engine = getattr(request.app.state, "db_engine", None)
    if engine is not None:
        try:
            probe_database(engine)
            checks["postgresql"] = "ok"
        except SQLAlchemyError:
            checks["postgresql"] = "unavailable"
    if "unavailable" in checks.values():
        body = ReadinessResponse(status="not_ready", checks=checks)
        return JSONResponse(status_code=503, content=body.model_dump())
    return ReadinessResponse(status="ready", checks=checks)
