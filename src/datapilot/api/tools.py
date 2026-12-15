"""Local development platform tool bridge; identity always comes from authentication."""

from typing import Annotated, Any
from uuid import UUID

import anyio
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from datapilot.governance.middleware import governed_scope
from datapilot.mcp_client.factory import create_gateway
from datapilot.mcp_client.journal import CallJournal
from datapilot.mcp_client.registry import ToolRegistry
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

router = APIRouter(prefix="/api/v1", tags=["tools"])
Scope = Annotated[TrustedScope, Depends(governed_scope)]


class Invocation(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    tool: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any]


@router.get("/tools")
def registry(scope: Scope):
    return ToolRegistry().public()


@router.post("/tool-calls")
async def invoke(body: Invocation, request: Request, scope: Scope):
    engine = request.app.state.db_engine
    if engine is None:
        raise SemanticError("platform_database_unavailable", "平台调用记录数据库未启用", status=503)
    try:
        gateway = create_gateway(request.app.state.settings, scope, engine)
    except Exception:
        raise SemanticError(
            "identity_not_available", "该身份的工具启动配置不可用", status=403
        ) from None
    async with gateway:
        result = await gateway.call(body.tool, body.arguments)
    status = {
        "success": 200,
        "state": 409,
        "validation": 422,
        "registry": 404,
        "identity": 403,
        "tool": 422,
        "protocol": 502,
        "transport": 502,
        "timeout": 504,
        "contract": 502,
        "journal": 503,
        "cancelled": 409,
    }[result.category]
    return JSONResponse(status_code=status, content=result.model_dump(mode="json"))


@router.get("/tool-calls/{client_call_id}")
async def history(client_call_id: UUID, request: Request, scope: Scope):
    if request.app.state.db_engine is None:
        raise SemanticError("platform_database_unavailable", "平台调用记录数据库未启用", status=503)
    try:
        events = await anyio.to_thread.run_sync(
            CallJournal(request.app.state.db_engine).read, client_call_id, scope
        )
    except Exception:
        raise SemanticError("journal_unavailable", "调用记录暂不可用", status=503) from None
    if not events:
        raise SemanticError("call_not_available", "调用记录不存在或不在当前范围", status=404)
    return {
        "client_call_id": str(client_call_id),
        "events": events,
        "status": "finished" if len(events) == 2 else "unfinished",
    }
