"""Recheck authorization before returning data after a long request."""

import anyio
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from datapilot.identity.models import IdentityError
from datapilot.identity.policy import action_for_request, require_action
from datapilot.identity.store import IdentityStore
from datapilot.semantic.catalog import digest


class IdentityResponseGuard(BaseHTTPMiddleware):
    async def dispatch(self, request, call_next):
        response = await call_next(request)
        previous = getattr(request.state, "auth_context", None)
        if previous is None or response.status_code >= 400:
            return response
        try:
            current = await anyio.to_thread.run_sync(
                IdentityStore(request.app.state.db_engine).authenticate, request.state.auth_token
            )
            if digest(current.scope) != digest(previous.scope) or current.role != previous.role:
                raise IdentityError(
                    "identity_changed", "授权已变化，请重新读取当前身份", status=401
                )
            require_action(current, action_for_request(request))
        except Exception as error:
            if isinstance(error, IdentityError):
                code, message, status = error.code, error.message, error.status
            else:
                code, message, status = "identity_unavailable", "身份服务暂时不可用", 503
            return JSONResponse(
                status_code=status,
                content={"error": {"code": code, "message": message, "details": {}}},
                headers={"Cache-Control": "no-store", "WWW-Authenticate": "Bearer"}
                if status == 401
                else {"Cache-Control": "no-store"},
            )
        return response
