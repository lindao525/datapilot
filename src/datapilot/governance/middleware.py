"""FastAPI admission dependency: authentication precedes any Redis operation."""

from typing import Annotated

import anyio
from fastapi import Depends, Request

from datapilot.governance.rate import AdmissionLimiter
from datapilot.semantic.access import trusted_scope
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

_CREATE = frozenset(
    {
        "/api/v1/model/proposals",
        "/api/v1/queries",
        "/api/v1/analyses",
        "/api/v1/analysis-jobs",
        "/api/v1/tasks",
        "/api/v1/tool-calls",
    }
)


def is_new_analysis(method, path):
    if method != "POST":
        return False
    path = path.rstrip("/")
    if path in _CREATE:
        return True
    parts = path.split("/")
    return (
        len(parts) == 6
        and parts[:3] == ["", "api", "v1"]
        and parts[3] in {"tasks", "analysis-jobs"}
        and bool(parts[4])
        and (parts[5] == "resume" or parts[3] == "tasks" and parts[5] == "clarifications")
    )


async def governed_scope(
    request: Request,
    scope: Annotated[TrustedScope, Depends(trusted_scope)],
):
    settings = request.app.state.settings
    if not getattr(settings, "governance_enabled", False) or not is_new_analysis(
        request.method,
        request.url.path,
    ):
        return scope
    limiter = getattr(request.app.state, "governance_limiter", None)
    temporary = limiter is None
    try:
        if temporary:
            limiter = AdmissionLimiter.from_settings(settings)
        await anyio.to_thread.run_sync(limiter.check, scope)
    except Exception as exc:
        if isinstance(exc, SemanticError) and exc.code in {
            "analysis_rate_limited",
            "governance_unavailable",
        }:
            raise
        raise SemanticError(
            "governance_unavailable",
            "请求准入服务暂时不可用，尚未接受新的分析操作",
            status=503,
        ) from None
    finally:
        if temporary and limiter is not None:
            try:
                limiter.close()
            except Exception:
                pass  # A failed client close cannot replace the admission decision.
    return scope
