"""Recovery isolation is independent of per-service execution feature switches."""

from fastapi.responses import JSONResponse

SESSION_AND_READ_TOOL_POSTS = frozenset(
    {
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/auth/organization",
        "/api/v1/tool-calls",
    }
)


class RestoreQuarantine:
    """Installed only on a restore instance; host application behavior is unchanged."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            method, path = scope["method"], scope["path"]
            if method not in {"GET", "HEAD", "OPTIONS"} and not (
                method == "POST" and path in SESSION_AND_READ_TOOL_POSTS
            ):
                response = JSONResponse(
                    status_code=503,
                    content={
                        "error": {
                            "code": "restore_quarantine",
                            "message": "恢复隔离验收中，禁止新任务、模型调用及业务状态变更。",
                        }
                    },
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


def install_deployment_status(app, settings):
    if settings.deployment_mode != "compose":
        return
    if settings.restore_quarantine:
        app.add_middleware(RestoreQuarantine)

    @app.get("/health/deployment", include_in_schema=False)
    def deployment_status():
        return {
            "deployment_mode": settings.deployment_mode,
            "restore_quarantine": settings.restore_quarantine,
            "model_enabled": settings.model_enabled,
            "queue_enabled": settings.queue_enabled,
            "governance_enabled": settings.governance_enabled,
            "query_cache_enabled": settings.query_cache_enabled,
        }
