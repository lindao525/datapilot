"""Application factory and startup lifecycle."""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from datapilot import __version__
from datapilot.api.analyses import router as analyses_router
from datapilot.api.auth import router as auth_router
from datapilot.api.charts import router as charts_router
from datapilot.api.events import router as events_router
from datapilot.api.health import router as health_router
from datapilot.api.model import router as model_router
from datapilot.api.observability import router as observability_router
from datapilot.api.queries import router as queries_router
from datapilot.api.recovery import router as recovery_router
from datapilot.api.reports import router as reports_router
from datapilot.api.semantic import router as semantic_router
from datapilot.api.tasks import router as tasks_router
from datapilot.api.tools import router as tools_router
from datapilot.api.workbench import PrivacyHeaders
from datapilot.api.workbench import router as workbench_router
from datapilot.config import Settings
from datapilot.governance.rate import AdmissionLimiter
from datapilot.identity.middleware import IdentityResponseGuard
from datapilot.identity.models import IdentityError
from datapilot.observability import close_recorders
from datapilot.observability.http import RequestObservation
from datapilot.observability.logging import register_routes
from datapilot.persistence.runtime import create_runtime_engine, record_lifecycle
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.storage import initialize_storage

logger = logging.getLogger("datapilot")


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings if settings is not None else Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.storage_paths = initialize_storage(resolved_settings.data_dir)
        load_catalog()
        try:
            app.state.semantic_access = (
                load_access(resolved_settings.semantic_access_file)
                if resolved_settings.auth_mode == "local_tokens"
                else ()
            )
        except Exception:
            raise RuntimeError("Local semantic access configuration invalid") from None
        app.state.db_engine = None
        if resolved_settings.database_enabled:
            app.state.db_engine = create_runtime_engine(resolved_settings)
            app.state.db_engine._datapilot_auth_mode = resolved_settings.auth_mode
            try:
                record_lifecycle(app.state.db_engine, "api_started")
            except Exception:
                app.state.db_engine.dispose()
                raise RuntimeError("Platform database startup check failed") from None
        logger.info("Application startup completed; storage initialized")
        app.state.governance_limiter = None
        try:
            if resolved_settings.governance_enabled:
                app.state.governance_limiter = AdmissionLimiter.from_settings(resolved_settings)
            yield
        finally:
            if app.state.governance_limiter is not None:
                try:
                    app.state.governance_limiter.close()
                except Exception:
                    logger.warning("Admission client unavailable during shutdown")
            if app.state.db_engine is not None:
                try:
                    record_lifecycle(app.state.db_engine, "api_stopped")
                except Exception:
                    logger.warning("Platform database unavailable during shutdown")
                finally:
                    close_recorders(app.state.db_engine)
                    app.state.db_engine.dispose()
            logger.info("Application shutdown completed")

    app = FastAPI(
        title="DataPilot",
        description=(
            "Data analysis agent platform. Readiness checks storage and the configured "
            "platform PostgreSQL connection. Model proposals are available when enabled; "
            "readiness does not call the model. Natural-language analysis and recoverable "
            "jobs require their model and recovery configuration. "
            "Queued tasks execute in independent workers. When admission governance is "
            "enabled, new analysis requests require its Redis service; task reads and "
            "cancellation remain available independently."
        ),
        version=__version__,
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    if resolved_settings.deployment_mode == "compose":
        from datapilot.deployment.quarantine import install_deployment_status

        install_deployment_status(app, resolved_settings)
    app.include_router(health_router)
    app.include_router(auth_router)
    app.include_router(semantic_router)
    app.include_router(tools_router)
    app.include_router(model_router)
    app.include_router(queries_router)
    app.include_router(analyses_router)
    app.include_router(recovery_router)
    app.include_router(tasks_router)
    app.include_router(events_router)
    app.include_router(charts_router)
    app.include_router(reports_router)
    app.include_router(workbench_router)
    app.include_router(observability_router)
    # FastAPI keeps include_router branches lazy. Read declared router templates,
    # rather than expecting every app.routes entry to already be an APIRoute.
    declared_routers = (
        health_router,
        auth_router,
        semantic_router,
        tools_router,
        model_router,
        queries_router,
        analyses_router,
        recovery_router,
        tasks_router,
        events_router,
        charts_router,
        reports_router,
        workbench_router,
        observability_router,
    )
    register_routes(
        [route.path for route in app.routes if hasattr(route, "path")]
        + [
            route.path
            for router in declared_routers
            for route in router.routes
            if hasattr(route, "path")
        ]
    )

    app.add_middleware(IdentityResponseGuard)
    app.add_middleware(PrivacyHeaders)
    app.add_middleware(RequestObservation)

    @app.exception_handler(IdentityError)
    async def identity_error(request: Request, exc: IdentityError):
        return JSONResponse(
            status_code=exc.status,
            content={"error": {"code": exc.code, "message": exc.message, "details": {}}},
            headers={"WWW-Authenticate": "Bearer"} if exc.status == 401 else None,
        )

    @app.exception_handler(SemanticError)
    async def semantic_error(request: Request, exc: SemanticError):
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else None
        retry = exc.details.get("retry_after_seconds")
        if exc.status == 429 and type(retry) is int and 1 <= retry <= 3600:
            headers = (headers or {}) | {"Retry-After": str(retry)}
        return JSONResponse(status_code=exc.status, content=exc.public(), headers=headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "invalid_request",
                    "message": "请求参数不符合接口契约",
                    "fields": [{"type": item["type"]} for item in exc.errors()],
                }
            },
        )

    return app
