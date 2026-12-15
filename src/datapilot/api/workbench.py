"""Serve the bundled workbench without external scripts, fonts or credentials."""

from pathlib import Path

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, RedirectResponse
from starlette.datastructures import MutableHeaders

router = APIRouter(include_in_schema=False)
ROOT = Path(__file__).resolve().parents[1] / "web"
ASSETS = {
    "styles.css": "text/css",
    "app.js": "text/javascript",
    "identity.js": "text/javascript",
    "event-stream.js": "text/javascript",
    "render.js": "text/javascript",
    "submission.js": "text/javascript",
    "charts.js": "text/javascript",
    "charts.css": "text/css",
    "reports.js": "text/javascript",
    "reports.css": "text/css",
    "audit.js": "text/javascript",
    "audit.css": "text/css",
}


class PrivacyHeaders:
    """Pure ASGI wrapper preserves streaming disconnect and cancellation semantics."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        async def secured(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                path = scope.get("path", "")
                if path.startswith(("/api/", "/workbench")):
                    headers["Cache-Control"] = "no-store"
                if path.startswith("/workbench"):
                    headers["Content-Security-Policy"] = (
                        "default-src 'none'; script-src 'self'; style-src 'self'; "
                        "connect-src 'self'; img-src 'self' data:; font-src 'self'; "
                        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
                        "form-action 'none'"
                    )
            await send(message)

        await self.app(scope, receive, secured)


@router.get("/")
def home():
    return RedirectResponse("/workbench", status_code=307)


@router.get("/workbench")
def workbench():
    return FileResponse(ROOT / "index.html", media_type="text/html")


@router.get("/workbench/assets/{name}")
def asset(name: str):
    if name not in ASSETS:
        raise HTTPException(status_code=404, detail="Not found")
    return FileResponse(ROOT / name, media_type=ASSETS[name])
