"""Short lived authenticated SSE observations; disconnect never cancels a task."""

import json
import re
import threading
import time
from hmac import compare_digest
from typing import Annotated
from uuid import UUID

import anyio
from fastapi import APIRouter, Query, Request
from fastapi.responses import StreamingResponse
from fastapi.security import HTTPAuthorizationCredentials

from datapilot.api.queries import Scope
from datapilot.api.tasks import service
from datapilot.semantic.access import authenticate_request, load_access
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.reader import MAX_SEQUENCE, TaskReader

router = APIRouter(prefix="/api/v1/tasks", tags=["tasks"])
STREAM_SECONDS = 25
POLL_SECONDS = 0.5
HEARTBEAT_SECONDS = 5
_slot_lock = threading.Lock()
_streams = {}


def _fresh_access(settings, token, scope, request=None):
    try:
        if getattr(settings, "auth_mode", "local_tokens") == "database":
            if request is None:
                return False
            matched = authenticate_request(
                request, HTTPAuthorizationCredentials(scheme="Bearer", credentials=token)
            )
            return compare_digest(digest(matched), digest(scope))
        matched = None
        for record in load_access(settings.semantic_access_file):
            if compare_digest(
                token.encode("utf-8"), record.token.get_secret_value().encode("utf-8")
            ):
                matched = record.scope
        return matched is not None and compare_digest(digest(matched), digest(scope))
    except Exception:
        return False


def _reserve(scope):
    identity = (scope.principal_id, scope.org_id)
    with _slot_lock:
        if sum(_streams.values()) >= 16 or _streams.get(identity, 0) >= 8:
            raise SemanticError("task_stream_limit", "当前事件连接过多，请稍后重试", status=429)
        _streams[identity] = _streams.get(identity, 0) + 1
    released = False

    def release():
        nonlocal released
        with _slot_lock:
            if not released:
                released = True
                _streams[identity] -= 1
                if not _streams[identity]:
                    del _streams[identity]

    return release


class _StreamResponse(StreamingResponse):
    def __init__(self, content, release):
        super().__init__(
            content,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-store",
                "X-Accel-Buffering": "no",
            },
        )
        self.release = release

    async def __call__(self, scope, receive, send):
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.release()


def _cursor(value):
    if value is None:
        return 0
    if (
        not isinstance(value, str)
        or len(value) > 10
        or re.fullmatch(r"[0-9]+", value) is None
        or int(value) > MAX_SEQUENCE
    ):
        raise SemanticError("task_event_cursor_invalid", "需要有效的非负整数事件游标", status=422)
    return int(value)


def _frame(event, data, sequence=None):
    # JSON encodes embedded CR/LF, preventing data from introducing SSE fields.
    payload = json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    prefix = f"id: {sequence}\n" if sequence is not None else ""
    return f"{prefix}event: {event}\ndata: {payload}\n\n"


async def _stream(request, task_service, reader, scope, token, initial, snapshot, after):
    settings = request.app.state.settings
    started = heartbeat = time.monotonic()
    batch = initial
    try:
        if await request.is_disconnected():
            return
        if not await anyio.to_thread.run_sync(_fresh_access, settings, token, scope, request):
            yield _frame("access_revoked", {"error": {"code": "access_revoked"}})
            return
        yield _frame("snapshot", snapshot)
        while time.monotonic() - started < STREAM_SECONDS:
            if await request.is_disconnected():
                return
            if not await anyio.to_thread.run_sync(_fresh_access, settings, token, scope, request):
                yield _frame("access_revoked", {"error": {"code": "access_revoked"}})
                return
            if batch is None:
                batch = await anyio.to_thread.run_sync(
                    reader.events, snapshot["query_id"], scope, after
                )
            for event in batch["events"]:
                if not await anyio.to_thread.run_sync(
                    _fresh_access, settings, token, scope, request
                ):
                    yield _frame("access_revoked", {"error": {"code": "access_revoked"}})
                    return
                after = event["sequence"]
                yield _frame("progress", event, after)
            if batch["terminal"] and after >= batch["latest_sequence"]:
                current = await task_service.status(snapshot["query_id"], scope)
                if not await anyio.to_thread.run_sync(
                    _fresh_access, settings, token, scope, request
                ):
                    yield _frame("access_revoked", {"error": {"code": "access_revoked"}})
                    return
                yield _frame("done", current)
                return
            now = time.monotonic()
            if now - heartbeat >= HEARTBEAT_SECONDS:
                heartbeat = now
                yield ": heartbeat\n\n"
            # Drain the complete backlog before sleeping or declaring completion.
            if after >= batch["latest_sequence"]:
                await anyio.sleep(POLL_SECONDS)
            batch = None
    except SemanticError as exc:
        yield _frame("error", {"error": {"code": exc.code}})
    except Exception:
        yield _frame("error", {"error": {"code": "task_stream_unavailable"}})


@router.get("")
async def listing(
    request: Request,
    scope: Scope,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    before: UUID | None = None,
):
    return await service(request).list(scope, limit=limit, before=before)


@router.get("/{query_id}/events")
async def events(query_id: UUID, request: Request, scope: Scope, after: str | None = None):
    cursor = _cursor(request.headers.get("last-event-id", after))
    settings = request.app.state.settings
    token = request.headers.get("authorization", "").partition(" ")[2]
    if not await anyio.to_thread.run_sync(_fresh_access, settings, token, scope, request):
        raise SemanticError("unauthenticated", "需要有效的访问凭据", status=401)
    task_service = service(request)
    reader = TaskReader(request.app.state.db_engine)
    release = _reserve(scope)
    try:
        initial = await anyio.to_thread.run_sync(reader.events, str(query_id), scope, cursor)
        snapshot = await task_service.status(str(query_id), scope)
        return _StreamResponse(
            _stream(request, task_service, reader, scope, token, initial, snapshot, cursor), release
        )
    except BaseException:
        release()
        raise
