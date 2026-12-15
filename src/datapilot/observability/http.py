"""Observe HTTP lifetime without reading payloads or treating it as job completion."""

import asyncio
import logging
from time import monotonic
from uuid import UUID, uuid4

from datapilot.observability.logging import safe_route
from datapilot.observability.request_context import request_id_context

logger = logging.getLogger("datapilot.http")


def _trace(value):
    try:
        return UUID(str(value)).hex if isinstance(value, (str, UUID)) else None
    except ValueError:
        return None


class RequestObservation:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        identifier = str(uuid4())
        token = request_id_context.set(identifier)
        scope.setdefault("state", {})["request_id"] = identifier
        started, status, completion = monotonic(), None, "incomplete"

        async def observed_receive():
            nonlocal completion
            message = await receive()
            if message["type"] == "http.disconnect" and completion != "body_sent":
                completion = "disconnected"
            return message

        async def observed_send(message):
            nonlocal status, completion
            if message["type"] == "http.response.start":
                status = message["status"]
                headers = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() not in {b"x-request-id", b"x-task-trace-id"}
                ]
                headers.append((b"x-request-id", identifier.encode("ascii")))
                query_id = scope["state"].get("observability_query_id")
                trace = _trace(query_id)
                if trace is not None:
                    headers.append((b"x-task-trace-id", trace.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)
            if message["type"] == "http.response.body" and not message.get("more_body", False):
                completion = "body_sent"

        try:
            await self.app(scope, observed_receive, observed_send)
        except asyncio.CancelledError:
            completion = "cancelled"
            raise
        except BaseException:
            completion = "exception"
            raise
        finally:
            try:
                query_id = scope["state"].get("observability_query_id")
                logger.info(
                    "http_request_finished",
                    extra={
                        "event": "http_request_finished",
                        "request_id": identifier,
                        "query_id": query_id,
                        "trace_id": _trace(query_id),
                        "route": safe_route(getattr(scope.get("route"), "path", None)),
                        "method": scope.get("method"),
                        "http_status": status,
                        "duration_ms": (monotonic() - started) * 1000,
                        "completion": completion,
                    },
                )
            except Exception:
                pass
            finally:
                request_id_context.reset(token)
