"""Finite JSON logs. Free-form messages, arguments and exception text are omitted."""

import json
import logging
import math
import os
import re
import threading
from collections import Counter
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from uuid import UUID

from datapilot.observability.context import current_recorder, current_span
from datapilot.observability.models import CODES, KINDS, NAMES, STATUSES
from datapilot.observability.request_context import current_request_id

EVENTS = frozenset(
    {"http_request_finished", "span_started", "span_finished", "telemetry_write_dropped"}
)
SAFE_MESSAGES = {
    "Application startup completed; storage initialized": "application_started",
    "Application shutdown completed": "application_stopped",
    "Platform database unavailable during shutdown": "shutdown_database_unavailable",
    "Started server process [%d]": "server_started",
    "Finished server process [%d]": "server_stopped",
    "Waiting for application startup.": "startup_waiting",
    "Application startup complete.": "startup_complete",
    "Waiting for application shutdown.": "shutdown_waiting",
    "Application shutdown complete.": "shutdown_complete",
    "Shutting down": "shutdown_started",
}
_routes = frozenset({"/unmatched"})
_sink_drops = Counter()
_sink_lock = threading.Lock()


def log_drop_counts():
    with _sink_lock:
        return dict(_sink_drops)


class SafeStreamHandler(logging.StreamHandler):
    def handleError(self, record):
        # The standard handler error path prints raw record.msg/args to stderr.
        # A failed sink must not bypass the finite formatter's privacy boundary.
        with _sink_lock:
            _sink_drops["stream_write_failed"] += 1


class SafeRotatingFileHandler(RotatingFileHandler):
    def handleError(self, record):
        with _sink_lock:
            _sink_drops["file_write_failed"] += 1


def register_routes(paths):
    global _routes
    _routes = frozenset(
        {"/unmatched"}
        | {p for p in paths if isinstance(p, str) and len(p) <= 180 and p.startswith("/")}
    )


def safe_route(path):
    return path if isinstance(path, str) and path in _routes else "/unmatched"


def _uuid(value):
    try:
        return str(UUID(str(value))) if isinstance(value, (str, UUID)) else None
    except ValueError:
        return None


class SafeJSONFormatter(logging.Formatter):
    def format(self, record):
        recorder, span = current_recorder(), current_span()
        supplied = getattr(record, "event", None)
        event = (
            supplied
            if isinstance(supplied, str) and supplied in EVENTS
            else SAFE_MESSAGES.get(record.msg, "message_omitted")
            if isinstance(record.msg, str)
            else "message_omitted"
        )
        result = {
            "timestamp": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname
            if record.levelname in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
            else "INFO",
            "logger": record.name
            if record.name
            in {
                "datapilot",
                "datapilot.telemetry",
                "datapilot.observability",
                "datapilot.http",
                "uvicorn",
                "uvicorn.error",
                "uvicorn.access",
            }
            else "runtime",
            "event": event,
            "process_id": os.getpid(),
        }
        defaults = {
            "request_id": current_request_id(),
            "query_id": getattr(recorder, "query_id", None),
            "span_id": getattr(span, "span_id", None),
        }
        for key in (
            "request_id",
            "query_id",
            "span_id",
            "model_call_id",
            "client_call_id",
            "server_call_id",
            "attempt_id",
            "dispatch_id",
            "report_id",
        ):
            value = _uuid(getattr(record, key, defaults.get(key)))
            if value is not None:
                result[key] = value
        trace = getattr(record, "trace_id", getattr(recorder, "trace_id", None))
        if isinstance(trace, str) and re.fullmatch(r"[0-9a-f]{32}", trace) and trace != "0" * 32:
            result["trace_id"] = trace
        for key, choices in (
            ("span_kind", KINDS),
            ("span_name", NAMES),
            ("span_status", STATUSES | {"open"}),
            ("code", CODES),
            ("drop_phase", {"begin", "finish", "open", "close"}),
            (
                "drop_reason",
                {
                    "begin_failed",
                    "begin_rejected",
                    "span_limit",
                    "recorder_unavailable",
                    "invalid_link",
                    "invalid_outcome",
                    "finish_failed",
                    "finish_rejected",
                    "finish_abandoned",
                },
            ),
            (
                "db_failure_class",
                {
                    "query_canceled",
                    "lock_not_available",
                    "permission_denied",
                    "constraint",
                    "connection_lost",
                    "unknown",
                },
            ),
        ):
            value = getattr(record, key, None)
            if isinstance(value, str) and value in choices:
                result[key] = value
        elapsed = getattr(record, "duration_ms", None)
        if type(elapsed) in (int, float) and math.isfinite(elapsed) and 0 <= elapsed <= 10**12:
            result["duration_ms"] = round(elapsed, 3)
        if event == "http_request_finished":
            result["route"] = safe_route(getattr(record, "route", None))
            method = getattr(record, "method", None)
            result["method"] = (
                method
                if isinstance(method, str)
                and method in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
                else "OTHER"
            )
            status = getattr(record, "http_status", None)
            result["http_status"] = status if type(status) is int and 100 <= status <= 599 else None
            completion = getattr(record, "completion", None)
            result["completion"] = (
                completion
                if isinstance(completion, str)
                and completion
                in {"body_sent", "disconnected", "cancelled", "exception", "incomplete"}
                else "incomplete"
            )
        # getMessage(), args, exc_info, stack_info and all unlisted extras are unused.
        return json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
