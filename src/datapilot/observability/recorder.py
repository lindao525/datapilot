"""Best-effort local spans with same-process monotonic elapsed time."""

import asyncio
import logging
import threading
from collections import Counter
from contextlib import asynccontextmanager, contextmanager
from datetime import UTC, datetime
from functools import partial
from time import monotonic
from uuid import uuid4

import anyio
from sqlalchemy.exc import DBAPIError, IntegrityError

from datapilot.observability.context import recorder_context, span_context
from datapilot.observability.models import (
    CODES,
    KINDS,
    MAX_SPANS,
    NAMES,
    STATUSES,
    checked_refs,
    trace_identifier,
    uuid_value,
)
from datapilot.semantic.catalog import digest
from datapilot.semantic.models import TrustedScope

_drops = Counter()
_drops_lock = threading.Lock()
_logger = logging.getLogger("datapilot.observability")


def _emit(event, **fields):
    try:
        _logger.info(event, extra={"event": event, **fields})
    except Exception:
        pass


def _db_failure_class(failure):
    """Classify only structured driver metadata; never inspect exception text."""
    if not isinstance(failure, DBAPIError):
        return "unknown"
    state = getattr(failure.orig, "sqlstate", None)
    if isinstance(state, str):
        # SQLSTATE identifies the condition, not its cause; do not infer timeouts
        # or inspect exception text to distinguish manual cancellation/NOWAIT.
        known = {
            "57014": "query_canceled",
            "55P03": "lock_not_available",
            "42501": "permission_denied",
        }
        if state in known:
            return known[state]
        if state.startswith("23"):
            return "constraint"
        if state.startswith("08") or state in {"57P01", "57P02", "57P03"}:
            return "connection_lost"
    if isinstance(failure, IntegrityError):
        return "constraint"
    return "connection_lost" if failure.connection_invalidated else "unknown"


def _drop(reason, *, recorder=None, handle=None, span_id=None, failure=None):
    with _drops_lock:
        _drops[reason] += 1
    phases = {
        "begin_failed": "begin",
        "begin_rejected": "begin",
        "span_limit": "begin",
        "recorder_unavailable": "begin",
        "invalid_link": "open",
        "invalid_outcome": "open",
        "finish_failed": "finish",
        "finish_rejected": "finish",
        "finish_abandoned": "finish",
    }
    fields = {"drop_phase": phases.get(reason), "drop_reason": reason}
    if handle is not None:
        recorder, span_id = handle.recorder, handle.span_id
    if recorder is not None:
        fields.update(
            query_id=str(recorder.query_id),
            trace_id=recorder.trace_id,
            request_id=recorder.request_id,
        )
    if handle is not None:
        fields.update(
            query_id=str(handle.query_id),
            trace_id=handle.trace_id,
            request_id=handle.values.get("request_id", recorder.request_id),
        )
    if span_id is not None:
        fields["span_id"] = str(span_id)
    if failure is not None:
        try:
            fields["db_failure_class"] = _db_failure_class(failure)
        except Exception:
            fields["db_failure_class"] = "unknown"
    _emit("telemetry_write_dropped", **fields)


def drop_counts():
    """Process-local counters; this is not a worker-wide or durable metric."""
    with _drops_lock:
        return dict(_drops)


class NoopHandle:
    span_id = None
    query_id = None
    trace_id = None

    def link(self, **refs):
        return self

    def outcome(self, status, code=None):
        return self


NOOP_HANDLE = NoopHandle()


class NoopRecorder:
    query_id = None
    trace_id = None
    request_id = None

    @contextmanager
    def span(self, kind, name, **refs):
        rt, st = recorder_context.set(self), span_context.set(NOOP_HANDLE)
        try:
            yield NOOP_HANDLE
        finally:
            span_context.reset(st)
            recorder_context.reset(rt)

    @asynccontextmanager
    async def aspan(self, kind, name, **refs):
        with self.span(kind, name, **refs) as handle:
            yield handle


NOOP_RECORDER = NoopRecorder()


class SpanHandle:
    def __init__(self, recorder, values):
        self.recorder, self.values = recorder, values
        self.span_id, self.query_id = values["span_id"], values["query_id"]
        self.trace_id = values["trace_id"]
        self.started = recorder.clock()
        self.refs = {}
        self.status, self.code = "success", None
        self.closed = False

    def link(self, **refs):
        # Links are buffered and included in the one permitted open -> closed update.
        try:
            checked = checked_refs(refs)
            if (
                self.closed
                or any(
                    key in self.values and self.values[key] != value
                    for key, value in checked.items()
                )
                or any(
                    key in self.refs and self.refs[key] != value for key, value in checked.items()
                )
            ):
                raise ValueError("immutable telemetry reference")
            self.refs.update(checked)
        except Exception:
            _drop("invalid_link", handle=self)
        return self

    def outcome(self, status, code=None):
        try:
            if status not in STATUSES or self.closed:
                raise ValueError("invalid telemetry status")
            self.status = status
            self.code = code if isinstance(code, str) and code in CODES else None
        except Exception:
            _drop("invalid_outcome", handle=self)
        return self

    def close(self, exc=None):
        if self.closed:
            return
        self.closed = True
        if exc is not None:
            cancelled = (
                isinstance(exc, asyncio.CancelledError) or type(exc).__name__ == "CancelledError"
            )
            self.status = "cancelled" if cancelled else "failed"
            self.code = "span_cancelled" if cancelled else "span_failed"
        try:
            values = {
                "status": self.status,
                "code": self.code,
                "ended_at": self.recorder.now(),
                "duration_ms": max(0.0, (self.recorder.clock() - self.started) * 1000),
                **self.refs,
            }
            if not self.recorder.store.finish(self.span_id, values):
                _drop("finish_rejected", handle=self)
            else:
                _emit(
                    "span_finished",
                    query_id=str(self.query_id),
                    trace_id=self.trace_id,
                    span_id=str(self.span_id),
                    request_id=self.recorder.request_id,
                    span_kind=self.values["kind"],
                    span_name=self.values["name"],
                    span_status=self.status,
                    duration_ms=values["duration_ms"],
                )
        except Exception as failure:
            _drop("finish_failed", handle=self, failure=failure)


class Recorder:
    def __init__(self, query_id, scope, store, *, clock=monotonic, now=None, **refs):
        if not isinstance(scope, TrustedScope):
            raise ValueError("trusted scope required")
        self.query_id = uuid_value(query_id)
        self.trace_id = trace_identifier(self.query_id)
        self.owner = {
            "principal_id": scope.principal_id,
            "org_id": scope.org_id,
            "scope_sha256": digest(scope),
        }
        self.store, self.refs = store, checked_refs(refs)
        self.request_id = str(self.refs["request_id"]) if "request_id" in self.refs else None
        self.clock = clock
        self.now = now or (lambda: datetime.now(UTC))
        self.count = 0
        self.lock = threading.Lock()

    def _begin(self, kind, name, refs, parent):
        values = None
        try:
            if kind not in KINDS or name not in NAMES:
                raise ValueError("unapproved telemetry vocabulary")
            checked = checked_refs(refs)
            if any(key in self.refs and self.refs[key] != value for key, value in checked.items()):
                raise ValueError("immutable recorder reference")
            with self.lock:
                if self.count >= MAX_SPANS:
                    _drop("span_limit", recorder=self)
                    return NOOP_HANDLE
                self.count += 1
            values = {
                "span_id": uuid4(),
                "query_id": self.query_id,
                "trace_id": self.trace_id,
                "kind": kind,
                "name": name,
                "started_at": self.now(),
                "status": "open",
                **self.owner,
                **self.refs,
                **checked,
            }
            if (
                isinstance(parent, SpanHandle)
                and not parent.closed
                and parent.query_id == self.query_id
                and parent.trace_id == self.trace_id
            ):
                values["parent_span_id"] = parent.span_id
            if not self.store.begin(values):
                _drop("begin_rejected", recorder=self, span_id=values["span_id"])
                return NOOP_HANDLE
            handle = SpanHandle(self, values)
            _emit(
                "span_started",
                query_id=str(self.query_id),
                trace_id=self.trace_id,
                span_id=str(handle.span_id),
                request_id=self.request_id,
                span_kind=kind,
                span_name=name,
                span_status="open",
            )
            return handle
        except Exception as failure:
            _drop(
                "begin_failed",
                recorder=self,
                span_id=values["span_id"] if values else None,
                failure=failure,
            )
            return NOOP_HANDLE

    @contextmanager
    def span(self, kind, name, **refs):
        handle = self._begin(kind, name, refs, span_context.get())
        rt, st = recorder_context.set(self), span_context.set(handle)
        exc = None
        try:
            yield handle
        except BaseException as failure:
            exc = failure
            raise
        finally:
            span_context.reset(st)
            recorder_context.reset(rt)
            if isinstance(handle, SpanHandle):
                handle.close(exc)

    @asynccontextmanager
    async def aspan(self, kind, name, **refs):
        # abandon_on_cancel leaves a begun span open rather than delaying cancellation.
        try:
            handle = await anyio.to_thread.run_sync(
                partial(self._begin, kind, name, refs, span_context.get()),
                abandon_on_cancel=True,
            )
        except Exception as failure:
            _drop("begin_failed", recorder=self, failure=failure)
            handle = NOOP_HANDLE
        rt, st = recorder_context.set(self), span_context.set(handle)
        exc = None
        try:
            yield handle
        except BaseException as failure:
            exc = failure
            raise
        finally:
            span_context.reset(st)
            recorder_context.reset(rt)
            if isinstance(handle, SpanHandle):
                try:
                    await anyio.to_thread.run_sync(
                        partial(handle.close, exc),
                        abandon_on_cancel=True,
                    )
                except BaseException:
                    # Never shield financial cleanup or mask the original cancellation.
                    _drop("finish_abandoned", handle=handle)
                    if exc is None:
                        raise


def get_recorder(engine, query_id, scope, *, store=None, **trusted_refs):
    from datapilot.observability.store import store_for

    try:
        if "request_id" not in trusted_refs:
            try:
                from datapilot.observability.request_context import current_request_id

                request_id = current_request_id()
                if request_id is not None:
                    trusted_refs["request_id"] = request_id
            except ImportError:
                pass
        store = store if store is not None else store_for(engine)
        if store is None:
            return NOOP_RECORDER
        return Recorder(query_id, scope, store, **trusted_refs)
    except Exception as failure:
        _drop("recorder_unavailable", failure=failure)
        return NOOP_RECORDER
