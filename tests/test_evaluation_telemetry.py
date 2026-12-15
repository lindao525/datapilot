"""Offline evidence for payload-free, best-effort telemetry drop diagnostics."""

import asyncio
import json
import logging
from copy import deepcopy
from uuid import UUID, uuid4

import pytest
from sqlalchemy.exc import DBAPIError, IntegrityError

from datapilot.observability import current_recorder, current_span, drop_counts
from datapilot.observability.logging import SafeJSONFormatter
from datapilot.observability.recorder import NOOP_HANDLE, NOOP_RECORDER, Recorder, _drop

PRIVATE = "SELECT private_salary; Authorization: Bearer token postgresql://user:password@host/db"


class DriverFailure(Exception):
    def __init__(self, state):
        super().__init__(PRIVATE)
        self.sqlstate = state

    def __str__(self):
        raise AssertionError("exception payload must never be read")

    def __repr__(self):
        raise AssertionError("exception payload must never be read")


class MemoryStore:
    def __init__(self, *, failure=None, phase="finish", reject=False):
        self.rows = {}
        self.failure, self.phase, self.reject = failure, phase, reject
        self.finish_calls = 0

    def begin(self, values):
        if self.phase == "begin":
            if self.failure is not None:
                raise self.failure
            if self.reject:
                return False
        self.rows[values["span_id"]] = deepcopy(values)
        return True

    def finish(self, span_id, values):
        self.finish_calls += 1
        if self.failure is not None:
            raise self.failure
        if self.reject:
            return False
        self.rows[span_id].update(values)
        return True


def dropped(caplog):
    records = [r for r in caplog.records if getattr(r, "event", None) == "telemetry_write_dropped"]
    assert len(records) == 1
    output = SafeJSONFormatter().format(records[0])
    assert PRIVATE not in output
    return json.loads(output)


@pytest.mark.parametrize(
    ("state", "error_type", "invalidated", "expected"),
    [
        ("57014", DBAPIError, False, "query_canceled"),
        ("55P03", DBAPIError, False, "lock_not_available"),
        ("42501", DBAPIError, False, "permission_denied"),
        ("23505", DBAPIError, False, "constraint"),
        (None, IntegrityError, False, "constraint"),
        ("08006", DBAPIError, False, "connection_lost"),
        ("57P01", DBAPIError, False, "connection_lost"),
        (None, DBAPIError, True, "connection_lost"),
        ("XX000", DBAPIError, False, "unknown"),
        (PRIVATE, DBAPIError, False, "unknown"),
    ],
)
def test_failed_close_keeps_open_and_ids_after_context_restore(
    gateway_scope, caplog, state, error_type, invalidated, expected
):
    failure = error_type(
        PRIVATE,
        {"authorization": PRIVATE},
        DriverFailure(state),
        connection_invalidated=invalidated,
    )
    store = MemoryStore(failure=failure)
    request_id = uuid4()
    recorder = Recorder(uuid4(), gateway_scope, store, request_id=request_id)
    before = drop_counts().get("finish_failed", 0)
    with caplog.at_level(logging.INFO, logger="datapilot.observability"):
        with recorder.span("report", "report_publish") as handle:
            result = "business result"
    assert result == "business result"
    assert current_recorder() is NOOP_RECORDER and current_span() is NOOP_HANDLE
    assert store.rows[handle.span_id]["status"] == "open"
    assert "ended_at" not in store.rows[handle.span_id]
    assert "duration_ms" not in store.rows[handle.span_id]
    assert store.finish_calls == 1
    assert drop_counts()["finish_failed"] == before + 1
    entry = dropped(caplog)
    assert entry["drop_reason"] == "finish_failed"
    assert entry["drop_phase"] == "finish"
    assert entry["db_failure_class"] == expected
    assert entry["query_id"] == str(recorder.query_id)
    assert entry["span_id"] == str(handle.span_id)
    assert entry["trace_id"] == recorder.trace_id
    assert entry["request_id"] == str(request_id)
    assert all(UUID(entry[key]) for key in ("query_id", "span_id", "request_id"))
    assert not set(entry) & {"sql", "params", "exception", "args", "authorization", "dsn"}


@pytest.mark.parametrize("phase", ["begin", "finish"])
@pytest.mark.parametrize("reject", [False, True])
def test_begin_and_finish_drops_are_finite_and_correlated(gateway_scope, caplog, phase, reject):
    failure = None if reject else DriverFailure(None)
    store = MemoryStore(failure=failure, phase=phase, reject=reject)
    recorder = Recorder(uuid4(), gateway_scope, store)
    with caplog.at_level(logging.INFO, logger="datapilot.observability"):
        with recorder.span("node", "execute"):
            pass
    entry = dropped(caplog)
    assert entry["drop_phase"] == phase
    assert entry["drop_reason"] == f"{phase}_{'rejected' if reject else 'failed'}"
    assert entry["query_id"] == str(recorder.query_id)
    assert entry["trace_id"] == recorder.trace_id
    assert UUID(entry["span_id"])
    assert entry.get("db_failure_class") == (None if reject else "unknown")
    assert store.finish_calls == (0 if phase == "begin" else 1)


def test_failed_close_uses_handle_request_id_after_outer_context_is_restored(gateway_scope, caplog):
    outer = Recorder(uuid4(), gateway_scope, MemoryStore(), request_id=uuid4())
    inner = Recorder(uuid4(), gateway_scope, MemoryStore(reject=True))
    request_id = uuid4()
    with caplog.at_level(logging.INFO, logger="datapilot.observability"):
        with outer.span("attempt", "analysis_attempt") as parent:
            with inner.span("report", "report_publish", request_id=request_id) as handle:
                pass
            assert current_span() is parent and current_recorder() is outer
    entry = dropped(caplog)
    assert entry["span_id"] == str(handle.span_id)
    assert entry["query_id"] == str(inner.query_id)
    assert entry["trace_id"] == inner.trace_id
    assert entry["request_id"] == str(request_id)


@pytest.mark.parametrize("asynchronous", [False, True])
@pytest.mark.parametrize("cancelled", [False, True])
def test_diagnostic_failure_never_masks_business_error_or_cancellation(
    gateway_scope, caplog, asynchronous, cancelled
):
    class UnreadableMetadata(DriverFailure):
        @property
        def sqlstate(self):
            raise RuntimeError(PRIVATE)

        @sqlstate.setter
        def sqlstate(self, value):
            pass

    failure = DBAPIError(PRIVATE, {"token": PRIVATE}, UnreadableMetadata(None))
    store = MemoryStore(failure=failure)
    recorder = Recorder(uuid4(), gateway_scope, store)
    business_error = asyncio.CancelledError() if cancelled else RuntimeError("business error")

    async def run():
        async with recorder.aspan("node", "execute"):
            raise business_error

    with caplog.at_level(logging.INFO, logger="datapilot.observability"):
        with pytest.raises(type(business_error)) as caught:
            if asynchronous:
                asyncio.run(run())
            else:
                with recorder.span("node", "execute"):
                    raise business_error
    assert caught.value is business_error
    assert dropped(caplog)["db_failure_class"] == "unknown"
    assert store.finish_calls == 1
    assert next(iter(store.rows.values()))["status"] == "open"


@pytest.mark.parametrize(
    ("reason", "phase"),
    [
        ("begin_failed", "begin"),
        ("begin_rejected", "begin"),
        ("span_limit", "begin"),
        ("recorder_unavailable", "begin"),
        ("invalid_link", "open"),
        ("invalid_outcome", "open"),
        ("finish_failed", "finish"),
        ("finish_rejected", "finish"),
        ("finish_abandoned", "finish"),
    ],
)
def test_all_existing_counter_reasons_have_canonical_drop_phase(caplog, reason, phase):
    before = drop_counts().get(reason, 0)
    with caplog.at_level(logging.INFO, logger="datapilot.observability"):
        _drop(reason)
    assert drop_counts()[reason] == before + 1
    entry = dropped(caplog)
    assert entry["drop_reason"] == reason and entry["drop_phase"] == phase
    assert "db_failure_class" not in entry


@pytest.mark.parametrize("value", [PRIVATE, [], {}, None])
def test_formatter_drops_unknown_diagnostics_and_never_reads_payload(value):
    record = logging.LogRecord(
        "datapilot.observability", logging.INFO, __file__, 1, PRIVATE, (DriverFailure(None),), None
    )
    record.event = "telemetry_write_dropped"
    record.drop_phase = value
    record.drop_reason = value
    record.db_failure_class = value
    record.sql = PRIVATE
    record.headers = {"Authorization": PRIVATE}
    record.credentials = PRIVATE
    record.unknown_extra = DriverFailure(None)
    record.exc_info = (DriverFailure, DriverFailure(None), None)
    output = SafeJSONFormatter().format(record)
    entry = json.loads(output)
    assert PRIVATE not in output
    assert not set(entry) & {
        "drop_phase",
        "drop_reason",
        "db_failure_class",
        "sql",
        "headers",
        "credentials",
        "unknown_extra",
        "exc_info",
        "args",
    }
