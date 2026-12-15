"""Payload-free JSON logs and streaming-safe ASGI request lifetimes."""

import asyncio
import json
import logging
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import UUID, uuid4

import pytest

from datapilot.logging_config import build_log_config
from datapilot.observability import http
from datapilot.observability.http import RequestObservation
from datapilot.observability.logging import (
    SafeJSONFormatter,
    SafeRotatingFileHandler,
    SafeStreamHandler,
    log_drop_counts,
    register_routes,
    safe_route,
)
from datapilot.observability.request_context import (
    bind_request_task,
    current_request_id,
    request_id_context,
)

PRIVATE = "SELECT private_salary FROM secrets; Authorization: Bearer private-token"
DSN = "postgresql://private-user:private-password@private-host/private-db"


@pytest.fixture(autouse=True)
def restore_routes(monkeypatch):
    import datapilot.observability.logging as module

    monkeypatch.setattr(module, "_routes", module._routes)


def record(**extras):
    result = logging.LogRecord("datapilot.http", logging.INFO, __file__, 1, PRIVATE, (), None)
    for key, value in extras.items():
        setattr(result, key, value)
    return result


def test_formatter_never_reads_message_arguments_exception_or_unlisted_extras():
    class Unreadable:
        def __str__(self):
            raise AssertionError("formatter read private payload")

        def __repr__(self):
            raise AssertionError("formatter read private payload")

    entry = record(
        msg=Unreadable(),
        args=Unreadable(),
        exc_info=Unreadable(),
        stack_info=Unreadable(),
        sql=PRIVATE,
        authorization=PRIVATE,
        token=PRIVATE,
        dsn=DSN,
        arbitrary=Unreadable(),
    )
    entry.getMessage = Mock(side_effect=AssertionError("getMessage must never run"))
    output = SafeJSONFormatter().format(entry)
    result = json.loads(output)
    assert result["event"] == "message_omitted"
    assert not set(result) & {"args", "exc_info", "stack_info", "sql", "token", "dsn", "arbitrary"}
    assert PRIVATE not in output and DSN not in output
    entry.getMessage.assert_not_called()


def test_formatter_keeps_only_finite_vocabulary_uuid_and_registered_route():
    identifier = str(uuid4())
    register_routes(["/api/v1/tasks/{query_id}/audit"])
    entry = record(
        event="http_request_finished",
        request_id=identifier,
        query_id=UUID(identifier),
        trace_id=UUID(identifier).hex,
        span_kind="model",
        span_name="model_request",
        span_status="success",
        code="completed",
        duration_ms=12.345678,
        route="/api/v1/tasks/{query_id}/audit",
        method="GET",
        http_status=200,
        completion="body_sent",
        raw_url="https://private-host/" + PRIVATE,
    )
    result = json.loads(SafeJSONFormatter().format(entry))
    assert result["request_id"] == result["query_id"] == identifier
    assert result["trace_id"] == UUID(identifier).hex
    assert (result["span_kind"], result["span_name"], result["span_status"], result["code"]) == (
        "model",
        "model_request",
        "success",
        "completed",
    )
    assert result["duration_ms"] == 12.346
    assert result["route"] == "/api/v1/tasks/{query_id}/audit"
    assert "raw_url" not in result


@pytest.mark.parametrize("path", ["/api/v1/tasks/private-id", "/unknown/private", "/?token=secret"])
def test_raw_urls_query_strings_and_unknown_exception_paths_are_unmatched(path):
    register_routes(["/api/v1/tasks/{query_id}"])
    assert safe_route(path) == "/unmatched"
    result = json.loads(
        SafeJSONFormatter().format(record(event="http_request_finished", route=path))
    )
    assert result["route"] == "/unmatched"
    assert path not in json.dumps(result)


def test_newline_log_injection_stays_one_json_line_and_unknown_logger_is_suppressed():
    entry = record(
        msg='private\n{"event":"forged"}', name="private\nlogger", event="private\nevent"
    )
    output = SafeJSONFormatter().format(entry)
    assert len(output.splitlines()) == 1
    result = json.loads(output)
    assert result["logger"] == "runtime" and result["event"] == "message_omitted"
    assert "private" not in output and "forged" not in output


def test_known_startup_message_does_not_interpolate_private_args_or_exception():
    entry = record(
        msg="Started server process [%d]",
        args=(PRIVATE,),
        exc_info=(ValueError, ValueError(DSN), None),
    )
    result = json.loads(SafeJSONFormatter().format(entry))
    assert result["event"] == "server_started"
    assert PRIVATE not in json.dumps(result) and DSN not in json.dumps(result)


def test_unknown_span_vocabulary_identifiers_and_extras_are_omitted():
    entry = record(
        request_id="private\ninjected",
        query_id=[],
        trace_id="0" * 32,
        span_kind=PRIVATE,
        span_name=PRIVATE,
        span_status=PRIVATE,
        code=PRIVATE,
        question=PRIVATE,
        exception=ValueError(DSN),
    )
    result = json.loads(SafeJSONFormatter().format(entry))
    assert not set(result) & {
        "request_id",
        "query_id",
        "trace_id",
        "span_kind",
        "span_name",
        "span_status",
        "code",
        "question",
        "exception",
    }
    assert PRIVATE not in json.dumps(result) and DSN not in json.dumps(result)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1, True, PRIVATE])
def test_duration_rejects_nonfinite_negative_bool_or_private_values(value):
    result = json.loads(SafeJSONFormatter().format(record(duration_ms=value)))
    assert "duration_ms" not in result


@pytest.mark.parametrize("field", ["method", "completion"])
@pytest.mark.parametrize("value", [[], {}, PRIVATE])
def test_invalid_http_metadata_cannot_break_formatter_or_leak(field, value):
    result = json.loads(
        SafeJSONFormatter().format(record(event="http_request_finished", **{field: value}))
    )
    assert result[field] == ("OTHER" if field == "method" else "incomplete")
    assert PRIVATE not in json.dumps(result)


def test_log_configuration_uses_safe_formatter_and_bounded_d_disk_file(tmp_path):
    config = build_log_config(tmp_path / "logs", "INFO")
    assert config["formatters"]["default"]["()"].endswith("SafeJSONFormatter")
    assert config["handlers"]["file"]["filename"] == str(tmp_path / "logs" / "api.log")
    assert config["handlers"]["file"]["maxBytes"] == 5 * 1024 * 1024
    assert config["handlers"]["file"]["backupCount"] == 3


def scope():
    return {
        "type": "http",
        "method": "GET",
        "path": "/private/raw/path",
        "query_string": b"token=private-token",
        "headers": [(b"authorization", PRIVATE.encode())],
        "state": {},
    }


def test_asgi_streaming_preserves_each_chunk_without_inspecting_payload(monkeypatch):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)
    payload = object()
    sent, observed = [], []

    async def app(current, receive, send):
        observed.append(current_request_id())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for more in (True, True, False):
            message = {"type": "http.response.body", "body": payload, "more_body": more}
            observed.append(message)
            await send(message)
            assert sent[-1] is message
            captured.info.assert_not_called()

    async def send(message):
        sent.append(message)

    receive = Mock(side_effect=AssertionError("must not read request body or credentials"))
    current = scope()
    asyncio.run(RequestObservation(app)(current, receive, send))
    assert len(sent) == 4
    assert all(message["body"] is payload for message in sent[1:])
    assert UUID(observed[0]).version == 4
    assert current_request_id() is None
    assert captured.info.call_args.kwargs["extra"]["completion"] == "body_sent"
    assert captured.info.call_args.kwargs["extra"]["route"] == "/unmatched"
    assert "private" not in json.dumps(captured.info.call_args.kwargs["extra"])


@pytest.mark.parametrize("mode", ["incomplete", "disconnected", "exception", "cancelled"])
def test_asgi_unfinished_stream_and_failures_never_claim_last_body(monkeypatch, mode):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)
    error = asyncio.CancelledError() if mode == "cancelled" else RuntimeError(PRIVATE)
    sent = []

    async def receive():
        return {"type": "http.disconnect"}

    async def app(current, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"data: partial\n\n", "more_body": True})
        if mode == "disconnected":
            assert await receive() == {"type": "http.disconnect"}
        elif mode in {"exception", "cancelled"}:
            raise error

    async def send(message):
        sent.append(message)

    operation = RequestObservation(app)(scope(), receive, send)
    if mode in {"exception", "cancelled"}:
        with pytest.raises(type(error)) as raised:
            asyncio.run(operation)
        assert raised.value is error
    else:
        asyncio.run(operation)
    assert captured.info.call_args.kwargs["extra"]["completion"] == mode
    assert current_request_id() is None
    assert len(sent) == 2


def test_send_failure_does_not_record_unsent_last_body(monkeypatch):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)

    async def app(current, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"unpublished"})

    async def send(message):
        if message["type"] == "http.response.body":
            raise ConnectionError("private transport failure")

    with pytest.raises(ConnectionError):
        asyncio.run(RequestObservation(app)(scope(), Mock(), send))
    assert captured.info.call_args.kwargs["extra"]["completion"] == "exception"


def test_concurrent_requests_have_distinct_context_and_restore_parent(monkeypatch):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)

    async def run():
        parent = str(uuid4())
        token = request_id_context.set(parent)
        entered = asyncio.Event()
        identities = []

        async def app(current, receive, send):
            identifier = current_request_id()
            identities.append(identifier)
            if len(identities) == 2:
                entered.set()
            await entered.wait()
            assert current_request_id() == identifier
            await send({"type": "http.response.start", "status": 200})
            await asyncio.sleep(0)
            assert current_request_id() == identifier
            await send({"type": "http.response.body", "body": b"ok"})

        async def send(message):
            pass

        try:
            await asyncio.gather(
                RequestObservation(app)(scope(), Mock(), send),
                RequestObservation(app)(scope(), Mock(), send),
            )
            assert len(set(identities + [parent])) == 3
            assert current_request_id() == parent
        finally:
            request_id_context.reset(token)

    asyncio.run(run())
    assert current_request_id() is None


def test_logger_failure_and_invalid_binding_cannot_break_business(monkeypatch):
    monkeypatch.setattr(http, "logger", Mock(info=Mock(side_effect=OSError(PRIVATE))))
    sent = []

    async def app(current, receive, send):
        request = SimpleNamespace(state=SimpleNamespace())
        result = {"query_id": "invalid private id", "answer": PRIVATE}
        assert bind_request_task(request, result) is result
        assert not hasattr(request.state, "observability_query_id")
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "body": b"unchanged"})

    async def send(message):
        sent.append(message)

    asyncio.run(RequestObservation(app)(scope(), Mock(), send))
    assert sent[-1]["body"] == b"unchanged"
    assert current_request_id() is None


def test_observation_does_not_access_sensitive_scope_fields(monkeypatch):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)

    class SensitiveScope(dict):
        def __getitem__(self, key):
            assert key not in {"headers", "body", "path", "query_string"}
            return super().__getitem__(key)

        def get(self, key, default=None):
            assert key not in {"headers", "body", "path", "query_string"}
            return super().get(key, default)

    async def app(current, receive, send):
        await send({"type": "http.response.start", "status": 204})
        await send({"type": "http.response.body", "body": b""})

    async def send(message):
        pass

    asyncio.run(RequestObservation(app)(SensitiveScope(scope()), Mock(), send))
    assert captured.info.call_args.kwargs["extra"]["completion"] == "body_sent"


def test_non_http_scope_passes_through_without_http_observation(monkeypatch):
    captured = Mock()
    monkeypatch.setattr(http, "logger", captured)
    observed = []

    async def app(current, receive, send):
        observed.append((current, receive, send))

    current, receive, send = {"type": "lifespan"}, Mock(), Mock()
    asyncio.run(RequestObservation(app)(current, receive, send))
    assert observed == [(current, receive, send)]
    captured.info.assert_not_called()


def test_log_sink_stream_and_formatter_failure_never_dump_private_record(monkeypatch, capsys):
    class BrokenStream:
        def write(self, text):
            raise OSError(DSN)

        def flush(self):
            pass

    monkeypatch.setattr(logging, "raiseExceptions", True)
    before = log_drop_counts().get("stream_write_failed", 0)
    handler = SafeStreamHandler(BrokenStream())
    formatter = SafeJSONFormatter()
    handler.setFormatter(formatter)
    entry = record(
        msg=PRIVATE + " %s",
        args=(DSN,),
        exc_info=(ValueError, ValueError("private-raw-exception-password"), None),
    )
    try:
        handler.handle(entry)
        formatter.format = Mock(side_effect=ValueError("private-formatter-password"))
        handler.handle(entry)
    finally:
        handler.close()
    assert log_drop_counts().get("stream_write_failed", 0) == before + 2
    assert capsys.readouterr().err == ""


def test_log_sink_rotating_write_failure_never_dump_private_record(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(logging, "raiseExceptions", True)
    before = log_drop_counts().get("file_write_failed", 0)
    filename = tmp_path / "failed-api.log"
    handler = SafeRotatingFileHandler(filename, maxBytes=1024, backupCount=1, encoding="utf-8")
    handler.setFormatter(SafeJSONFormatter())
    entry = record(
        msg=PRIVATE + " %s",
        args=(DSN,),
        exc_info=(ValueError, ValueError("private-file-exception-password"), None),
    )
    try:
        with monkeypatch.context() as patch:
            patch.setattr(
                handler.stream, "write", Mock(side_effect=OSError("private-disk-password"))
            )
            handler.handle(entry)
    finally:
        handler.close()
    assert log_drop_counts().get("file_write_failed", 0) == before + 1
    assert filename.read_bytes() == b""
    assert capsys.readouterr().err == ""


def test_log_sink_components_use_distinct_files_and_reject_arbitrary_paths(tmp_path):
    log_dir = tmp_path / "logs"
    for component in ("api", "worker"):
        handlers = build_log_config(log_dir, "INFO", component=component)["handlers"]
        assert handlers["file"]["filename"] == str(log_dir / f"{component}.log")
        assert handlers["file"]["class"].endswith(".SafeRotatingFileHandler")
        assert handlers["console"]["class"].endswith(".SafeStreamHandler")
    for component in ("../private-password", "D:/private-file", "API", "", None):
        with pytest.raises(ValueError, match="unapproved logging component"):
            build_log_config(log_dir, "INFO", component=component)
