"""Task read/SSE boundaries, without a database, Redis, MCP or model calls."""

import asyncio
import json
from contextlib import contextmanager
from datetime import UTC, date, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID, uuid4

import pytest
from sqlalchemy.dialects import postgresql
from test_analysis_api import (
    FULL_TOKEN,
    QUERY_ID,
    analysis_api,  # noqa: F401
    enable_generation,
)

from datapilot.api import events
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.reader import TaskReader

BASE = "/api/v1/tasks"
PRIVATE = "private-database-error-never-public"


def batch(sequences=(1, 2), *, terminal=True, latest=None):
    return {
        "events": [
            {"sequence": n, "stage": "started", "code": "ok", "created_at": "now", "links": {}}
            for n in sequences
        ],
        "latest_sequence": max(sequences, default=0) if latest is None else latest,
        "terminal": terminal,
        "status": "completed" if terminal else "running",
        "result_status": "completed" if terminal else "running",
    }


@pytest.fixture
def event_api(analysis_api, monkeypatch):  # noqa: F811
    api = analysis_api
    enable_generation(api)
    # Including twice is harmless for this fake-service boundary fixture; do not
    # depend on FastAPI's internal included-router representation.
    api["app"].include_router(events.router)
    reader = Mock()
    reader.events.return_value = batch()
    factory = Mock(return_value=reader)
    monkeypatch.setattr(events, "TaskReader", factory)
    service = Mock()
    service.status = AsyncMock(return_value={"query_id": QUERY_ID, "status": "completed"})
    service.list = AsyncMock(return_value={"items": [], "next_cursor": None})
    service_factory = Mock(return_value=service)
    monkeypatch.setattr(events, "service", service_factory)
    yield api | {
        "reader": reader,
        "reader_factory": factory,
        "tasks": service,
        "tasks_factory": service_factory,
    }
    assert not events._streams


@pytest.mark.parametrize("path", [BASE, BASE + f"/{QUERY_ID}/events"])
@pytest.mark.parametrize("headers", [{}, {"Authorization": "Bearer " + PRIVATE}])
def test_authentication_before_readers(event_api, path, headers):
    response = event_api["client"].get(path, headers=headers)
    assert response.status_code == 401
    assert PRIVATE not in response.text
    event_api["reader_factory"].assert_not_called()
    event_api["tasks_factory"].assert_not_called()


def test_listing_passes_uuid_cursor_and_registered_scope(event_api):
    response = event_api["client"].get(
        BASE + f"?limit=7&before={QUERY_ID}&org_id=forged", headers=event_api["partial"]
    )
    assert response.status_code == 200
    event_api["tasks"].list.assert_awaited_once_with(
        event_api["partial_scope"], limit=7, before=UUID(QUERY_ID)
    )


@pytest.mark.parametrize("cursor", ["-1", "+1", "1.0", "true", "2147483648", "", "١"])
def test_invalid_event_cursor_before_stream_headers(event_api, cursor):
    response = event_api["client"].get(
        BASE + f"/{QUERY_ID}/events", params={"after": cursor}, headers=event_api["full"]
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "task_event_cursor_invalid"
    event_api["reader_factory"].assert_not_called()


@pytest.mark.parametrize(
    "status,code", [(404, "queue_task_not_found"), (409, "task_event_cursor_invalid")]
)
def test_reader_preflight_failure_keeps_http_semantics(event_api, status, code):
    event_api["reader"].events.side_effect = SemanticError(code, "安全提示", status=status)
    response = event_api["client"].get(BASE + f"/{QUERY_ID}/events", headers=event_api["partial"])
    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    event_api["tasks"].status.assert_not_awaited()


def test_last_event_id_wins_and_frames_have_only_progress_ids(event_api):
    event_api["reader"].events.return_value = batch((2, 3))
    response = event_api["client"].get(
        BASE + f"/{QUERY_ID}/events?after=0",
        headers=event_api["full"] | {"Last-Event-ID": "1"},
    )
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-accel-buffering"] == "no"
    event_api["reader"].events.assert_called_once_with(QUERY_ID, event_api["full_scope"], 1)
    frames = response.text.strip().split("\n\n")
    assert frames[0].startswith("event: snapshot\n")
    assert frames[1].startswith("id: 2\nevent: progress\n")
    assert frames[2].startswith("id: 3\nevent: progress\n")
    assert frames[3].startswith("event: done\n")
    assert FULL_TOKEN not in response.text


def test_full_stream_limit_is_http_429_and_cleanup_is_idempotent(event_api):
    releases = [events._reserve(event_api["full_scope"]) for _ in range(8)]
    try:
        response = event_api["client"].get(BASE + f"/{QUERY_ID}/events", headers=event_api["full"])
        assert response.status_code == 429
        event_api["reader"].events.assert_not_called()
    finally:
        for release in releases:
            release()
            release()


def test_fresh_access_detects_rotation_and_scope_change(event_api):
    settings, scope = event_api["settings"], event_api["full_scope"]
    assert events._fresh_access(settings, FULL_TOKEN, scope)
    document = json.loads(settings.semantic_access_file.read_text(encoding="utf-8"))
    document["principals"][0]["scope"]["label"] = "权限配置已变化"
    settings.semantic_access_file.write_text(json.dumps(document), encoding="utf-8")
    assert not events._fresh_access(settings, FULL_TOKEN, scope)
    assert not events._fresh_access(settings, PRIVATE, scope)
    settings.semantic_access_file.write_text("malformed", encoding="utf-8")
    assert not events._fresh_access(settings, FULL_TOKEN, scope)


def fake_request(api, *, disconnected=False):
    return SimpleNamespace(app=api["app"], is_disconnected=AsyncMock(return_value=disconnected))


async def collect(api, initial, *, request=None, after=0):
    return [
        frame
        async for frame in events._stream(
            request or fake_request(api),
            api["tasks"],
            api["reader"],
            api["full_scope"],
            FULL_TOKEN,
            initial,
            {"query_id": QUERY_ID, "status": "running"},
            after,
        )
    ]


def test_backlog_is_fully_drained_before_done_and_reconnect_uses_same_cursor(event_api):
    event_api["reader"].events.return_value = batch((3, 4))
    frames = asyncio.run(collect(event_api, batch((1, 2), latest=4)))
    assert [line for frame in frames for line in frame.splitlines() if line.startswith("id:")] == [
        "id: 1",
        "id: 2",
        "id: 3",
        "id: 4",
    ]
    event_api["reader"].events.assert_called_once_with(QUERY_ID, event_api["full_scope"], 2)
    assert frames[-1].startswith("event: done")
    frames = asyncio.run(collect(event_api, batch((4,)), after=3))
    assert sum("event: progress" in frame for frame in frames) == 1
    assert "id: 4\n" in frames[1]


def test_revocation_after_snapshot_stops_before_progress_or_result(event_api, monkeypatch):
    monkeypatch.setattr(events, "_fresh_access", Mock(side_effect=[True, False]))
    frames = asyncio.run(collect(event_api, batch()))
    assert len(frames) == 2
    assert frames[-1] == 'event: access_revoked\ndata: {"error":{"code":"access_revoked"}}\n\n'
    event_api["tasks"].status.assert_not_awaited()


def test_disconnect_only_closes_observation(event_api):
    request = fake_request(event_api, disconnected=True)
    assert asyncio.run(collect(event_api, batch(), request=request)) == []
    event_api["reader"].events.assert_not_called()
    event_api["tasks"].status.assert_not_awaited()
    assert event_api["tasks"].method_calls == []


def test_midstream_errors_are_safe_frames(event_api):
    event_api["reader"].events.side_effect = RuntimeError(PRIVATE)
    frames = asyncio.run(collect(event_api, batch((1,), latest=2)))
    assert frames[-1].startswith("event: error\n")
    assert PRIVATE not in "".join(frames)
    assert "task_stream_unavailable" in frames[-1]


def test_timeout_heartbeats_keep_cursor_and_leave_no_transaction_open(event_api, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(events, "time", SimpleNamespace(monotonic=lambda: now[0]))

    async def sleep(seconds):
        now[0] += seconds

    monkeypatch.setattr(
        events, "anyio", SimpleNamespace(to_thread=events.anyio.to_thread, sleep=sleep)
    )
    event_api["reader"].events.return_value = batch((), terminal=False, latest=7)
    frames = asyncio.run(collect(event_api, batch((), terminal=False, latest=7), after=7))
    assert frames.count(": heartbeat\n\n") == 4
    assert all("id:" not in frame for frame in frames)
    assert all(call.args[-1] == 7 for call in event_api["reader"].events.call_args_list)
    assert now[0] == 25
    event_api["tasks"].status.assert_not_awaited()


def test_frame_escapes_line_breaks_in_snapshot_data():
    frame = events._frame("snapshot", {"question": "a\r\nid: 9\nevent: forged"})
    assert len(frame.splitlines()) == 3
    assert json.loads(frame.splitlines()[1][6:])["question"].endswith("event: forged")


class ScriptedConnection:
    def __init__(self, responses):
        self.responses = iter(responses)
        self.statements = []

    def execute(self, statement):
        self.statements.append(statement)
        value = next(self.responses)
        return SimpleNamespace(
            mappings=lambda: SimpleNamespace(
                one_or_none=lambda: value, one=lambda: value, all=lambda: value
            )
        )

    def scalar(self, statement):
        self.statements.append(statement)
        return next(self.responses)


def scripted_reader(monkeypatch, responses):
    reader = TaskReader(None)
    connection = ScriptedConnection(responses)
    opened = []

    @contextmanager
    def transaction():
        opened.append(True)
        try:
            yield connection
        finally:
            opened.pop()

    monkeypatch.setattr(reader, "_transaction", transaction)
    return reader, connection, opened


def summary(query_id=QUERY_ID):
    return {
        "query_id": UUID(query_id),
        "created_at": datetime(2026, 10, 26, tzinfo=UTC),
        "status": "running",
        "code": "ok",
        "reference_date": date(2026, 10, 26),
        "result_status": "running",
    }


def test_reader_events_owner_filter_payload_allowlist_and_no_locks(event_api, monkeypatch):
    event = {
        "sequence": 2,
        "stage": "started",
        "code": "ok",
        "created_at": datetime.now(UTC),
        "model_call_id": None,
        "client_call_id": None,
        "server_call_id": None,
        "private_payload": PRIVATE,
    }
    reader, connection, opened = scripted_reader(monkeypatch, [summary(), 2, [event]])
    result = reader.events(QUERY_ID, event_api["full_scope"], after=1)
    assert result["latest_sequence"] == 2
    assert result["events"][0]["sequence"] == 2
    assert PRIVATE not in json.dumps(result)
    assert not opened
    sql = str(connection.statements[0].compile(dialect=postgresql.dialect()))
    for term in (
        "analysis_jobs.principal_id",
        "analysis_jobs.org_id",
        "analysis_jobs.scope_sha256",
        "query_runs.scope_sha256",
        "EXISTS",
        "task_dispatches",
    ):
        assert term in sql
    assert all("FOR UPDATE" not in str(statement) for statement in connection.statements)


@pytest.mark.parametrize("after", [True, -1, 2**31, 1.2])
def test_reader_rejects_noninteger_or_unbounded_cursor(event_api, after):
    with pytest.raises(SemanticError) as error:
        TaskReader(None).events(QUERY_ID, event_api["full_scope"], after)
    assert error.value.status == 422


def test_reader_future_cursor_and_foreign_scope_do_not_read_events(event_api, monkeypatch):
    reader, connection, opened = scripted_reader(monkeypatch, [summary(), 1])
    with pytest.raises(SemanticError) as error:
        reader.events(QUERY_ID, event_api["partial_scope"], after=2)
    assert (error.value.code, error.value.status) == ("task_event_cursor_invalid", 409)
    assert len(connection.statements) == 2
    assert not opened
    reader, connection, opened = scripted_reader(monkeypatch, [None])
    with pytest.raises(SemanticError) as error:
        reader.events(QUERY_ID, event_api["partial_scope"])
    assert error.value.status == 404
    assert len(connection.statements) == 1


def test_listing_keyset_pagination_and_private_dispatch_fields_omitted(event_api, monkeypatch):
    first, second = summary(), summary(str(uuid4()))
    dispatch = {"query_id": UUID(QUERY_ID), "status": "published", "generation": 1}
    reader, connection, opened = scripted_reader(
        monkeypatch, [first, [first, second], dispatch, None, None]
    )
    result = reader.list(event_api["full_scope"], limit=1, before=UUID(QUERY_ID))
    assert result["next_cursor"] == QUERY_ID
    assert result["items"][0]["cancellation"]["state"] == "none"
    assert result["items"][0]["reference_date"] == "2026-10-26"
    sql = str(connection.statements[1].compile(dialect=postgresql.dialect()))
    assert (
        "ORDER BY platform.analysis_jobs.created_at DESC, platform.analysis_jobs.query_id DESC"
        in sql
    )
    assert " < " in sql
    assert not opened
    assert all("FOR UPDATE" not in str(statement) for statement in connection.statements)


def test_listing_invisible_cursor_is_404(event_api, monkeypatch):
    reader, connection, opened = scripted_reader(monkeypatch, [None])
    with pytest.raises(SemanticError) as error:
        reader.list(event_api["partial_scope"], before=UUID(QUERY_ID))
    assert error.value.status == 404
    assert len(connection.statements) == 1
    assert not opened


def test_internal_snapshot_is_consistent_and_whitelists_dispatch(event_api, monkeypatch):
    row = {column.name: None for column in analysis_jobs.columns}
    row.update(
        query_id=UUID(QUERY_ID),
        created_at=datetime(2026, 10, 26, tzinfo=UTC),
        encrypted_body="server-only-ciphertext",
        status="cancelled",
        code="task_cancelled",
        _result={"query_id": QUERY_ID, "status": "cancelled"},
        _reference_date=date(2026, 10, 26),
    )
    now = datetime(2026, 10, 26, tzinfo=UTC)
    dispatch = {"query_id": UUID(QUERY_ID), "status": "done", "generation": 1}
    reader, connection, opened = scripted_reader(
        monkeypatch, [row, dispatch, {"requested_at": now, "acknowledged_at": now}, None]
    )
    snapshot = reader.snapshot(QUERY_ID, event_api["full_scope"])
    assert snapshot["job"]["encrypted_body"] == "server-only-ciphertext"
    assert snapshot["result"]["status"] == "cancelled"
    assert snapshot["cancellation"]["state"] == "confirmed"
    assert snapshot["dispatch"] == {"query_id": QUERY_ID, "status": "done", "generation": 1}
    assert snapshot["reference_date"] == "2026-10-26"
    assert snapshot["created_at"] == now.isoformat()
    assert not opened
    assert all("FOR UPDATE" not in str(statement) for statement in connection.statements)


def test_reader_uses_short_read_only_repeatable_read_transaction():
    connection = Mock()
    connection.exec_driver_sql.return_value.scalar_one.return_value = "datapilot_app"
    live = []

    @contextmanager
    def begin():
        live.append(True)
        try:
            yield connection
        finally:
            live.pop()

    reader = TaskReader(SimpleNamespace(begin=begin))
    with reader._transaction() as observed:
        assert observed is connection
        assert live == [True]
    assert not live
    commands = [call.args[0] for call in connection.exec_driver_sql.call_args_list]
    assert commands[0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
    assert "SET LOCAL statement_timeout='5s'" in commands
    assert not any("FOR UPDATE" in command for command in commands)


def test_stream_response_releases_slot_when_transport_fails(event_api):
    release = events._reserve(event_api["full_scope"])

    async def content():
        yield "event: snapshot\ndata: {}\n\n"

    async def broken_send(message):
        raise RuntimeError(PRIVATE)

    response = events._StreamResponse(content(), release)
    with pytest.raises(RuntimeError):
        asyncio.run(
            response(
                {"type": "http", "asgi": {"spec_version": "2.4"}},
                AsyncMock(),
                broken_send,
            )
        )
    assert not events._streams
