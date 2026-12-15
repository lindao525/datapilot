"""Transport observations use local fakes, never a cloud model or database."""

import json
from datetime import date
from types import SimpleNamespace
from uuid import UUID, uuid4

import anyio
import httpx2
import pytest

from datapilot.mcp_client.client import ManagedMCPClient
from datapilot.mcp_client.models import CallResult
from datapilot.model import provider
from datapilot.model.errors import ModelError
from datapilot.observability import Recorder

MODEL_ID = UUID("c39db919-6236-44ae-b279-e601339c47aa")


class MemorySpans:
    def __init__(self, failure=None):
        self.rows, self.failure = {}, failure

    def begin(self, values):
        if self.failure == "begin":
            raise OSError("private-observer-failure")
        self.rows[values["span_id"]] = dict(values)
        return True

    def finish(self, span_id, values):
        if self.failure == "finish":
            raise OSError("private-observer-failure")
        self.rows[span_id].update(values)
        return True


class MemoryLedger:
    def __init__(self, _engine):
        self.reserved, self.settled = [], []

    def reserve(self, scope, **values):
        self.reserved.append(values)
        return MODEL_ID

    def settle(self, identifier, **values):
        self.settled.append(values)
        return "settled" if values["actual_micro"] is not None else "uncertain"


@pytest.fixture
def model_service(tmp_path, monkeypatch):
    private = tmp_path / "secrets"
    private.mkdir()
    (private / "model-local.json").write_text(
        json.dumps({"host": "https://dashscope.aliyuncs.com", "api_key": "fake-test-key"}),
        encoding="utf-8",
    )
    monkeypatch.setattr(provider, "BudgetLedger", MemoryLedger)

    def create(handler):
        return provider.ModelService(
            SimpleNamespace(data_dir=tmp_path),
            object(),
            transport=httpx2.MockTransport(handler),
        )

    return create


def model_envelope(content):
    return {
        "usage": {"input_tokens": 100, "output_tokens": 50},
        "output": {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {"role": "assistant", "content": content},
                }
            ]
        },
    }


def valid_content():
    return json.dumps(
        {
            "outcome": "clarify",
            "query": None,
            "sql": None,
            "clarification": "请明确时间范围",
        }
    )


@pytest.mark.parametrize("invalid", [False, True])
def test_model_span_measures_http_and_ledger_retains_final_parse_outcome(
    model_service,
    gateway_scope,
    invalid,
):
    clock, posts, spans = [10.0], [], MemorySpans()

    def handler(request):
        posts.append(request)
        assert len(service.ledger.reserved) == 1
        clock[0] += 0.125
        return httpx2.Response(
            200, json=model_envelope("private-invalid-json" if invalid else valid_content())
        )

    service = model_service(handler)
    recorder = Recorder(uuid4(), gateway_scope, spans, clock=lambda: clock[0])
    with recorder.span("attempt", "analysis_attempt"):
        if invalid:
            with pytest.raises(ModelError) as error:
                service.propose("模拟问题", gateway_scope, date(2026, 10, 23))
            assert error.value.code == "model_invalid_proposal"
        else:
            result = service.propose("模拟问题", gateway_scope, date(2026, 10, 23))
            assert result["receipt"]["model_call_id"] == str(MODEL_ID)
    request_span = next(row for row in spans.rows.values() if row["kind"] == "model")
    assert request_span["model_call_id"] == MODEL_ID
    assert request_span["duration_ms"] == pytest.approx(125)
    assert request_span["status"] == "success"  # HTTP success does not imply proposal success.
    assert service.ledger.settled[0]["code"] == ("model_invalid_proposal" if invalid else "ok")
    assert len(posts) == len(service.ledger.reserved) == len(service.ledger.settled) == 1
    assert "private-invalid-json" not in repr(spans.rows)
    assert "模拟问题" not in repr(spans.rows)


@pytest.mark.parametrize("failure", ["begin", "finish"])
def test_observer_failures_do_not_repeat_provider_or_block_settlement(
    model_service,
    gateway_scope,
    failure,
):
    posts = []

    def handler(request):
        posts.append(request)
        return httpx2.Response(200, json=model_envelope(valid_content()))

    service = model_service(handler)
    with Recorder(uuid4(), gateway_scope, MemorySpans(failure)).span("attempt", "analysis_attempt"):
        result = service.propose("模拟问题", gateway_scope, date(2026, 10, 23))
    assert result["receipt"]["settlement"] == "settled"
    assert len(posts) == len(service.ledger.reserved) == len(service.ledger.settled) == 1


def test_cached_model_receipt_only_records_reuse_without_transport_or_cost(
    model_service,
    gateway_scope,
):
    def forbidden(_request):
        pytest.fail("Cached receipt must never call the provider")

    cached = {"receipt": {"model_call_id": str(MODEL_ID)}, "private": "not-telemetry"}
    recovery = SimpleNamespace(cached=lambda: cached)
    service, spans = model_service(forbidden), MemorySpans()
    with Recorder(uuid4(), gateway_scope, spans).span("attempt", "analysis_attempt"):
        # _generate is the shared internal path used by planning with recovery.
        body = provider.request_body("模拟问题", gateway_scope, date(2026, 10, 23), "intent")
        result = service._generate(
            "模拟问题", gateway_scope, body, None, service.profile, recovery=recovery
        )
    assert result is cached
    assert not service.ledger.reserved and not service.ledger.settled
    reuse = next(row for row in spans.rows.values() if row["kind"] == "reuse")
    assert reuse["name"] == "model_receipt_reused" and reuse["model_call_id"] == MODEL_ID
    assert reuse["status"] == "success" and reuse["code"] == "reused"
    assert not any(row["kind"] == "model" for row in spans.rows.values())
    assert "not-telemetry" not in repr(spans.rows)


@pytest.mark.parametrize(
    "category,uncertain,status",
    [
        ("success", False, "success"),
        ("validation", False, "failed"),
        ("journal", True, "unknown"),
        ("timeout", True, "unknown"),
    ],
)
def test_mcp_span_links_only_verified_call_ids_and_maps_final_outcome(
    tmp_path,
    gateway_scope,
    monkeypatch,
    category,
    uncertain,
    status,
):
    spans, server_id, calls = MemorySpans(), str(uuid4()), []
    client = ManagedMCPClient(None, gateway_scope, None, tmp_path)

    async def call(name, arguments, client_id):
        calls.append((name, arguments, client_id))
        return CallResult(
            client_call_id=client_id,
            connection_id=client.connection_id,
            tool="get_catalog",
            category=category,
            code="private-business-code",
            server_call_id=server_id,
            uncertain=uncertain,
        )

    monkeypatch.setattr(client, "_call", call)

    async def run():
        with Recorder(uuid4(), gateway_scope, spans).span("attempt", "analysis_attempt"):
            return await client.call("get_catalog", {"private-input": "private-value"})

    result = anyio.run(run)
    row = next(row for row in spans.rows.values() if row["kind"] == "tool")
    assert row["status"] == status
    assert row["client_call_id"] == UUID(result.client_call_id)
    assert row["server_call_id"] == UUID(server_id)
    assert len(calls) == 1
    assert "private-input" not in repr(spans.rows)
    assert "private-business-code" not in repr(spans.rows)


def test_mcp_cancelled_span_preserves_cancellation(tmp_path, gateway_scope, monkeypatch):
    spans, entered = MemorySpans(), []
    client = ManagedMCPClient(None, gateway_scope, None, tmp_path)

    async def call(name, arguments, client_id):
        entered.append(client_id)
        await anyio.sleep_forever()

    monkeypatch.setattr(client, "_call", call)

    async def run():
        with Recorder(uuid4(), gateway_scope, spans).span("attempt", "analysis_attempt"):
            with anyio.move_on_after(0.01) as cancellation:
                await client.call("get_catalog", {})
            assert cancellation.cancel_called

    anyio.run(run)
    row = next(row for row in spans.rows.values() if row["kind"] == "tool")
    assert row["status"] == "cancelled" and len(entered) == 1
    assert row["client_call_id"] == UUID(entered[0])


def test_mcp_pre_cancel_still_journals_started_and_cancelled(tmp_path, gateway_scope):
    events, dispatches, spans = [], [], MemorySpans()
    client = ManagedMCPClient(
        None,
        gateway_scope,
        SimpleNamespace(append=events.append),
        tmp_path,
    )
    client.state = "ready"
    client.registry = SimpleNamespace(
        tools={"get_catalog": object()},
        validate_arguments=lambda *_args: True,
    )

    async def remote(*_args, **_kwargs):
        dispatches.append(True)
        await anyio.lowlevel.checkpoint()

    client._client = SimpleNamespace(session=SimpleNamespace(call_tool=remote))

    async def run():
        with Recorder(uuid4(), gateway_scope, spans).span("attempt", "analysis_attempt"):
            with anyio.CancelScope() as cancellation:
                cancellation.cancel()
                await client.call("get_catalog", {})

    anyio.run(run)
    assert len(dispatches) == 1
    assert [event["phase"] for event in events] == ["started", "finished"]
    assert events[-1]["code"] == "call_cancelled" and events[-1]["uncertain"]
    assert client.state == "failed" and not client._busy
    row = next(row for row in spans.rows.values() if row["kind"] == "tool")
    assert row["status"] == "cancelled"
    assert row["client_call_id"] == events[-1]["client_call_id"]
