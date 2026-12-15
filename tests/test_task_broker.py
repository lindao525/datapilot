"""Transport contract tests with a command-recording client, without a Redis server."""

from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from pydantic import SecretStr
from redis.exceptions import ConnectionError, ResponseError

from datapilot.semantic.errors import SemanticError
from datapilot.tasks import broker as module

DISPATCH = "f9c02a9e-4d12-48c8-95f7-e5732a808b19"
CONSUMER = str(uuid4())


class FakeRedis:
    def __init__(self):
        self.calls = []
        self.results = {
            "type": "none",
            "xgroup_create": True,
            "xadd": "100-0",
            "xreadgroup": [],
            "xautoclaim": ["0-0", [], []],
            "xack": 1,
            "ping": True,
            "aclose": None,
        }

    def __getattr__(self, method):
        async def command(*args, **kwargs):
            self.calls.append((method, args, kwargs))
            result = self.results[method]
            if isinstance(result, BaseException):
                raise result
            return result

        return command


@pytest.fixture
def harness(monkeypatch):
    client = FakeRedis()
    options = {}

    def construct(**kwargs):
        options.update(kwargs)
        return client

    monkeypatch.setattr(module, "Redis", construct)
    monkeypatch.setattr(module, "load_password", lambda _: "DO-NOT-ECHO-secret")
    settings = SimpleNamespace(
        queue_enabled=True,
        redis_port=56380,
        database_url=SecretStr("postgresql+psycopg://datapilot_app:secret@127.0.0.1/datapilot"),
    )
    return client, options, settings


def test_client_is_local_authenticated_bounded_and_without_retries(harness):
    client, options, settings = harness
    broker = module.StreamBroker(settings)
    assert broker.stream == "datapilot:tasks:v1:datapilot"
    assert client.calls == []
    assert options["host"] == "127.0.0.1"
    assert options["port"] == 56380
    assert options["username"] == "datapilot_queue"
    assert options["password"] == "DO-NOT-ECHO-secret"
    assert options["db"] == 0
    assert options["protocol"] == 2 and options["decode_responses"]
    assert options["socket_timeout"] == 3 and options["socket_connect_timeout"] == 2
    assert options["max_connections"] == 4
    assert options["retry"].get_retries() == 0
    assert "retry_on_timeout" not in options


def test_database_isolation_and_rejection(harness):
    _, _, settings = harness
    settings.database_url = SecretStr(
        "postgresql+psycopg://datapilot_app:secret@127.0.0.1/datapilot_test"
    )
    assert module.StreamBroker(settings).stream == "datapilot:tasks:v1:datapilot_test"
    settings.database_url = SecretStr("postgresql+psycopg://app:secret@127.0.0.1/other")
    with pytest.raises(SemanticError, match="任务队列暂时不可用") as caught:
        module.StreamBroker(settings)
    assert caught.value.code == "queue_unavailable"


def test_disabled_does_not_load_credentials(harness, monkeypatch):
    _, _, settings = harness
    settings.queue_enabled = False
    monkeypatch.setattr(module, "load_password", lambda _: pytest.fail("must not read secrets"))
    with pytest.raises(SemanticError) as caught:
        module.StreamBroker(settings)
    assert caught.value.code == "queue_disabled" and caught.value.status == 503


def test_credential_failure_is_sanitized(harness, monkeypatch):
    _, _, settings = harness

    def fail(_):
        raise ValueError("DO-NOT-ECHO-secret-path")

    monkeypatch.setattr(module, "load_password", fail)
    with pytest.raises(SemanticError) as caught:
        module.StreamBroker(settings)
    assert caught.value.code == "queue_unavailable"
    assert "DO-NOT-ECHO" not in str(caught.value.public())


def test_context_ensures_group_and_closes(harness):
    client, _, settings = harness

    async def run():
        async with module.StreamBroker(settings) as broker:
            assert await broker.ping()
        await broker.close()
        with pytest.raises(SemanticError) as caught:
            await broker.ping()
        assert caught.value.code == "queue_unavailable"

    anyio.run(run)
    assert client.calls == [
        ("type", ("datapilot:tasks:v1:datapilot",), {}),
        (
            "xgroup_create",
            ("datapilot:tasks:v1:datapilot", module.GROUP),
            {"id": "0-0", "mkstream": True},
        ),
        ("ping", (), {}),
        ("aclose", (), {}),
    ]


def test_ensure_accepts_only_busygroup_and_valid_stream_type(harness):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        client.results["type"] = "stream"
        client.results["xgroup_create"] = ResponseError("BUSYGROUP Consumer Group exists")
        await broker.ensure()
        client.results["xgroup_create"] = ResponseError("NOPERM DO-NOT-ECHO-secret")
        with pytest.raises(SemanticError) as caught:
            await broker.ensure()
        assert "DO-NOT-ECHO" not in str(caught.value.public())
        client.calls.clear()
        client.results["type"] = "string"
        with pytest.raises(SemanticError):
            await broker.ensure()
        assert [call[0] for call in client.calls] == ["type"]

    anyio.run(run)


def test_publish_contains_only_dispatch_uuid_and_ack_retains_stream(harness):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        assert await broker.publish(DISPATCH) == "100-0"
        await broker.ack("100-0")

    anyio.run(run)
    assert client.calls == [
        ("xadd", (broker.stream, {"dispatch_id": DISPATCH}), {}),
        ("xack", (broker.stream, module.GROUP, "100-0"), {}),
    ]


@pytest.mark.parametrize("dispatch", ["", "untrusted sql", DISPATCH.upper(), {"sql": "x"}])
def test_publish_rejects_noncanonical_uuid_without_sending(harness, dispatch):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        with pytest.raises(SemanticError) as caught:
            await broker.publish(dispatch)
        assert caught.value.code == "queue_invalid_dispatch"

    anyio.run(run)
    assert not client.calls


def test_receive_has_bounded_read_and_marks_poison_for_safe_ack(harness):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        assert await broker.receive(CONSUMER) == []
        for fields, expected in [
            ({"dispatch_id": DISPATCH}, DISPATCH),
            ({"dispatch_id": DISPATCH, "sql": "DO-NOT-ECHO"}, None),
            ({"dispatch_id": "DO-NOT-ECHO"}, None),
            (None, None),
        ]:
            client.results["xreadgroup"] = [(broker.stream, [("100-0", fields)])]
            assert await broker.receive(CONSUMER, block_ms=50) == [("100-0", expected)]

    anyio.run(run)
    assert client.calls[0] == (
        "xreadgroup",
        (module.GROUP, CONSUMER, {broker.stream: ">"}),
        {"count": 1, "block": 1000},
    )


def test_reclaim_advances_cursor_even_without_claimed_entries(harness):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        client.results["xautoclaim"] = ["250-0", [], ["100-0"]]
        assert await broker.reclaim(CONSUMER) == []
        client.results["xautoclaim"] = ["0-0", [("300-0", {"dispatch_id": DISPATCH})], []]
        assert await broker.reclaim(CONSUMER) == [("300-0", DISPATCH)]
        await broker.reclaim(str(uuid4()))

    anyio.run(run)
    assert [call[2]["start_id"] for call in client.calls] == ["0-0", "250-0", "0-0"]
    assert all(call[2]["count"] == 10 for call in client.calls)
    assert client.calls[0][1] == (broker.stream, module.GROUP, CONSUMER, 45000)


@pytest.mark.parametrize("method", ["ensure", "publish", "receive", "reclaim", "ack", "ping"])
def test_redis_failure_is_sanitized_and_never_retried(harness, method):
    client, _, settings = harness
    broker = module.StreamBroker(settings)
    command, args = {
        "ensure": ("type", ()),
        "publish": ("xadd", (DISPATCH,)),
        "receive": ("xreadgroup", (CONSUMER,)),
        "reclaim": ("xautoclaim", (CONSUMER,)),
        "ack": ("xack", ("100-0",)),
        "ping": ("ping", ()),
    }[method]
    client.results[command] = ConnectionError("DO-NOT-ECHO-password")

    async def run():
        with pytest.raises(SemanticError) as caught:
            await getattr(broker, method)(*args)
        assert caught.value.code == "queue_unavailable" and caught.value.status == 503
        assert "DO-NOT-ECHO" not in str(caught.value.public())

    anyio.run(run)
    assert len(client.calls) == 1


def test_invalid_consumer_wait_ack_and_malformed_server_response_fail_closed(harness):
    client, _, settings = harness
    broker = module.StreamBroker(settings)

    async def run():
        for consumer in ["host-pid", "", "DO-NOT-ECHO"]:
            with pytest.raises(SemanticError):
                await broker.receive(consumer)
            with pytest.raises(SemanticError):
                await broker.reclaim(consumer)
        for wait in [0, -1, 3000, True]:
            with pytest.raises(SemanticError):
                await broker.receive(CONSUMER, wait)
        with pytest.raises(SemanticError):
            await broker.ack("arbitrary-key")
        assert not client.calls
        for response in [None, [1], [("wrong-stream", [])], [(broker.stream, [("bad", {})])]]:
            client.results["xreadgroup"] = response
            with pytest.raises(SemanticError):
                await broker.receive(CONSUMER)
        client.results["xautoclaim"] = ["bad-cursor", [], []]
        with pytest.raises(SemanticError):
            await broker.reclaim(CONSUMER)

    anyio.run(run)
