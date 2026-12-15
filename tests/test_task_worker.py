"""Worker fault contracts use only in-memory transports/stores, with no paid IO."""

import asyncio
from types import SimpleNamespace
from uuid import uuid4

import pytest

from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.worker import TaskWorker


class Store:
    def __init__(self, scope, events):
        self.events = events
        self.job = {
            "query_id": uuid4(),
            "status": "ready",
            "principal_id": scope.principal_id,
            "org_id": scope.org_id,
            "scope_sha256": digest(scope),
        }
        self.token = {"dispatch_id": uuid4(), "worker_id": uuid4(), "claim_version": 1}
        self.action = "execute"
        self.rows = []
        self.settlement_error = None
        self.renewals = 0

    def ready(self, limit=20):
        assert limit == 20
        return self.rows

    def published(self, dispatch_id, redis_id):
        self.events.append(("published", dispatch_id, redis_id))

    def take(self, dispatch_id, worker_id):
        self.events.append(("take", dispatch_id, worker_id))
        return {"action": self.action, "token": self.token, "job": dict(self.job)}

    def renew(self, token):
        assert token is self.token
        self.renewals += 1

    def _settle(self, name, token, *args):
        assert token is self.token
        if self.settlement_error:
            raise self.settlement_error
        self.events.append((name, *args))

    def finish(self, token, status, code):
        self._settle("finish", token, status, code)

    def reject(self, token, code):
        self._settle("reject", token, code)

    def defer(self, token, code):
        self._settle("defer", token, code)


class Broker:
    def __init__(self, events):
        self.events = events
        self.messages = []
        self.received = asyncio.Event()
        self.publish_error = False
        self.receive_errors = 0
        self.ensures = 0
        self.stop_after_ack = None
        self.stop = None
        self.acks = 0

    async def ensure(self):
        self.ensures += 1

    async def publish(self, dispatch_id):
        if self.publish_error:
            raise SemanticError("queue_unavailable", "模拟暂时不可用", status=503)
        self.events.append(("publish", dispatch_id))
        return "1-0"

    async def ack(self, message_id):
        self.events.append(("ack", message_id))
        self.acks += 1
        if self.stop_after_ack == self.acks:
            self.stop.set()

    async def reclaim(self, consumer):
        return []

    async def receive(self, consumer, block_ms=1000):
        assert block_ms == 1000
        if self.receive_errors:
            self.receive_errors -= 1
            raise SemanticError("queue_unavailable", "模拟组丢失", status=503)
        if self.messages:
            return [self.messages.pop(0)]
        await asyncio.sleep(0.001)
        return []

    async def close(self):
        self.events.append(("close",))


class Service:
    def __init__(self, events):
        self.events = events
        self.result = {"status": "completed", "code": "ok"}
        self.error = None

    async def resume(self, query_id, scope, *, worker_mode):
        assert worker_mode is True
        self.events.append(("resume", query_id, scope.principal_id))
        if self.error:
            raise self.error
        return self.result


def dependencies(scope, *, loader=None, **worker_options):
    events = []
    store, broker, service = Store(scope, events), Broker(events), Service(events)
    settings = SimpleNamespace(semantic_access_file="trusted-project-file")
    worker = TaskWorker(
        settings,
        store,
        broker,
        service,
        scope_loader=loader or (lambda path: [SimpleNamespace(scope=scope)]),
        **worker_options,
    )
    return worker, store, broker, service, events


def deliver(worker, dispatch=None):
    return asyncio.run(worker.process_message("1-0", dispatch or str(uuid4())))


def test_execution_uses_trusted_scope_and_settles_before_ack(gateway_scope):
    worker, store, _, _, events = dependencies(gateway_scope)
    deliver(worker)
    assert [event[0] for event in events] == ["take", "resume", "finish", "ack"]
    assert events[1] == ("resume", str(store.job["query_id"]), gateway_scope.principal_id)


@pytest.mark.parametrize("dispatch", [None, "invalid", "x" * 200, str(uuid4()).upper()])
def test_poison_messages_ack_without_any_job_access(gateway_scope, dispatch):
    worker, _, _, _, events = dependencies(gateway_scope)
    asyncio.run(worker.process_message("1-0", dispatch))
    assert events == [("ack", "1-0")]


@pytest.mark.parametrize("action", ["ack", "busy"])
def test_unknown_duplicate_and_busy_ack_without_execution(gateway_scope, action):
    worker, store, _, _, events = dependencies(gateway_scope)
    store.action = action
    deliver(worker)
    assert [event[0] for event in events] == ["take", "ack"]


@pytest.mark.parametrize("changed", ["principal_id", "org_id", "scope_sha256"])
def test_revoked_or_changed_scope_is_rejected_before_drive(gateway_scope, changed):
    worker, store, _, _, events = dependencies(gateway_scope)
    store.job[changed] = "untrusted-replacement"
    deliver(worker)
    assert [event[0] for event in events] == ["take", "reject", "ack"]
    assert events[1][1] == "queue_scope_revoked"


def test_access_is_loaded_again_for_every_delivery(gateway_scope):
    loads = []

    def loader(path):
        loads.append(path)
        return [SimpleNamespace(scope=gateway_scope)] if len(loads) == 1 else []

    worker, _, _, _, events = dependencies(gateway_scope, loader=loader)
    deliver(worker)
    deliver(worker)
    assert len(loads) == 2
    assert [event[0] for event in events].count("resume") == 1
    assert events[-2] == ("reject", "queue_scope_revoked")


@pytest.mark.parametrize("status", ["completed", "failed", "cancelled", "blocked"])
def test_business_final_or_blocked_never_resume(gateway_scope, status):
    worker, store, _, _, events = dependencies(gateway_scope)
    store.job["status"] = status
    deliver(worker)
    assert [event[0] for event in events] == ["take", "finish", "ack"]


@pytest.mark.parametrize("code", ["recovery_binding_changed", "recovery_invalid_token"])
def test_resume_binding_or_ciphertext_refusal_is_dead_without_reexecution(gateway_scope, code):
    worker, _, _, service, events = dependencies(gateway_scope)
    service.error = SemanticError(code, "模拟安全拒绝", status=409)
    deliver(worker)
    assert events[-2:] == [("reject", "queue_resume_refused"), ("ack", "1-0")]


@pytest.mark.parametrize(
    "code",
    [
        "recovery_storage_unavailable",
        "recovery_heartbeat_failed",
        "worker_shutdown",
        "checkpoint_pause",
    ],
)
def test_known_safe_interruption_uses_bounded_store_retry(gateway_scope, code):
    worker, _, _, service, events = dependencies(gateway_scope)
    service.result = {"status": "suspended", "code": code}
    deliver(worker)
    assert events[-2:] == [("defer", code), ("ack", "1-0")]


def test_transient_predrive_error_is_deferred(gateway_scope):
    worker, _, _, service, events = dependencies(gateway_scope)
    service.error = SemanticError("recovery_storage_unavailable", "模拟连接失败", status=503)
    deliver(worker)
    assert events[-2:] == [("defer", "recovery_storage_unavailable"), ("ack", "1-0")]


@pytest.mark.parametrize("raised", [False, True])
def test_unknown_execution_outcome_is_not_automatically_retried(gateway_scope, raised):
    worker, _, _, service, events = dependencies(gateway_scope)
    service.result = {"status": "suspended", "code": "model_execution_uncertain"}
    if raised:
        service.error = RuntimeError("private-payload-must-not-appear")
    deliver(worker)
    assert events[-2:] == [("reject", "queue_execution_unknown"), ("ack", "1-0")]


@pytest.mark.parametrize("outcome", [None, [], {"status": []}, {"status": "suspended", "code": []}])
def test_malformed_service_outcome_is_rejected(gateway_scope, outcome):
    worker, _, _, service, events = dependencies(gateway_scope)
    service.result = outcome
    deliver(worker)
    assert events[-2:] == [("reject", "queue_execution_unknown"), ("ack", "1-0")]


def test_failed_durable_settlement_keeps_message_pending(gateway_scope):
    worker, store, _, _, events = dependencies(gateway_scope)
    store.settlement_error = SemanticError("queue_lease_lost", "模拟过期租约", status=409)
    with pytest.raises(SemanticError, match="模拟过期租约"):
        deliver(worker)
    assert not any(event[0] == "ack" for event in events)


def test_publish_flag_only_after_successful_transport_write(gateway_scope):
    worker, store, broker, _, events = dependencies(gateway_scope)
    identifier = uuid4()
    store.rows = [{"dispatch_id": identifier}]
    broker.publish_error = True
    with pytest.raises(SemanticError):
        asyncio.run(worker.publish_once())
    assert events == []
    broker.publish_error = False
    assert asyncio.run(worker.publish_once()) == 1
    assert events == [("publish", str(identifier)), ("published", str(identifier), "1-0")]


def test_shutdown_drains_active_graph_and_retains_heartbeat(gateway_scope):
    async def scenario():
        worker, store, broker, service, events = dependencies(
            gateway_scope, heartbeat_seconds=0.005, poll_seconds=0.005
        )
        started, release, stop = asyncio.Event(), asyncio.Event(), asyncio.Event()
        cancelled = []

        async def resume(*args, **kwargs):
            started.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                cancelled.append(True)
                raise
            return {"status": "completed", "code": "ok"}

        service.resume = resume
        broker.messages = [("1-0", str(uuid4()))]
        running = asyncio.create_task(worker.run(stop))
        await asyncio.wait_for(started.wait(), timeout=1)
        stop.set()
        await asyncio.sleep(0.03)
        assert not running.done()
        assert store.renewals > 0
        release.set()
        await asyncio.wait_for(running, timeout=1)
        assert not cancelled
        assert events[-2:] == [("finish", "completed", "queue_business_finished"), ("ack", "1-0")]

    asyncio.run(scenario())


def test_expired_transport_is_recreated_and_concurrency_stays_bounded(gateway_scope):
    async def scenario():
        worker, _, broker, service, _ = dependencies(
            gateway_scope, concurrency=2, poll_seconds=0.001, reclaim_seconds=0.005
        )
        stop = asyncio.Event()
        broker.messages = [(f"{number}-0", str(uuid4())) for number in range(1, 7)]
        broker.receive_errors = 1
        broker.stop, broker.stop_after_ack = stop, 6
        current, maximum = 0, 0

        async def resume(*args, **kwargs):
            nonlocal current, maximum
            current += 1
            maximum = max(current, maximum)
            await asyncio.sleep(0.01)
            current -= 1
            return {"status": "completed", "code": "ok"}

        service.resume = resume
        await asyncio.wait_for(worker.run(stop), timeout=2)
        assert broker.acks == 6
        assert maximum == 2
        assert broker.ensures > 2

    asyncio.run(scenario())


def test_queue_heartbeat_loss_does_not_cancel_business_execution(gateway_scope):
    async def scenario():
        worker, store, _, service, events = dependencies(gateway_scope, heartbeat_seconds=0.005)

        def lose_lease(token):
            raise SemanticError("queue_lease_lost", "模拟队列租约失效", status=409)

        async def resume(*args, **kwargs):
            await asyncio.sleep(0.025)
            return {"status": "completed", "code": "ok"}

        store.renew = lose_lease
        service.resume = resume
        await worker.process_message("1-0", str(uuid4()))
        assert events[-2:] == [("finish", "completed", "queue_business_finished"), ("ack", "1-0")]

    asyncio.run(scenario())


def test_cli_closes_broker_and_engine_when_worker_fails(gateway_scope):
    from datapilot.tasks.cli import run_worker

    events = []

    class FailedWorker:
        def __init__(self, *args, **kwargs):
            pass

        async def run(self, stop):
            raise ValueError("private-connection-string")

    engine = SimpleNamespace(dispose=lambda: events.append(("dispose",)))
    broker = Broker(events)
    with pytest.raises(ValueError):
        asyncio.run(
            run_worker(
                SimpleNamespace(),
                validate=lambda _: None,
                probe=lambda _: None,
                engine_factory=lambda _: engine,
                store_factory=lambda _: object(),
                broker_factory=lambda _: broker,
                service_factory=lambda *a, **kw: object(),
                worker_factory=FailedWorker,
                install_signals=False,
            )
        )
    assert events == [("close",), ("dispose",)]


def test_cli_disposes_engine_if_broker_configuration_fails():
    from datapilot.tasks.cli import run_worker

    disposed = []
    engine = SimpleNamespace(dispose=lambda: disposed.append(True))

    def broken_broker(settings):
        raise ValueError("private-queue-password")

    with pytest.raises(ValueError):
        asyncio.run(
            run_worker(
                SimpleNamespace(),
                validate=lambda _: None,
                probe=lambda _: None,
                engine_factory=lambda _: engine,
                store_factory=lambda _: object(),
                broker_factory=broken_broker,
                install_signals=False,
            )
        )
    assert disposed == [True]


def test_windows_signal_fallback_sets_stop_and_restores_handlers(monkeypatch):
    from datapilot.tasks.cli import _signals

    async def scenario():
        loop, stop = asyncio.get_running_loop(), asyncio.Event()
        handlers = []

        def unsupported(*args):
            raise NotImplementedError

        monkeypatch.setattr(loop, "add_signal_handler", unsupported)
        monkeypatch.setattr(
            "datapilot.tasks.cli.signal.signal",
            lambda signum, handler: handlers.append((signum, handler)),
        )
        restore = _signals(stop)
        assert len(handlers) == 2
        handlers[0][1](None, None)
        await asyncio.sleep(0)
        assert stop.is_set()
        restore()
        assert len(handlers) == 4

    asyncio.run(scenario())


def test_cli_configuration_errors_never_print_inputs(monkeypatch, capsys):
    from datapilot.tasks.cli import main

    def invalid_settings():
        raise ValueError("do-not-print-private-secret")

    monkeypatch.setattr("datapilot.tasks.cli.Settings", invalid_settings)
    with pytest.raises(SystemExit) as error:
        main([])
    assert error.value.code == 2
    assert "do-not-print-private-secret" not in capsys.readouterr().err


def test_worker_refuses_unbounded_concurrency(gateway_scope):
    with pytest.raises(ValueError, match="one or two"):
        dependencies(gateway_scope, concurrency=3)


def test_cli_stop_marker_drains_and_exclusive_identity_is_safe(tmp_path):
    import json
    import os

    from datapilot.tasks.cli import run_worker

    async def scenario():
        verification = tmp_path / "verification"
        verification.mkdir()
        identity, marker = verification / "identity.json", verification / "worker.stop"
        events, started = [], asyncio.Event()
        worker_id = str(uuid4())

        class ControlledWorker:
            def __init__(self, *args, **kwargs):
                self.worker_id = worker_id

            async def run(self, stop):
                started.set()
                await stop.wait()
                events.append(("drained",))

        engine = SimpleNamespace(dispose=lambda: events.append(("dispose",)))
        broker = Broker(events)
        options = dict(
            validate=lambda _: None,
            probe=lambda _: None,
            engine_factory=lambda _: engine,
            store_factory=lambda _: object(),
            broker_factory=lambda _: broker,
            service_factory=lambda *a, **kw: object(),
            worker_factory=ControlledWorker,
            install_signals=False,
            identity_file=identity,
            stop_file=marker,
        )
        running = asyncio.create_task(run_worker(SimpleNamespace(data_dir=tmp_path), **options))
        await asyncio.wait_for(started.wait(), timeout=1)
        assert json.loads(identity.read_text()) == {
            "pid": os.getpid(),
            "parent_pid": os.getppid(),
            "worker_id": worker_id,
        }
        marker.touch()
        await asyncio.wait_for(running, timeout=1)
        assert events == [("drained",), ("close",), ("dispose",)]
        with pytest.raises(ValueError, match="already exists"):
            await run_worker(SimpleNamespace(data_dir=tmp_path), **options)
        marker.unlink()
        with pytest.raises(FileExistsError):
            await run_worker(SimpleNamespace(data_dir=tmp_path), **options)
        assert json.loads(identity.read_text())["worker_id"] == worker_id

    asyncio.run(scenario())


@pytest.mark.parametrize("relative", [True, False])
def test_cli_control_paths_cannot_escape_verification(tmp_path, relative):
    from datapilot.tasks.cli import _verification_path

    verification = tmp_path / "verification"
    verification.mkdir()
    candidate = "relative.stop" if relative else tmp_path / "outside.stop"
    with pytest.raises(ValueError, match="verification"):
        _verification_path(SimpleNamespace(data_dir=tmp_path), candidate)
