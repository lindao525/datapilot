"""Offline admission, durable backpressure and financial cap contracts; no paid IO."""

from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import partial
from types import SimpleNamespace
from typing import Annotated
from uuid import uuid4

import anyio
import pytest
import sqlalchemy as sa
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from datapilot.governance import policy
from datapilot.governance.middleware import governed_scope, is_new_analysis
from datapilot.governance.rate import AdmissionLimiter
from datapilot.model.budget import DAILY_LIMIT_MICRO, TOTAL_LIMIT_MICRO, BudgetLedger
from datapilot.model.errors import ModelError
from datapilot.persistence.schema_model import model_calls
from datapilot.recovery.runtime import DurableRuntime, RecoveryInterrupted
from datapilot.semantic.access import trusted_scope
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope


class Client:
    def __init__(self, result=(1, 0), error=None):
        self.result, self.error, self.calls = result, error, []

    def eval(self, *arguments):
        self.calls.append(arguments)
        if self.error:
            raise self.error
        return self.result


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/tasks",
        "/api/v1/tasks/",
        "/api/v1/tasks/id/resume",
        "/api/v1/tasks/id/clarifications",
        "/api/v1/analysis-jobs",
        "/api/v1/analysis-jobs/id/resume",
        "/api/v1/model/proposals",
        "/api/v1/queries",
        "/api/v1/analyses",
        "/api/v1/tool-calls",
    ],
)
def test_new_analysis_actions_are_server_classified(path):
    assert is_new_analysis("POST", path)
    assert not is_new_analysis("GET", path)


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/tasks/id/cancel",
        "/api/v1/auth/logout",
        "/api/v1/auth/login",
        "/api/v1/tasks/id/reports",
        "/api/v1/tasks/id/events",
        "/api/v1/tasks/id",
        "/api/v1/tasks/resume",
        "/api/v1/analysis-jobs/id/clarifications",
    ],
)
def test_controls_and_read_paths_never_depend_on_admission(path):
    assert not is_new_analysis("POST", path)


def test_rate_keys_bind_trusted_identity_without_scope_or_payload(gateway_scope):
    client = Client()
    limiter = AdmissionLimiter(client, "datapilot:governance:v1:datapilot_test:")
    limiter.check(gateway_scope)
    changed = gateway_scope.model_copy(update={"label": "不同标签", "metric_ids": frozenset()})
    limiter.check(changed)
    assert client.calls[0] == client.calls[1]
    assert gateway_scope.principal_id not in repr(client.calls)
    assert gateway_scope.org_id not in repr(client.calls)
    assert client.calls[0][1] == 3
    assert client.calls[0][-6:] == (60, 12, 30, 6, 20, 4)
    assert limiter.check(gateway_scope).allowed


@pytest.mark.parametrize("response", [None, [], [1], [True, 0], [1, 1], [0, 0], [0, 60001]])
def test_redis_corruption_fails_closed_with_sanitized_error(response, gateway_scope):
    with pytest.raises(SemanticError) as error:
        AdmissionLimiter(Client(response), "datapilot:governance:v1:datapilot_test:").check(
            gateway_scope
        )
    assert error.value.code == "governance_unavailable" and error.value.status == 503


def test_redis_failure_is_sanitized_and_rate_rejection_has_retry(gateway_scope):
    with pytest.raises(SemanticError) as error:
        AdmissionLimiter(
            Client(error=RuntimeError("secret-endpoint-password")),
            "datapilot:governance:v1:datapilot_test:",
        ).check(gateway_scope)
    assert "secret" not in str(error.value.public())
    with pytest.raises(SemanticError) as error:
        AdmissionLimiter(Client((0, 1501)), "datapilot:governance:v1:datapilot_test:").check(
            gateway_scope
        )
    assert error.value.status == 429 and error.value.details == {"retry_after_seconds": 2}


@pytest.mark.parametrize("limits", [((61, 12), (30, 6), (20, 4)), ((60, 13), (30, 6), (20, 4))])
def test_internal_rate_overrides_cannot_raise_absolute_policy(limits):
    with pytest.raises(ValueError):
        AdmissionLimiter(Client(), "datapilot:governance:v1:datapilot_test:", limits=limits)


def test_authentication_precedes_admission_and_control_survives_fault(gateway_scope):
    app, calls = FastAPI(), []
    app.state.settings = SimpleNamespace(governance_enabled=True)

    class Limiter:
        def check(self, scope):
            calls.append(scope)
            raise SemanticError("governance_unavailable", "unavailable", status=503)

    app.state.governance_limiter = Limiter()

    @app.exception_handler(SemanticError)
    async def errors(request, error):
        from fastapi.responses import JSONResponse

        return JSONResponse(error.public(), status_code=error.status)

    @app.post("/api/v1/tasks")
    @app.post("/api/v1/tasks/id/cancel")
    def endpoint(scope: Annotated[TrustedScope, Depends(governed_scope)]):
        return {"principal_id": scope.principal_id}

    def unauthorized():
        raise SemanticError("unauthorized", "unauthorized", status=401)

    app.dependency_overrides[trusted_scope] = unauthorized
    with TestClient(app) as client:
        assert client.post("/api/v1/tasks").status_code == 401
        assert not calls
        app.dependency_overrides[trusted_scope] = lambda: gateway_scope
        assert client.post("/api/v1/tasks").status_code == 503
        assert calls == [gateway_scope]
        assert client.post("/api/v1/tasks/id/cancel").status_code == 200
        assert calls == [gateway_scope]


class LocalLedger(BudgetLedger):
    @contextmanager
    def _transaction(self):
        now = datetime.now(UTC)
        with self.engine.begin() as connection:
            yield connection, now, now.date()


@pytest.fixture
def local_ledger():
    engine = sa.create_engine("sqlite://").execution_options(
        schema_translate_map={"platform": None}
    )
    model_calls.create(engine)
    yield LocalLedger(engine)
    engine.dispose()


def reserve(ledger, scope, **updates):
    return ledger.reserve(
        scope,
        **(
            {
                "request_sha256": "a" * 64,
                "profile_sha256": "b" * 64,
                "estimated_micro": 100,
            }
            | updates
        ),
    )


def test_model_capacity_reserves_before_transport_and_settlement_releases(
    local_ledger, gateway_scope
):
    ledger = local_ledger
    first, second = reserve(ledger, gateway_scope), reserve(ledger, gateway_scope)
    callbacks = []
    with pytest.raises(ModelError) as error:
        reserve(ledger, gateway_scope, on_reserved=lambda *args: callbacks.append(args))
    assert error.value.code == "model_capacity_exceeded"
    assert error.value.details == {"admission_refused": True, "dispatched": False}
    assert not callbacks and ledger.snapshot()["inflight_count"] == 2
    assert ledger.snapshot()["total_actual_micro"] == 0
    ledger.settle(first, actual_micro=0)
    third = reserve(ledger, gateway_scope)
    assert third not in {first, second} and ledger.snapshot()["inflight_count"] == 2
    assert ledger.snapshot()["total_limit_micro"] == TOTAL_LIMIT_MICRO == 100_000_000
    assert ledger.snapshot()["daily_limit_micro"] == DAILY_LIMIT_MICRO == 10_000_000


@pytest.mark.parametrize("blocker", ["uncertain", "stale", "money"])
def test_financial_blockers_keep_priority_over_model_capacity(local_ledger, gateway_scope, blocker):
    ids = [reserve(local_ledger, gateway_scope) for _ in range(2)]
    if blocker == "uncertain":
        local_ledger.settle(ids[0], code="model_timeout")
    elif blocker == "stale":
        with local_ledger.engine.begin() as connection:
            connection.execute(
                sa.update(model_calls).values(created_at=datetime.now(UTC) - timedelta(seconds=301))
            )
    amount = DAILY_LIMIT_MICRO if blocker == "money" else 1
    with pytest.raises(ModelError) as error:
        reserve(local_ledger, gateway_scope, estimated_micro=amount)
    assert error.value.code == (
        "model_budget_exhausted" if blocker == "money" else "model_budget_uncertain"
    )


@pytest.mark.parametrize(
    "counts,allowed", [((1, 1, 0), True), ((2, 0, 0), False), ((1, 1, 1), False)]
)
def test_execution_counts_are_shared_and_pending_claim_is_reserved(monkeypatch, counts, allowed):
    captured = []

    class Connection:
        def execute(self, statement, parameters=None):
            captured.append((str(statement), parameters))
            return SimpleNamespace(one=lambda: counts)

    query_id = uuid4()
    assert policy.execution_available_tx(Connection(), "p", "org", query_id) is allowed
    assert "pg_advisory_xact_lock" in captured[0][0]
    assert "EXISTS" in captured[1][0] and "task_dispatches" in captured[1][0]
    assert "clock_timestamp()" in captured[1][0] and "FOR UPDATE" not in captured[1][0]


def test_queue_capacity_does_not_burn_delivery_count_or_deadline(monkeypatch):
    from test_task_store import _fake

    store, job, row, writes, now = _fake(
        {
            "principal_id": "p",
            "org_id": "org",
            "deadline": datetime.now(UTC) + timedelta(seconds=100),
        },
        {"delivery_count": 2},
    )
    store.engine = SimpleNamespace(_datapilot_governance_enabled=True)
    original = dict(job)
    monkeypatch.setattr(policy, "execution_available_tx", lambda *args: False)
    result = store.take(row["dispatch_id"], uuid4())
    assert result == {"action": "capacity", "code": "task_execution_capacity"}
    assert row["delivery_count"] == 2 and row["claim_version"] == 0
    assert row["available_at"] > now and row["publish_after"] == row["available_at"]
    assert job == original


@pytest.mark.parametrize("code", ["model_capacity_exceeded", "task_execution_capacity"])
def test_backpressure_after_claim_refunds_only_delivery_attempt(code):
    from test_task_store import _fake

    store, job, row, _, _ = _fake({"status": "suspended"})
    claimed = store.take(row["dispatch_id"], uuid4())
    original = dict(job)
    assert row["delivery_count"] == 1
    store.defer(claimed["token"], code)
    assert row["status"] == "pending" and row["delivery_count"] == 0
    assert job == original


def test_worker_acks_durable_capacity_deferral_without_running_graph(gateway_scope):
    from test_task_worker import dependencies

    worker, store, broker, service, events = dependencies(gateway_scope)
    store.action = "capacity"
    anyio.run(worker.process_message, "1-0", str(uuid4()))
    assert broker.acks == 1
    assert not any(event[0] == "resume" for event in events)


@pytest.mark.parametrize("kind", ["business", "dispatch"])
def test_capacity_renewal_rechecks_expiry_after_waiting_for_shared_lock(monkeypatch, kind):
    from datapilot.recovery.store import JobStore

    events = []

    @contextmanager
    def transaction():
        yield None

    def checked(*args, **kwargs):
        if events == ["checked", "capacity_lock"]:
            raise SemanticError("lease_expired_during_wait", "expired", status=409)
        events.append("checked")
        return None, {}, datetime.now(UTC)

    monkeypatch.setattr(policy, "lock_capacity", lambda *args: events.append("capacity_lock"))
    if kind == "business":
        store = JobStore(SimpleNamespace(_datapilot_governance_enabled=True))
        store._transaction = transaction
        store._checked = checked
        action = partial(store.renew, object())
    else:
        from test_task_store import _fake

        store, _, row, _, _ = _fake()
        claimed = store.take(row["dispatch_id"], uuid4())
        store.engine = SimpleNamespace(_datapilot_governance_enabled=True)
        store._checked_dispatch = checked
        action = partial(store.renew, claimed["token"])
    with pytest.raises(SemanticError) as error:
        action()
    assert error.value.code == "lease_expired_during_wait"
    assert events == ["checked", "capacity_lock"]


@pytest.mark.parametrize(
    "counts,allowed",
    [((31, 15, 7), True), ((32, 0, 0), False), ((16, 16, 0), False), ((8, 8, 8), False)],
)
def test_outstanding_task_cap_covers_global_organization_and_principal(
    counts, allowed, gateway_scope
):
    class Connection:
        def execute(self, statement, parameters=None):
            return SimpleNamespace(one=lambda: counts)

    if allowed:
        policy.admit_new_task_tx(Connection(), gateway_scope, uuid4())
    else:
        with pytest.raises(SemanticError) as error:
            policy.admit_new_task_tx(Connection(), gateway_scope, uuid4())
        assert error.value.code == "task_outstanding_limit" and error.value.status == 429


def test_runtime_capacity_pauses_unbound_operation_and_reuses_count(monkeypatch, gateway_scope):
    from datapilot.analysis.plans import PlanState, TaskInput
    from datapilot.semantic.catalog import PUBLISHED_SHA256, load_catalog

    catalog = load_catalog()
    runner = object.__new__(DurableRuntime)
    runner.scope, runner.catalog = gateway_scope, catalog
    runner.body = TaskInput(question="分析净销售额", reference_date="2026-10-23")
    runner.settings, runner.engine, runner.limits = None, None, runner.body.limits
    runner.token, runner.vault = object(), SimpleNamespace(seal=lambda *args, **kwargs: "cipher")
    runner.model_state_uncertain = False
    runner.identifier = str(uuid4())
    facts = {"operation": None, "count": 0, "provider_calls": 0, "reclaims": 0, "receipt": None}

    async def noop(*args, **kwargs):
        return None

    def begin(token, key, kind, signature, reservation):
        created = facts["operation"] is None
        if created:
            facts["count"] += 1
            facts["reservation"] = reservation
            facts["operation"] = {"model_call_id": None, "encrypted_result": None}
        return {**facts["operation"], "created": created}

    def reclaim(*args):
        assert facts["operation"]["model_call_id"] is None
        facts["reclaims"] += 1

    runner.store = SimpleNamespace(begin_operation=begin, reclaim_unreserved_model=reclaim)
    runner.check_cancelled = runner.refresh = runner.fault_point = runner._authorize = (
        runner._event
    ) = noop
    runner.model_context = lambda *args: {}
    runner._adopt = lambda adapter: adopt()

    async def adopt():
        return facts["receipt"]

    class Adapter:
        def __init__(self, *args):
            pass

        def read_receipt(self):
            return (
                {"model_call_id": facts["operation"]["model_call_id"]} if facts["receipt"] else None
            )

    class Model:
        def __init__(self):
            self.full = True

        def plan(self, *args, **kwargs):
            if self.full:
                raise ModelError(
                    "model_capacity_exceeded",
                    "full",
                    status=429,
                    details={"admission_refused": True, "dispatched": False},
                )
            facts["provider_calls"] += 1
            call_id = str(uuid4())
            facts["operation"]["model_call_id"] = call_id
            facts["receipt"] = {
                "receipt": {"model_call_id": call_id},
                "proposal": {
                    "outcome": "clarify",
                    "steps": [],
                    "clarification": "请明确范围",
                },
            }

    monkeypatch.setattr("datapilot.recovery.runtime.RecoveryModelReceipt", Adapter)
    runner.model = Model()
    state = PlanState(
        query_id=runner.identifier,
        scope_sha256="a" * 64,
        catalog_sha256=PUBLISHED_SHA256[catalog.version],
    )

    async def scenario():
        with pytest.raises(RecoveryInterrupted) as error:
            await runner.propose(state, initial=True)
        assert error.value.code == "model_capacity_exceeded" and not error.value.blocked
        assert facts["count"] == 1 and facts["provider_calls"] == 0
        assert facts["operation"]["model_call_id"] is None
        assert not runner.model_state_uncertain
        runner.model.full = False
        result = await runner.propose(state, initial=True)
        assert result["status"] == "clarification_required"
        assert facts["count"] == 1 and facts["provider_calls"] == 1
        # Replaying a saved receipt performs no second provider dispatch.
        await runner.propose(state, initial=True)
        assert facts["provider_calls"] == 1

    anyio.run(scenario)


def verify_governance_redis(client, base_prefix, scope):
    """Explicit real-Redis proof; only expiring UUID namespaces, no flush/delete."""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    prefix = base_prefix + "proof-" + uuid4().hex + ":"
    limiter = AdmissionLimiter(client, prefix)
    barrier = Barrier(8)

    def invoke(index):
        barrier.wait(timeout=15)
        try:
            limiter.check(scope)
            return "allowed"
        except SemanticError as error:
            assert error.code == "analysis_rate_limited", error.code
            return error.code

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(invoke, range(8)))
    assert results.count("allowed") == 4 and results.count("analysis_rate_limited") == 4
    global_key = prefix + "global"
    org_key = prefix + "org:" + digest([scope.org_id])
    before = client.hmget(global_key, "tokens", "at")
    with pytest.raises(SemanticError) as error:
        limiter.check(scope)
    assert error.value.code == "analysis_rate_limited"
    assert client.hmget(global_key, "tokens", "at") == before
    before_org = client.hmget(org_key, "tokens", "at")
    second = scope.model_copy(update={"principal_id": "gov22-second-" + uuid4().hex[:16]})
    limiter.check(second)
    limiter.check(second)
    with pytest.raises(SemanticError) as error:
        limiter.check(second)
    assert error.value.code == "analysis_rate_limited"
    # Rejection at organization scope has also left global tokens unchanged.
    global_after_org = client.hmget(global_key, "tokens", "at")
    fresh = scope.model_copy(update={"principal_id": "gov22-third-" + uuid4().hex[:16]})
    with pytest.raises(SemanticError):
        limiter.check(fresh)
    assert client.hmget(global_key, "tokens", "at") == global_after_org
    assert before_org != client.hmget(org_key, "tokens", "at")

    other_org = "gov22-other-" + uuid4().hex[:16]
    for index in range(2):
        identity = scope.model_copy(
            update={"principal_id": f"gov22-other-{index}", "org_id": other_org}
        )
        for _ in range(3):
            limiter.check(identity)
    global_before = client.hmget(global_key, "tokens", "at")
    with pytest.raises(SemanticError) as error:
        limiter.check(
            scope.model_copy(update={"principal_id": "gov22-fresh", "org_id": "gov22-fresh"})
        )
    assert error.value.code == "analysis_rate_limited"
    assert client.hmget(global_key, "tokens", "at") == global_before

    # A governance credential must not read queue/cache keys or execute SET.
    for command in (
        lambda: client.eval(
            "return redis.call('HMGET', KEYS[1], 'tokens')", 1, "datapilot:tasks:v1:datapilot"
        ),
        lambda: client.eval(
            "return redis.call('HMGET', KEYS[1], 'tokens')",
            1,
            "datapilot:query-cache:v1:datapilot:forbidden",
        ),
        lambda: client.set(prefix + "forbidden", b"forbidden"),
    ):
        try:
            command()
        except Exception as exc:
            from redis.exceptions import NoPermissionError, ResponseError

            assert isinstance(exc, (NoPermissionError, ResponseError))
        else:
            raise AssertionError("governance Redis ACL permitted an unauthorized command/key")
    return {
        "namespace": prefix,
        "requests_racing": 8,
        "principal_allowed": 4,
        "principal_refused": 4,
        "organization_burst": 6,
        "global_burst": 12,
        "rejection_deducts_no_other_bucket": True,
        "isolated_expiring_keys": True,
        "queue_cache_and_set_acl_denied": True,
    }
