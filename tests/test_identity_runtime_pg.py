"""Non-destructive real PostgreSQL runtime gates; no provider or Redis calls.

Only uniquely named accounts/jobs/model facts are added. The imported identity
fixture upgrades the existing isolated database and never resets its datasets.
Run these three cases serially with the other PostgreSQL acceptance checks.
"""

from types import SimpleNamespace
from uuid import uuid4

import pytest
import sqlalchemy as sa
from test_identity_store import postgres as postgres

from datapilot.identity.models import IdentityError
from datapilot.identity.store import IdentityStore
from datapilot.model.budget import BudgetLedger
from datapilot.persistence.schema_model import model_calls
from datapilot.recovery.crypto import Vault
from datapilot.recovery.model import RecoveryModelReceipt
from datapilot.recovery.store import JobStore
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.worker import TaskWorker

pytestmark = pytest.mark.postgres
FIRST_RESERVATION = 9_000
UNSENT_RESERVATION = 6_000
SIMULATED_ACTUAL = 250


@pytest.fixture
def runtime_job(postgres, gateway_scope, tmp_path, monkeypatch):
    engine = postgres["engines"]["app"]
    monkeypatch.setattr(engine, "_datapilot_auth_mode", "database", raising=False)
    # begin_operation holds a job transaction while its identity admission opens
    # another connection; use the supported runtime pool, never a one-slot pool.
    assert engine.pool.size() >= 2
    identities = IdentityStore(engine)
    username = "runtime-pg-" + uuid4().hex[:16]
    scope = gateway_scope.model_copy(update={"principal_id": username})
    identities.create_organization(scope.org_id, "参考组织")
    identities.create_user(username, "runtime-pg-password-very-long")
    identities.grant(username, scope, "analyst")
    vault = Vault.prepare(tmp_path)
    jobs = JobStore(engine)
    version = jobs.data_version()
    binding = {"mode": "intent", "reference_date": "2026-10-23", "test_nonce": uuid4().hex}
    created = jobs.create_or_get(
        scope,
        digest(["runtime-pg-idempotency", uuid4().hex]),
        digest(["runtime-pg-request", username]),
        binding,
        vault.seal({"synthetic": True}, binding={"test": "identity-runtime"}),
        {},
        version,
    )
    claimed = jobs.claim(str(created["query_id"]), scope, digest(binding), version)
    rig = SimpleNamespace(
        engine=engine,
        identities=identities,
        username=username,
        scope=scope,
        jobs=jobs,
        token=claimed["token"],
        vault=vault,
        job=created,
    )
    try:
        yield rig
    finally:
        # Retain unique evidence rows; merely release this test's live lease.
        try:
            jobs.suspend(rig.token, "identity_pg_verified")
        except SemanticError:
            pass


def _counters(rig):
    job = rig.jobs.get(str(rig.token.query_id), rig.scope)
    return {key: job[key] for key in ("model_count", "tool_count", "reserved_micro", "cost_micro")}


def _seed_already_dispatched_call(rig, op_key, input_sha):
    """Simulate the provider-send boundary using a real reserved/bound SQL fact.

    This seed deliberately avoids global budget admission, whose pre-existing
    unresolved test records are unrelated to identity revocation. Settlement,
    encrypted receipt persistence, and business adoption use production classes.
    No HTTP request or actual charge occurs.
    """
    call_id = uuid4()
    with rig.jobs.tx(rig.token) as connection:
        connection.execute(
            sa.insert(model_calls).values(
                call_id=call_id,
                principal_id=rig.scope.principal_id,
                org_id=rig.scope.org_id,
                scope_sha256=digest(rig.scope),
                request_sha256=input_sha,
                profile_sha256=digest({"profile": "synthetic-identity-runtime-pg"}),
                estimated_micro=FIRST_RESERVATION,
                business_day=connection.scalar(sa.select(sa.func.current_date())),
            )
        )
        rig.jobs.bind_model_call_tx(connection, rig.token, op_key, call_id)
    adapter = RecoveryModelReceipt(rig.jobs, rig.token, rig.vault, op_key, input_sha)
    return call_id, adapter


@pytest.mark.parametrize("revocation", ["remove_member", "viewer_same_scope"])
def test_revocation_blocks_new_work_but_keeps_financial_receipt_settlement(runtime_job, revocation):
    rig = runtime_job
    completed_key, unsent_key = "model:accepted-before-revoke", "model:unsent-before-revoke"
    completed_sha, unsent_sha = digest({"op": completed_key}), digest({"op": unsent_key})
    first = rig.jobs.begin_operation(
        rig.token, completed_key, "model", completed_sha, FIRST_RESERVATION
    )
    assert first["created"]
    call_id, adapter = _seed_already_dispatched_call(rig, completed_key, completed_sha)
    assert rig.jobs.begin_operation(rig.token, unsent_key, "model", unsent_sha, UNSENT_RESERVATION)[
        "created"
    ]
    before = _counters(rig)
    operations_before = rig.jobs.operations(rig.token)
    assert before == {
        "model_count": 2,
        "tool_count": 0,
        "reserved_micro": FIRST_RESERVATION + UNSENT_RESERVATION,
        "cost_micro": 0,
    }
    if revocation == "remove_member":
        rig.identities.remove_membership(rig.username, rig.scope.org_id)
    else:
        rig.identities.grant(rig.username, rig.scope, "viewer")
        current = rig.identities.authorize_scope(rig.scope, action="read")
        assert current.role == "viewer"
        assert digest(current.scope) == digest(rig.scope)

    with pytest.raises(SemanticError) as denied_new:
        rig.jobs.begin_operation(
            rig.token, "model:after-revoke", "model", digest({"op": "new"}), 1_000
        )
    assert denied_new.value.status == 403
    with pytest.raises(SemanticError) as denied_reclaim:
        rig.jobs.reclaim_unreserved_model(rig.token, unsent_key, unsent_sha)
    assert denied_reclaim.value.status == 403
    assert _counters(rig) == before
    assert rig.jobs.operations(rig.token) == operations_before

    payload = {
        "result": {
            "proposal": {"outcome": "clarify", "steps": [], "clarification": "合成回执测试"},
            "validation": {},
            "execution_status": "proposed_not_executed",
            "receipt": {"model_call_id": str(call_id), "cost_micro_cny": SIMULATED_ACTUAL},
        }
    }

    def persist_receipt(connection, settlement):
        adapter.on_settled(connection, settlement, payload)

    settlement = BudgetLedger(rig.engine).settle(
        call_id,
        actual_micro=SIMULATED_ACTUAL,
        input_tokens=100,
        output_tokens=50,
        on_settled=persist_receipt,
    )
    assert settlement["state"] == "settled"
    receipt = adapter.read_receipt()
    assert receipt["payload"] == payload
    assert adapter.cached() == payload["result"]
    finished = rig.jobs.finish_operation(
        rig.token,
        completed_key,
        receipt["encrypted_result"],
        metadata={"model_call_id": str(call_id)},
        cost_micro=SIMULATED_ACTUAL,
    )
    assert finished["status"] == "succeeded"
    assert _counters(rig) == {
        "model_count": 2,
        "tool_count": 0,
        "reserved_micro": UNSENT_RESERVATION,
        "cost_micro": SIMULATED_ACTUAL,
    }
    # A completion replay consumes neither another reservation nor another charge.
    rig.jobs.finish_operation(
        rig.token,
        completed_key,
        receipt["encrypted_result"],
        metadata={"model_call_id": str(call_id)},
        cost_micro=SIMULATED_ACTUAL,
    )
    assert _counters(rig)["cost_micro"] == SIMULATED_ACTUAL


def test_worker_rechecks_same_scope_role_and_is_independent_of_login_session(runtime_job):
    rig = runtime_job
    session = rig.identities.login(rig.username, "runtime-pg-password-very-long")
    rig.identities.logout(session.token.get_secret_value())
    with pytest.raises(IdentityError):
        rig.identities.authenticate(session.token.get_secret_value())
    worker = TaskWorker(SimpleNamespace(auth_mode="database"), rig.jobs, None, None)
    assert worker._scope(rig.job) == rig.scope
    rig.identities.grant(rig.username, rig.scope, "viewer")
    current = rig.identities.authorize_scope(rig.scope, action="read")
    assert digest(current.scope) == rig.job["scope_sha256"]
    with pytest.raises(SemanticError) as denied:
        worker._scope(rig.job)
    assert denied.value.status == 403
    assert denied.value.code == "identity_forbidden"
