"""Explicit isolated PG acceptance helper. Never imports the resetting PG fixture.

The formal verifier supplies engines for the pre-migrated datapilot_perf22 DB.
Only UUID-bound synthetic rows are appended; task history is cancelled/finalized
and simulated financial reservations settle to zero. No model HTTP is performed.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
import sqlalchemy as sa

from datapilot.model.budget import BudgetLedger
from datapilot.model.errors import ModelError
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope
from datapilot.tasks.control import InteractiveStore, cancelled_result


def _check_database(connection):
    if connection.scalar(sa.text("SELECT current_database()")) != "datapilot_perf22":
        raise ValueError("governance acceptance requires the isolated datapilot_perf22 database")


def test_governance_acceptance_refuses_main_and_shared_test_database():
    class Connection:
        def __init__(self, name):
            self.name = name

        def scalar(self, statement):
            return self.name

    for name in ("datapilot", "datapilot_test", "postgres", "other_perf22"):
        with pytest.raises(ValueError):
            _check_database(Connection(name))
    _check_database(Connection("datapilot_perf22"))


def verify_governance_postgres(owner_engine, app_engine):
    """Return bounded cross-session evidence; caller owns persistence of the result."""
    for engine in (owner_engine, app_engine):
        with engine.connect() as connection:
            _check_database(connection)
    previous = getattr(app_engine, "_datapilot_governance_enabled", None)
    app_engine._datapilot_governance_enabled = True
    store = InteractiveStore(app_engine)
    proof_id = uuid4().hex
    created, claim_tokens, simulated_calls = [], {}, []
    report = {
        "proof_id": proof_id,
        "database": "datapilot_perf22",
        "provider_http_calls": 0,
        "simulated_financial_actual_micro_cny": 0,
        "main_database_touched": False,
        "existing_rows_deleted": False,
        "limits": {"outstanding": [32, 16, 8], "execution": [2, 2, 1], "model_inflight": 2},
    }

    def scope(principal, org):
        return TrustedScope(
            principal_id=f"gov22-{proof_id[:16]}-{principal}",
            org_id=f"gov22-{proof_id[:16]}-{org}",
            label="第22课隔离容量验证",
            metric_ids=frozenset({"net_sales"}),
            dimension_ids=frozenset({"channel"}),
        )

    scopes = {
        name: scope(name, org)
        for name, org in (
            ("a", "org-a"),
            ("b", "org-a"),
            ("c", "org-a"),
            ("d", "org-b"),
            ("e", "org-c"),
            ("f", "org-d"),
            ("g", "org-e"),
        )
    }

    def create_one(identity, *, idem=None):
        key = idem or digest(str(uuid4()))
        job = store.create_or_get(
            identity,
            key,
            "a" * 64,
            {"mode": "intent", "reference_date": "2026-10-23", "proof_id": proof_id},
            "synthetic-governance-ciphertext-not-decrypted",
            {},
            store.data_version(),
        )
        if job["created"]:
            created.append((job, identity))
        return job

    def race_create(identities):
        barrier = Barrier(len(identities))

        def invoke(identity):
            barrier.wait(timeout=15)
            try:
                return create_one(identity)
            except SemanticError as error:
                assert error.code == "task_outstanding_limit", error.code
                return error.code

        with ThreadPoolExecutor(max_workers=len(identities)) as pool:
            return list(pool.map(invoke, identities))

    def dispatch(job):
        # The public DTO intentionally omits claim/worker tokens. This trusted
        # verifier reads only the generated task's private dispatch row.
        with app_engine.connect() as connection:
            row = (
                connection.execute(
                    sa.select(task_dispatches)
                    .where(
                        task_dispatches.c.query_id == job["query_id"],
                    )
                    .order_by(task_dispatches.c.generation.desc())
                    .limit(1)
                )
                .mappings()
                .one()
            )
            return dict(row)

    def cancel_own_rows():
        for job, identity in created:
            current = store.get(job["query_id"], identity)
            if current["status"] in {"completed", "failed", "cancelled"}:
                continue
            store.request_cancel(job["query_id"], identity)
            current = store.get(job["query_id"], identity)
            if current["status"] == "running":
                token = claim_tokens[job["query_id"]]
                store.finalize(token, identity, cancelled_result(job["query_id"]))
                # Finalization owns business truth; transport history is settled separately.
                row = dispatch(job)
                if row is not None and row["status"] == "processing":
                    store.finish(
                        {key: row[key] for key in ("dispatch_id", "worker_id", "claim_version")}
                    )

    try:
        # No test rewrites another test's capacity facts to obtain a clean slate.
        with app_engine.connect() as connection:
            live = connection.scalar(
                sa.select(sa.func.count())
                .select_from(analysis_jobs)
                .where(
                    analysis_jobs.c.status.in_(("ready", "running", "suspended", "blocked")),
                )
            )
        if live:
            raise AssertionError("isolated governance proof requires no outstanding unrelated work")

        principal_race = race_create([scopes["a"]] * 10)
        accepted = [row for row in principal_race if isinstance(row, dict)]
        assert len(accepted) == 8 and principal_race.count("task_outstanding_limit") == 2
        report["principal_capacity_race"] = {"attempts": 10, "accepted": 8, "rejected": 2}
        replay = create_one(scopes["a"], idem=accepted[0]["idem_sha256"])
        assert not replay["created"] and replay["query_id"] == accepted[0]["query_id"]
        report["idempotent_replay_at_capacity"] = True

        organization_race = race_create([scopes["b"]] * 5 + [scopes["c"]] * 5)
        assert sum(isinstance(row, dict) for row in organization_race) == 8
        assert organization_race.count("task_outstanding_limit") == 2
        report["organization_capacity_race"] = {"attempts": 10, "accepted": 8, "rejected": 2}
        for _ in range(8):
            create_one(scopes["d"])
        for _ in range(7):
            create_one(scopes["e"])
        global_race = race_create([scopes["f"], scopes["g"]])
        assert sum(isinstance(row, dict) for row in global_race) == 1
        assert global_race.count("task_outstanding_limit") == 1
        assert len(created) == 32
        report["global_capacity_race"] = {
            "existing": 31,
            "attempts": 2,
            "accepted": 1,
            "rejected": 1,
        }

        # Queue claim reserves a slot before the graph has obtained its business lease.
        a_jobs = [row for row, identity in created if identity == scopes["a"]]
        first = store.take(dispatch(a_jobs[0])["dispatch_id"], uuid4())
        assert first["action"] == "execute"
        second_id = dispatch(a_jobs[1])["dispatch_id"]
        before = dispatch(a_jobs[1])
        refused = store.take(second_id, uuid4())
        after = dispatch(a_jobs[1])
        assert refused["action"] == "capacity"
        assert before["delivery_count"] == after["delivery_count"] == 0
        assert before["claim_version"] == after["claim_version"] == 0
        assert store.get(a_jobs[1]["query_id"], scopes["a"])["deadline"] == a_jobs[1]["deadline"]
        claimed = store.claim(
            a_jobs[0]["query_id"],
            scopes["a"],
            a_jobs[0]["binding_sha256"],
            a_jobs[0]["data_version"],
        )
        claim_tokens[a_jobs[0]["query_id"]] = claimed["token"]
        with pytest.raises(SemanticError) as error:
            store.claim(
                a_jobs[1]["query_id"],
                scopes["a"],
                a_jobs[1]["binding_sha256"],
                a_jobs[1]["data_version"],
            )
        assert error.value.code == "task_execution_capacity"
        report["dispatch_reserves_before_graph"] = True
        report["capacity_does_not_burn_delivery_or_reset_deadline"] = True
        store.request_cancel(a_jobs[0]["query_id"], scopes["a"])
        store.finalize(claimed["token"], scopes["a"], cancelled_result(a_jobs[0]["query_id"]))
        store.finish(first["token"])

        # Three independent sessions race on the two global execution slots.
        candidates = [
            next((row, identity) for row, identity in created if identity == scopes[name])
            for name in (
                "d",
                "e",
                "f" if any(identity == scopes["f"] for _, identity in created) else "g",
            )
        ]
        barrier = Barrier(3)

        def take_candidate(candidate):
            job, identity = candidate
            barrier.wait(timeout=15)
            return store.take(dispatch(job)["dispatch_id"], uuid4())

        with ThreadPoolExecutor(max_workers=3) as pool:
            results = list(pool.map(take_candidate, candidates))
        assert sum(result["action"] == "execute" for result in results) == 2
        assert sum(result["action"] == "capacity" for result in results) == 1
        active = []
        for (job, identity), result in zip(candidates, results, strict=True):
            if result["action"] == "execute":
                claimed = store.claim(
                    job["query_id"], identity, job["binding_sha256"], job["data_version"]
                )
                claim_tokens[job["query_id"]] = claimed["token"]
                active.append((job, identity, result["token"]))
        report["global_execution_race"] = {"attempts": 3, "accepted": 2, "deferred": 1}

        # An expired owner cannot retain capacity or use its stale fence.
        expired_job, expired_scope, expired_dispatch = active[0]
        with owner_engine.begin() as connection:
            _check_database(connection)
            expired = datetime.now(UTC) - timedelta(seconds=1)
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == expired_job["query_id"])
                .values(lease_until=expired)
            )
            connection.execute(
                sa.update(task_dispatches)
                .where(task_dispatches.c.dispatch_id == expired_dispatch["dispatch_id"])
                .values(lease_until=expired)
            )
        replacement = a_jobs[2]
        takeover = store.take(dispatch(replacement)["dispatch_id"], uuid4())
        assert takeover["action"] == "execute"
        replacement_claim = store.claim(
            replacement["query_id"],
            scopes["a"],
            replacement["binding_sha256"],
            replacement["data_version"],
        )
        claim_tokens[replacement["query_id"]] = replacement_claim["token"]
        with pytest.raises(SemanticError) as error:
            store.renew(claim_tokens[expired_job["query_id"]])
        assert error.value.code == "recovery_lease_lost"
        report["expired_capacity_recovered_old_fence_rejected"] = True

        # This database contains only simulated zero-cost ledger facts.
        ledger, barrier = BudgetLedger(app_engine), Barrier(3)

        def reserve_model(index):
            barrier.wait(timeout=15)
            try:
                identifier = ledger.reserve(
                    scopes["a"],
                    request_sha256=digest([proof_id, index]),
                    profile_sha256=digest("synthetic-no-http"),
                    estimated_micro=1,
                )
                simulated_calls.append(identifier)
                return identifier
            except ModelError as error:
                assert error.code == "model_capacity_exceeded", error.code
                return error.code

        with ThreadPoolExecutor(max_workers=3) as pool:
            financial = list(pool.map(reserve_model, range(3)))
        assert len(simulated_calls) == 2 and financial.count("model_capacity_exceeded") == 1
        for identifier in simulated_calls:
            ledger.settle(identifier, actual_micro=0, code="synthetic_no_http")
        report["global_model_capacity_race"] = {
            "attempts": 3,
            "reserved": 2,
            "refused_before_http": 1,
        }
        report["synthetic_model_call_ids"] = [str(identifier) for identifier in simulated_calls]
    finally:
        # Append terminal facts instead of deleting immutable histories.
        try:
            cancel_own_rows()
            for identifier in simulated_calls:
                with app_engine.connect() as connection:
                    row = connection.execute(
                        sa.select(model_calls.c.state).where(model_calls.c.call_id == identifier)
                    ).scalar_one()
                if row != "settled":
                    BudgetLedger(app_engine).settle(
                        identifier, actual_micro=0, code="synthetic_no_http"
                    )
        finally:
            if previous is None:
                del app_engine._datapilot_governance_enabled
            else:
                app_engine._datapilot_governance_enabled = previous
    report["synthetic_task_ids"] = [str(job["query_id"]) for job, _ in created]
    report["all_synthetic_tasks_terminal"] = all(
        store.get(job["query_id"], identity)["status"] == "cancelled" for job, identity in created
    )
    assert report["all_synthetic_tasks_terminal"]
    return report
