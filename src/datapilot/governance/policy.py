"""Bounded PostgreSQL capacity using existing durable jobs, never Redis counters.

All participants acquire their job/parent/dispatch locks before this advisory
lock. The count is an ordinary MVCC read: it never waits for another job lock.
The lock is held until commit, so the next READ COMMITTED count sees the claim.
"""

import sqlalchemy as sa

from datapilot.persistence.schema_recovery import analysis_jobs as jobs
from datapilot.persistence.schema_tasks import task_dispatches as dispatches
from datapilot.semantic.errors import SemanticError

OUTSTANDING_LIMITS = (32, 16, 8)
EXECUTION_LIMITS = (2, 2, 1)
CAPACITY_LOCK = 0x4450474F56434150
CAPACITY_RETRY_SECONDS = 1
OUTSTANDING_STATES = ("ready", "running", "suspended", "blocked")


def enabled(engine):
    return getattr(engine, "_datapilot_governance_enabled", False) is True


def lock_capacity(connection):
    connection.execute(sa.text("SELECT pg_advisory_xact_lock(:key)"), {"key": CAPACITY_LOCK})


def _counts(connection, principal_id, org_id, condition, *, exclude_query_id):
    owned_org = jobs.c.org_id == org_id
    owned_principal = sa.and_(owned_org, jobs.c.principal_id == principal_id)
    statement = sa.select(
        sa.func.count(),
        sa.func.count().filter(owned_org),
        sa.func.count().filter(owned_principal),
    ).where(condition, jobs.c.query_id != exclude_query_id)
    return tuple(int(n) for n in connection.execute(statement).one())


def admit_new_task_tx(connection, scope, query_id):
    """Called after new rows and followup locks, before commit; replays bypass it."""
    lock_capacity(connection)
    counts = _counts(
        connection,
        scope.principal_id,
        scope.org_id,
        jobs.c.status.in_(OUTSTANDING_STATES),
        exclude_query_id=query_id,
    )
    if any(count >= limit for count, limit in zip(counts, OUTSTANDING_LIMITS, strict=True)):
        raise SemanticError(
            "task_outstanding_limit",
            "待处理任务已达容量上限，请稍后重试",
            status=429,
            details={"retry_after_seconds": CAPACITY_RETRY_SECONDS},
        )


def execution_available_tx(connection, principal_id, org_id, query_id):
    """Count live business leases OR dispatch reservations, excluding this job.

    Queue take reserves capacity before incrementing delivery_count. Claim converts
    that same reservation to a business lease; correlated EXISTS avoids double count.
    Expired dispatches/business leases are recoverable under their existing fences.
    """
    lock_capacity(connection)
    now = sa.func.clock_timestamp()
    live_dispatch = sa.exists().where(
        dispatches.c.query_id == jobs.c.query_id,
        dispatches.c.status == "processing",
        dispatches.c.lease_until > now,
    )
    live_business = sa.and_(jobs.c.status == "running", jobs.c.lease_until > now)
    condition = sa.and_(jobs.c.status.in_(OUTSTANDING_STATES), sa.or_(live_business, live_dispatch))
    counts = _counts(
        connection,
        principal_id,
        org_id,
        condition,
        exclude_query_id=query_id,
    )
    return all(count < limit for count, limit in zip(counts, EXECUTION_LIMITS, strict=True))


def claim_execution_tx(connection, scope, query_id):
    if not execution_available_tx(connection, scope.principal_id, scope.org_id, query_id):
        raise SemanticError(
            "task_execution_capacity",
            "分析执行容量已满，任务等待后继续",
            status=429,
            details={"retry_after_seconds": CAPACITY_RETRY_SECONDS},
        )
