"""Transactional outbox: Redis delivery is a hint; PostgreSQL decides execution."""

import re
from datetime import timedelta
from uuid import UUID, uuid4

import sqlalchemy as sa

from datapilot.analysis.journal import CODE, _scope
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_tasks import task_dispatches as dispatches
from datapilot.recovery.store import TERMINAL, JobStore, LeaseToken
from datapilot.semantic.errors import SemanticError

ACTIVE = frozenset({"pending", "published", "processing"})
FINISHED = frozenset({"done", "blocked", "dead"})
LEASE_SECONDS = 40
MAX_DELIVERIES = 3
REPUBLISH_SECONDS = 30
REDIS_ID = re.compile(r"[0-9]+-[0-9]+\Z")


def _error(code, message, status=409):
    return SemanticError(code, message, status=status)


def _invalid():
    return _error("queue_invalid_input", "队列参数无效", 422)


def _id(value):
    try:
        if not isinstance(value, (str, UUID)):
            raise ValueError
        return value if isinstance(value, UUID) else UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise _invalid() from None


def _code(value):
    if not isinstance(value, str) or CODE.fullmatch(value) is None:
        raise _invalid()
    return value


def _token(value):
    if type(value) is not dict or value.keys() != {"dispatch_id", "worker_id", "claim_version"}:
        raise _invalid()
    if type(value["claim_version"]) is not int or value["claim_version"] <= 0:
        raise _invalid()
    return {**value, "dispatch_id": _id(value["dispatch_id"]), "worker_id": _id(value["worker_id"])}


def _live(row, now):
    return row["lease_until"] is not None and row["lease_until"] > now


class QueueStore(JobStore):
    """Private raw job rows never cross the scoped public status boundary.

    All mutators lock analysis_jobs first, then task_dispatches. Neither delivery
    retry nor explicit resume modifies business deadlines, bindings or counters.
    """

    queued_execution = True

    @staticmethod
    def _latest(connection, query_id):
        return (
            connection.execute(
                sa.select(dispatches)
                .where(dispatches.c.query_id == query_id)
                .order_by(dispatches.c.generation.desc())
                .limit(1)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )

    def _insert_dispatch(self, connection, row, generation):
        now = self._clock(connection)
        return dict(
            connection.execute(
                sa.insert(dispatches)
                .values(
                    dispatch_id=uuid4(),
                    query_id=row["query_id"],
                    generation=generation,
                    status="pending",
                    available_at=now,
                    publish_after=now,
                    created_at=now,
                    updated_at=now,
                )
                .returning(dispatches)
            )
            .mappings()
            .one()
        )

    def _on_created(self, connection, row, scope):
        self._insert_dispatch(connection, row, 1)

    def enqueue_existing(self, query_id, scope):
        query_id = _id(query_id)
        _scope(scope)
        with self._transaction() as connection:
            job = self._job(connection, query_id, scope)
            if job is None:
                raise _error("queue_not_found", "未找到当前身份可见的任务", 404)
            latest = self._latest(connection, query_id)
            if job["status"] in TERMINAL:
                return dict(latest) if latest is not None else None
            if job["status"] == "blocked":
                raise _error("queue_not_resumable", "任务已阻断，不能自动或手动重复入队")
            if latest is not None and latest["status"] in ACTIVE:
                return dict(latest)
            if job["status"] == "running" and _live(job, self._clock(connection)):
                raise _error("queue_job_busy", "任务仍持有有效业务租约")
            if self._epoch(connection) != job["data_version"]:
                raise _error("recovery_data_changed", "数据版本已变化，任务无法继续恢复")
            return self._insert_dispatch(
                connection, job, 1 if latest is None else latest["generation"] + 1
            )

    def ready(self, limit=20):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise _invalid()
        with self._transaction() as connection:
            now = self._clock(connection)
            rows = (
                connection.execute(
                    sa.select(dispatches)
                    .where(
                        dispatches.c.available_at <= now,
                        dispatches.c.publish_after <= now,
                        sa.or_(
                            dispatches.c.status.in_(("pending", "published")),
                            sa.and_(
                                dispatches.c.status == "processing", dispatches.c.lease_until <= now
                            ),
                        ),
                    )
                    .order_by(dispatches.c.publish_after, dispatches.c.created_at)
                    .limit(limit)
                )
                .mappings()
                .all()
            )
            return [dict(row) for row in rows]

    @staticmethod
    def _locked(connection, dispatch_id):
        query_id = connection.scalar(
            sa.select(dispatches.c.query_id).where(dispatches.c.dispatch_id == dispatch_id)
        )
        if query_id is None:
            return None, None
        job = (
            connection.execute(
                sa.select(analysis_jobs)
                .where(analysis_jobs.c.query_id == query_id)
                .with_for_update()
            )
            .mappings()
            .one()
        )
        row = (
            connection.execute(
                sa.select(dispatches)
                .where(dispatches.c.dispatch_id == dispatch_id)
                .with_for_update()
            )
            .mappings()
            .one()
        )
        return job, row

    @staticmethod
    def _update(connection, row, now, **values):
        return dict(
            connection.execute(
                sa.update(dispatches)
                .where(dispatches.c.dispatch_id == row["dispatch_id"])
                .values(updated_at=now, **values)
                .returning(dispatches)
            )
            .mappings()
            .one()
        )

    def published(self, dispatch_id, redis_id):
        dispatch_id = _id(dispatch_id)
        if (
            not isinstance(redis_id, str)
            or len(redis_id) > 128
            or REDIS_ID.fullmatch(redis_id) is None
        ):
            raise _invalid()
        with self._transaction() as connection:
            _, row = self._locked(connection, dispatch_id)
            now = self._clock(connection)
            if (
                row is None
                or row["status"] not in ACTIVE
                or row["available_at"] > now
                or (row["status"] == "processing" and _live(row, now))
            ):
                return False
            self._update(
                connection,
                row,
                now,
                status="processing" if row["status"] == "processing" else "published",
                redis_id=redis_id,
                publish_count=row["publish_count"] + 1,
                publish_after=now + timedelta(seconds=REPUBLISH_SECONDS),
            )
            return True

    def take(self, dispatch_id, worker_id):
        dispatch_id, worker_id = _id(dispatch_id), _id(worker_id)
        with self._transaction() as connection:
            job, row = self._locked(connection, dispatch_id)
            now = self._clock(connection)
            if row is None:
                return {"action": "ack", "code": "queue_not_found"}
            latest = self._latest(connection, row["query_id"])
            if row["status"] in FINISHED or latest["dispatch_id"] != dispatch_id:
                return {"action": "ack", "code": "queue_delivery_finished"}
            if job["status"] in TERMINAL or job["status"] == "blocked":
                state = "blocked" if job["status"] == "blocked" else "done"
                self._update(
                    connection,
                    row,
                    now,
                    status=state,
                    finished_at=now,
                    lease_until=None,
                    last_code="queue_business_finished",
                )
                return {"action": "ack", "code": "queue_business_finished"}
            if (
                (job["status"] == "running" and _live(job, now))
                or (row["status"] == "processing" and _live(row, now))
                or row["available_at"] > now
            ):
                return {"action": "busy", "code": "queue_busy"}
            if row["delivery_count"] >= MAX_DELIVERIES:
                self._update(
                    connection,
                    row,
                    now,
                    status="dead",
                    finished_at=now,
                    lease_until=None,
                    last_code="queue_delivery_limit",
                )
                return {"action": "ack", "code": "queue_delivery_limit"}
            from datapilot.governance import policy as governance

            if governance.enabled(self.engine) and not governance.execution_available_tx(
                connection,
                job["principal_id"],
                job["org_id"],
                job["query_id"],
            ):
                now = self._clock(connection)
                retry = now + timedelta(seconds=governance.CAPACITY_RETRY_SECONDS)
                self._update(
                    connection,
                    row,
                    now,
                    status="pending",
                    lease_until=None,
                    available_at=retry,
                    publish_after=retry,
                    last_code="task_execution_capacity",
                )
                return {"action": "capacity", "code": "task_execution_capacity"}
            now = self._clock(connection)
            row = self._update(
                connection,
                row,
                now,
                status="processing",
                worker_id=worker_id,
                claim_version=row["claim_version"] + 1,
                delivery_count=row["delivery_count"] + 1,
                lease_until=now + timedelta(seconds=LEASE_SECONDS),
            )
            token = {key: row[key] for key in ("dispatch_id", "worker_id", "claim_version")}
            return {"action": "execute", "token": token, "job": dict(job), "code": "ok"}

    def _checked_dispatch(self, connection, token):
        job, row = self._locked(connection, token["dispatch_id"])
        now = self._clock(connection)
        if (
            row is None
            or row["status"] != "processing"
            or not _live(row, now)
            or any(row[key] != token[key] for key in ("worker_id", "claim_version"))
        ):
            raise _error("queue_lease_lost", "队列执行租约已失效")
        return job, row, now

    def renew(self, token):
        if isinstance(token, LeaseToken):
            return super().renew(token)
        token = _token(token)
        with self._transaction() as connection:
            _, row, now = self._checked_dispatch(connection, token)
            from datapilot.governance import policy as governance

            if governance.enabled(self.engine):
                governance.lock_capacity(connection)
                _, row, now = self._checked_dispatch(connection, token)
            until = now + timedelta(seconds=LEASE_SECONDS)
            self._update(connection, row, now, lease_until=until)
            return {"lease_until": until}

    def _settle(self, token, code, *, reject=False):
        token, code = _token(token), _code(code)
        with self._transaction() as connection:
            job, row, now = self._checked_dispatch(connection, token)
            # Persisted business truth wins even when the caller observed a stale status.
            if job["status"] in TERMINAL:
                status = "done"
            elif job["status"] == "blocked":
                status = "blocked"
            elif code in {"model_capacity_exceeded", "task_execution_capacity"} and not reject:
                status = "pending"
            elif reject or row["delivery_count"] >= MAX_DELIVERIES:
                status = "dead"
            else:
                status = "pending"
            values = {"status": status, "lease_until": None, "last_code": code}
            if status == "pending" and code in {
                "model_capacity_exceeded",
                "task_execution_capacity",
            }:
                # A proven unsent capacity refusal is backpressure, not a failed delivery.
                values["delivery_count"] = max(0, row["delivery_count"] - 1)
            if status in FINISHED:
                values["finished_at"] = now
            else:
                retry = now + timedelta(seconds=2 ** row["delivery_count"])
                values.update(available_at=retry, publish_after=retry)
            return self._update(connection, row, now, **values)

    def finish(self, token, job_status=None, code="ok"):
        # job_status is an observation for API compatibility, never authorization.
        if job_status is not None and (
            not isinstance(job_status, str)
            or job_status not in TERMINAL | {"ready", "running", "suspended", "blocked"}
        ):
            raise _invalid()
        return self._settle(token, code)

    def defer(self, token, code):
        return self._settle(token, code)

    def reject(self, token, code):
        return self._settle(token, code, reject=True)

    def lookup(self, dispatch_id):
        dispatch_id = _id(dispatch_id)
        with self._transaction() as connection:
            job, row = self._locked(connection, dispatch_id)
            if row is None:
                return None
            latest = self._latest(connection, row["query_id"])
            return {
                "job": dict(job),
                "dispatch": dict(row),
                "latest": latest["dispatch_id"] == dispatch_id,
            }

    def status(self, query_id, scope):
        query_id = _id(query_id)
        _scope(scope)
        with self._transaction() as connection:
            job = self._job(connection, query_id, scope)
            if job is None:
                return None
            row = self._latest(connection, query_id)
            if row is None:
                return None
            return {
                key: row[key]
                for key in (
                    "dispatch_id",
                    "query_id",
                    "generation",
                    "status",
                    "available_at",
                    "publish_after",
                    "publish_count",
                    "delivery_count",
                    "last_code",
                    "created_at",
                    "updated_at",
                    "finished_at",
                )
            }
