"""Durable task ledger; every worker write is guarded by a database lease and fence."""

import logging
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, timedelta
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError

from datapilot.analysis.journal import (
    CODE,
    HASH,
    QueryJournal,
    _event,
    _scope,
    _snapshot,
    _uuid,
)
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_queries import query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_event_keys,
    analysis_jobs,
    analysis_model_receipts,
    analysis_operations,
)
from datapilot.recovery.result_code import terminal_code
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

DEFAULT_LIMITS = {
    "max_model_calls": 8,
    "max_tool_calls": 12,
    "max_cost_micro_cny": 500_000,
    "admission_seconds": 240,
}
TERMINAL = frozenset({"completed", "failed", "cancelled"})
logger = logging.getLogger(__name__)


def _error(code, message, status=409):
    return SemanticError(code, message, status=status)


def _invalid():
    return _error("recovery_invalid_input", "恢复任务参数无效", 422)


def _hash(value):
    if not isinstance(value, str) or HASH.fullmatch(value) is None:
        raise _invalid()
    return value


def _limits(value):
    if type(value) is not dict or not value.keys() <= DEFAULT_LIMITS.keys():
        raise _invalid()
    result = {**DEFAULT_LIMITS, **value}
    if any(type(v) is not int or v <= 0 or v > DEFAULT_LIMITS[k] for k, v in result.items()):
        raise _invalid()
    return result


@dataclass(frozen=True)
class LeaseToken:
    query_id: UUID
    principal_id: str
    org_id: str
    scope_sha256: str
    attempt_id: UUID
    fence: int
    binding_sha256: str
    data_version: int


class JobStore:
    queued_execution = False

    def __init__(self, engine):
        self.engine = engine

    def _on_created(self, connection, row, scope):
        """Optional transaction participant; the synchronous path has no outbox."""

    def _before_operation(self, connection, token):
        """Optional admission gate; settlement and cached facts remain writable."""

    def _authorize_operation(self, token):
        """Only new external work needs live identity; receipts always settle."""
        if getattr(self.engine, "_datapilot_auth_mode", "local_tokens") != "database":
            return
        from datapilot.identity.models import IdentityError
        from datapilot.identity.store import IdentityStore

        try:
            IdentityStore(self.engine).authorize_binding(
                token.principal_id, token.org_id, token.scope_sha256, action="analyze"
            )
        except IdentityError as exc:
            raise SemanticError(exc.code, exc.message, status=exc.status) from None

    def _before_finalize(self, connection, token, scope, result):
        """Run under the job lock; subclasses may resolve persisted control intent."""
        return result

    def _finalize_requires_epoch(self, connection, token):
        """Business publication requires the original data epoch by default."""
        return True

    @contextmanager
    def _transaction(self):
        try:
            with self.engine.begin() as connection:
                connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                connection.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                connection.exec_driver_sql("SET LOCAL lock_timeout='3s'")
                if (
                    connection.exec_driver_sql("SELECT current_user").scalar_one()
                    != "datapilot_app"
                ):
                    raise _error(
                        "recovery_storage_unavailable", "恢复存储必须使用平台服务身份", 503
                    )
                yield connection
        except SQLAlchemyError as exc:
            # Classes/SQLSTATE aid lock/pool diagnosis without statement text,
            # parameters, credentials or arbitrary database error messages.
            state = getattr(getattr(exc, "orig", None), "sqlstate", None)
            logger.warning(
                "Recovery storage unavailable; category=%s sqlstate=%s",
                type(exc).__name__,
                state if isinstance(state, str) and len(state) == 5 else "unavailable",
            )
            raise _error("recovery_storage_unavailable", "恢复存储暂时不可用", 503) from None

    @staticmethod
    def _owned(query_id, scope):
        return sa.and_(
            analysis_jobs.c.query_id == query_id,
            analysis_jobs.c.principal_id == scope.principal_id,
            analysis_jobs.c.org_id == scope.org_id,
            analysis_jobs.c.scope_sha256 == digest(scope),
        )

    @staticmethod
    def _clock(connection):
        return connection.scalar(sa.select(sa.func.clock_timestamp()))

    @staticmethod
    def _epoch(connection):
        # Row locks require table UPDATE privileges in PostgreSQL. The fixed,
        # owner-controlled function exposes only the singleton's shared lock.
        value = connection.scalar(sa.select(sa.func.platform.lock_data_epoch()))
        if value is None:
            raise _error("recovery_storage_unavailable", "数据版本暂时不可用", 503)
        return value

    def data_version(self):
        with self._transaction() as connection:
            return self._epoch(connection)

    @staticmethod
    def _job(connection, query_id, scope):
        return (
            connection.execute(
                sa.select(analysis_jobs).where(JobStore._owned(query_id, scope)).with_for_update()
            )
            .mappings()
            .one_or_none()
        )

    def _checked(self, connection, token, *, running=True, deadline=False, epoch=True):
        if not isinstance(token, LeaseToken):
            raise _invalid()
        row = (
            connection.execute(
                sa.select(analysis_jobs)
                .where(analysis_jobs.c.query_id == token.query_id)
                .with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        now = self._clock(connection)
        if row is None or any(
            (
                row["principal_id"] != token.principal_id,
                row["org_id"] != token.org_id,
                row["scope_sha256"] != token.scope_sha256,
                row["attempt_id"] != token.attempt_id,
                row["fence"] != token.fence,
                row["binding_sha256"] != token.binding_sha256,
                row["data_version"] != token.data_version,
                row["lease_until"] is None or row["lease_until"] <= now,
                running and row["status"] != "running",
            )
        ):
            raise _error("recovery_lease_lost", "执行租约已失效")
        if deadline and row["deadline"] <= now:
            raise _error("recovery_deadline_exceeded", "任务已超过绝对执行期限")
        if epoch and self._epoch(connection) != token.data_version:
            raise _error("recovery_data_changed", "数据版本已变化，任务无法继续恢复")
        return dict(row)

    @contextmanager
    def tx(self, token):
        """Extend checkpoint/provider writes in the same fenced transaction.

        Verify again before commit: a long local serialization must not commit after
        the lease has expired. The epoch's shared row lock excludes concurrent writes.
        """
        with self._transaction() as connection:
            self._checked(connection, token)
            yield connection
            self._checked(connection, token)

    def create_or_get(
        self, scope, idem_sha, request_sha, binding, encrypted_body, limits, data_version
    ):
        _scope(scope)
        _hash(idem_sha)
        _hash(request_sha)
        limits = _limits(limits)
        if (
            type(binding) is not dict
            or not isinstance(encrypted_body, str)
            or not encrypted_body
            or type(data_version) is not int
            or data_version < 0
        ):
            raise _invalid()
        try:
            binding_sha = digest(binding)
            mode = binding.get("mode", "intent")
            reference = binding.get("reference_date")
            reference = date.fromisoformat(reference) if isinstance(reference, str) else reference
            if mode not in {"intent", "sql"} or (
                reference is not None and type(reference) is not date
            ):
                raise ValueError
        except (ValueError, TypeError):
            raise _invalid() from None
        query_id = uuid4()
        with self._transaction() as connection:
            # This advisory lock serializes owner+idempotency creation before the FK insert.
            # The stable key excludes scope so permission changes cannot fork the run.
            lock_hash = digest([scope.principal_id, scope.org_id, idem_sha])
            lock_key = int(lock_hash[:16], 16)
            if lock_key >= 2**63:
                lock_key -= 2**64
            connection.execute(sa.text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})
            row = (
                connection.execute(
                    sa.select(analysis_jobs)
                    .where(
                        analysis_jobs.c.principal_id == scope.principal_id,
                        analysis_jobs.c.org_id == scope.org_id,
                        analysis_jobs.c.idem_sha256 == idem_sha,
                    )
                    .with_for_update()
                )
                .mappings()
                .one_or_none()
            )
            if row is not None:
                if row["request_sha256"] != request_sha or row["scope_sha256"] != digest(scope):
                    raise _error("recovery_idempotency_conflict", "幂等键已绑定其他请求或权限范围")
                return {**dict(row), "created": False}
            if self._epoch(connection) != data_version:
                raise _error("recovery_data_changed", "创建任务时数据版本已变化")
            now = self._clock(connection)
            if reference is None:
                reference = connection.scalar(sa.select(sa.func.current_date()))
            connection.execute(
                sa.insert(query_runs).values(
                    query_id=query_id,
                    principal_id=scope.principal_id,
                    org_id=scope.org_id,
                    scope_sha256=digest(scope),
                    request_sha256=request_sha,
                    mode=mode,
                    reference_date=reference,
                )
            )
            connection.execute(
                sa.insert(analysis_jobs).values(
                    query_id=query_id,
                    principal_id=scope.principal_id,
                    org_id=scope.org_id,
                    idem_sha256=idem_sha,
                    request_sha256=request_sha,
                    scope_sha256=digest(scope),
                    binding_sha256=binding_sha,
                    binding=binding,
                    encrypted_body=encrypted_body,
                    limits=limits,
                    data_version=data_version,
                    status="ready",
                    created_at=now,
                    deadline=now + timedelta(seconds=limits["admission_seconds"]),
                )
            )
            QueryJournal._append(connection, query_id, _event("started", "ok", None))
            row = dict(self._job(connection, query_id, scope))
            self._on_created(connection, row, scope)
            # FollowupStore first locks its parent. Capacity counting takes no
            # row locks, so no creator holds the shared lock while waiting for it.
            from datapilot.governance import policy as governance

            if governance.enabled(self.engine):
                governance.admit_new_task_tx(connection, scope, query_id)
            return {**row, "created": True}

    def get(self, query_id, scope):
        query_id = _uuid(query_id)
        _scope(scope)
        with self._transaction() as connection:
            row = self._job(connection, query_id, scope)
            return dict(row) if row is not None else None

    def claim(self, query_id, scope, binding_sha, data_version):
        query_id = _uuid(query_id)
        _scope(scope)
        _hash(binding_sha)
        if type(data_version) is not int or data_version < 0:
            raise _invalid()
        with self._transaction() as connection:
            row = self._job(connection, query_id, scope)
            if row is None:
                raise _error("recovery_not_found", "未找到当前身份可见的任务", 404)
            if not self.queued_execution:
                from datapilot.persistence.schema_tasks import task_dispatches

                if connection.scalar(
                    sa.select(sa.exists().where(task_dispatches.c.query_id == query_id))
                ):
                    raise _error("task_worker_required", "后台任务须通过任务接口排队执行")
            now = self._clock(connection)
            if row["status"] in TERMINAL:
                raise _error("recovery_not_resumable", "任务当前状态不能恢复")
            if row["status"] == "running" and row["lease_until"] > now:
                raise _error("recovery_already_running", "任务仍持有有效执行租约")
            if row["binding_sha256"] != binding_sha:
                raise _error("recovery_binding_changed", "运行版本绑定已变化")
            if row["data_version"] != data_version or self._epoch(connection) != data_version:
                raise _error("recovery_data_changed", "数据版本已变化，任务无法继续恢复")
            from datapilot.governance import policy as governance

            if governance.enabled(self.engine):
                governance.claim_execution_tx(connection, scope, query_id)
                now = self._clock(connection)
            if row["status"] == "running" and row["attempt_id"] is not None:
                self._finish_attempt(connection, row["attempt_id"], "abandoned", now)
            attempt_id, fence = uuid4(), row["fence"] + 1
            token = LeaseToken(
                query_id,
                scope.principal_id,
                scope.org_id,
                digest(scope),
                attempt_id,
                fence,
                binding_sha,
                data_version,
            )
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == query_id)
                .values(
                    attempt_id=attempt_id,
                    fence=fence,
                    status="running",
                    lease_until=now + timedelta(seconds=30),
                )
            )
            connection.execute(
                sa.insert(analysis_attempts).values(
                    attempt_id=attempt_id,
                    query_id=query_id,
                    fence=fence,
                    status="running",
                    started_at=now,
                )
            )
            return {**dict(self._job(connection, query_id, scope)), "token": token}

    def renew(self, token):
        with self._transaction() as connection:
            self._checked(connection, token, epoch=False)
            from datapilot.governance import policy as governance

            if governance.enabled(self.engine):
                # A lease may expire while waiting. Serialize renewal with new
                # reservations, then recheck it; never resurrect an expired slot.
                governance.lock_capacity(connection)
                self._checked(connection, token, epoch=False)
            until = self._clock(connection) + timedelta(seconds=30)
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == token.query_id)
                .values(lease_until=until)
            )
            return {"lease_until": until}

    @staticmethod
    def _finish_attempt(connection, attempt_id, status, now):
        connection.execute(
            sa.update(analysis_attempts)
            .where(
                analysis_attempts.c.attempt_id == attempt_id,
                analysis_attempts.c.status == "running",
            )
            .values(status=status, finished_at=now)
        )

    def suspend(self, token, code, *, blocked=False):
        if not isinstance(code, str) or CODE.fullmatch(code) is None or type(blocked) is not bool:
            raise _invalid()
        with self._transaction() as connection:
            self._checked(connection, token, epoch=False)
            status = "blocked" if blocked else "suspended"
            now = self._clock(connection)
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == token.query_id)
                .values(status=status, code=code, lease_until=now)
            )
            self._finish_attempt(connection, token.attempt_id, status, now)

    def reclaim_unreserved_model(self, token, op_key, input_sha):
        """Adopt an operation that provably has not reserved or sent an HTTP request.

        Model budget reservation and model_call_id binding commit atomically. A NULL
        binding therefore proves dispatch never became eligible; the existing job
        reservation and call count are retained rather than allocated a second time.
        """
        _hash(input_sha)
        with self.tx(token) as connection:
            self._checked(connection, token, deadline=True)
            where = sa.and_(
                analysis_operations.c.query_id == token.query_id,
                analysis_operations.c.op_key == op_key,
            )
            operation = connection.execute(sa.select(analysis_operations).where(where))
            operation = operation.mappings().one_or_none()
            if (
                operation is None
                or operation["kind"] != "model"
                or operation["status"] != "dispatching"
                or operation["model_call_id"] is not None
                or operation["input_sha256"] != input_sha
            ):
                raise _error("recovery_operation_conflict", "操作不满足未预留模型调用接管条件")
            self._authorize_operation(token)
            reclaimed = (
                operation["attempt_id"] != token.attempt_id or operation["fence"] != token.fence
            )
            row = (
                connection.execute(
                    sa.update(analysis_operations)
                    .where(where)
                    .values(attempt_id=token.attempt_id, fence=token.fence)
                    .returning(analysis_operations)
                )
                .mappings()
                .one()
            )
            return {**dict(row), "reclaimed": reclaimed}

    def begin_operation(self, token, op_key, kind, input_sha, reservation_micro=0):
        _hash(input_sha)
        if (
            not isinstance(op_key, str)
            or not 1 <= len(op_key) <= 128
            or kind not in {"model", "tool"}
            or type(reservation_micro) is not int
            or reservation_micro < 0
            or (kind == "tool" and reservation_micro != 0)
        ):
            raise _invalid()
        with self.tx(token) as connection:
            job = self._checked(connection, token)
            existing = (
                connection.execute(
                    sa.select(analysis_operations).where(
                        analysis_operations.c.query_id == token.query_id,
                        analysis_operations.c.op_key == op_key,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if existing is not None:
                if existing["input_sha256"] != input_sha or existing["kind"] != kind:
                    raise _error("recovery_operation_conflict", "操作键已绑定其他输入")
                return {**dict(existing), "created": False}
            self._checked(connection, token, deadline=True)
            self._authorize_operation(token)
            self._before_operation(connection, token)
            counter = "model_count" if kind == "model" else "tool_count"
            maximum = "max_model_calls" if kind == "model" else "max_tool_calls"
            if job[counter] >= job["limits"][maximum]:
                raise _error("recovery_call_limit", "任务累计调用次数已达上限")
            if (
                job["cost_micro"] + job["reserved_micro"] + reservation_micro
                > job["limits"]["max_cost_micro_cny"]
            ):
                raise _error("recovery_cost_limit", "任务累计成本预算不足")
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == token.query_id)
                .values(
                    {
                        counter: job[counter] + 1,
                        "reserved_micro": job["reserved_micro"] + reservation_micro,
                    }
                )
            )
            values = dict(
                query_id=token.query_id,
                op_key=op_key,
                input_sha256=input_sha,
                kind=kind,
                status="dispatching",
                attempt_id=token.attempt_id,
                fence=token.fence,
                reservation_micro=reservation_micro,
                created_at=self._clock(connection),
            )
            row = (
                connection.execute(
                    sa.insert(analysis_operations).values(**values).returning(analysis_operations)
                )
                .mappings()
                .one()
            )
            return {**dict(row), "created": True}

    def finish_operation(
        self, token, op_key, encrypted_result, metadata=None, cost_micro=0, status="succeeded"
    ):
        metadata = metadata or {}
        if (
            type(metadata) is not dict
            or not metadata.keys() <= {"model_call_id", "client_call_id", "server_call_id"}
            or status not in {"succeeded", "failed", "uncertain"}
            or type(cost_micro) is not int
            or cost_micro < 0
            or (encrypted_result is not None and not isinstance(encrypted_result, str))
        ):
            raise _invalid()
        metadata = {key: _uuid(value) for key, value in metadata.items()}
        with self.tx(token) as connection:
            job = self._checked(connection, token)
            where = sa.and_(
                analysis_operations.c.query_id == token.query_id,
                analysis_operations.c.op_key == op_key,
            )
            row = (
                connection.execute(sa.select(analysis_operations).where(where))
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise _error("recovery_operation_missing", "操作尚未登记")
            if "model_call_id" in metadata and metadata["model_call_id"] != row["model_call_id"]:
                raise _error("recovery_operation_conflict", "模型调用必须在发送前原子绑定")
            if row["status"] in {"succeeded", "failed"}:
                if (
                    row["status"] != status
                    or row["encrypted_result"] != encrypted_result
                    or row["cost_micro"] != cost_micro
                ):
                    raise _error("recovery_operation_conflict", "操作终态不可重写")
                return dict(row)
            if row["attempt_id"] != token.attempt_id or row["fence"] != token.fence:
                # A durable financial receipt can be adopted by the new fenced worker.
                # The old worker itself cannot pass tx(token), so it cannot accept a result.
                receipt = (
                    connection.execute(
                        sa.select(analysis_model_receipts).where(
                            analysis_model_receipts.c.model_call_id == row["model_call_id"],
                            analysis_model_receipts.c.query_id == token.query_id,
                            analysis_model_receipts.c.op_key == op_key,
                        )
                    )
                    .mappings()
                    .one_or_none()
                    if row["model_call_id"] is not None
                    else None
                )
                if (
                    receipt is None
                    or receipt["status"] != status
                    or receipt["encrypted_result"] != encrypted_result
                    or receipt["actual_micro"] != (None if status == "uncertain" else cost_micro)
                ):
                    raise _error("recovery_operation_uncertain", "旧尝试缺少可核对的模型财务回执")
            # Unknown outcomes keep their reservation and consume the call permanently.
            values = dict(status=status, encrypted_result=encrypted_result, **metadata)
            if status != "uncertain":
                connection.execute(
                    sa.update(analysis_jobs)
                    .where(analysis_jobs.c.query_id == token.query_id)
                    .values(
                        reserved_micro=job["reserved_micro"] - row["reservation_micro"],
                        cost_micro=job["cost_micro"] + cost_micro,
                    )
                )
                values.update(cost_micro=cost_micro, finished_at=self._clock(connection))
            updated = (
                connection.execute(
                    sa.update(analysis_operations)
                    .where(where)
                    .values(**values)
                    .returning(analysis_operations)
                )
                .mappings()
                .one()
            )
            return dict(updated)

    def bind_model_call_tx(self, connection, token, op_key, callid):
        """Bind reservation and operation inside the budget reservation transaction."""
        self._checked(connection, token)
        self._before_operation(connection, token)
        callid = _uuid(callid)
        where = sa.and_(
            analysis_operations.c.query_id == token.query_id, analysis_operations.c.op_key == op_key
        )
        operation = connection.execute(sa.select(analysis_operations).where(where))
        operation = operation.mappings().one_or_none()
        call = connection.execute(sa.select(model_calls).where(model_calls.c.call_id == callid))
        call = call.mappings().one_or_none()
        if (
            operation is None
            or operation["kind"] != "model"
            or operation["status"] != "dispatching"
            or operation["attempt_id"] != token.attempt_id
            or operation["fence"] != token.fence
            or call is None
            or call["principal_id"] != token.principal_id
            or call["org_id"] != token.org_id
            or call["scope_sha256"] != token.scope_sha256
            or call["estimated_micro"] != operation["reservation_micro"]
            or operation["model_call_id"] not in {None, callid}
        ):
            raise _error("recovery_operation_conflict", "模型预留与任务操作不匹配")
        connection.execute(sa.update(analysis_operations).where(where).values(model_call_id=callid))

    @staticmethod
    def append_model_receipt_tx(
        connection, callid, query_id, op_key, encrypted_result, status, actual_micro
    ):
        """Record a billing fact even after its dispatching worker lost its lease.

        A composite FK guarantees the operation was atomically bound before dispatch.
        The caller shares this transaction with BudgetLedger.settle_in_transaction.
        This method does not accept the business result or change operation state.
        """
        callid, query_id = _uuid(callid), _uuid(query_id)
        if (
            not isinstance(encrypted_result, str)
            or not encrypted_result
            or status not in {"succeeded", "failed", "uncertain"}
            or (actual_micro is not None and (type(actual_micro) is not int or actual_micro < 0))
        ):
            raise _invalid()
        if connection.exec_driver_sql("SELECT current_user").scalar_one() != "datapilot_app":
            raise _error("recovery_storage_unavailable", "模型回执必须使用平台服务身份", 503)
        call = connection.execute(sa.select(model_calls).where(model_calls.c.call_id == callid))
        call = call.mappings().one_or_none()
        if (
            call is None
            or call["actual_micro"] != actual_micro
            or call["state"] != ("settled" if actual_micro is not None else "uncertain")
        ):
            raise _error("recovery_operation_conflict", "模型回执与财务结算不一致")
        values = dict(
            model_call_id=callid,
            query_id=query_id,
            op_key=op_key,
            encrypted_result=encrypted_result,
            status=status,
            actual_micro=actual_micro,
            created_at=sa.func.clock_timestamp(),
        )
        connection.execute(
            insert(analysis_model_receipts).values(**values).on_conflict_do_nothing()
        )
        row = (
            connection.execute(
                sa.select(analysis_model_receipts).where(
                    analysis_model_receipts.c.model_call_id == callid
                )
            )
            .mappings()
            .one()
        )
        if any(row[key] != values[key] for key in values if key != "created_at"):
            raise _error("recovery_operation_conflict", "模型财务回执不可改写")
        return dict(row)

    def operations(self, token):
        with self.tx(token) as connection:
            return [
                dict(row)
                for row in connection.execute(
                    sa.select(analysis_operations)
                    .where(analysis_operations.c.query_id == token.query_id)
                    .order_by(analysis_operations.c.created_at, analysis_operations.c.op_key)
                ).mappings()
            ]

    def append_event_once(self, token, stage, code, links=None):
        event = _event(stage, code, links)
        if stage in {"started", "finished"}:
            raise _invalid()
        fingerprint = digest({key: str(value) for key, value in event.items()})
        with self.tx(token) as connection:
            inserted = connection.execute(
                insert(analysis_event_keys)
                .values(query_id=token.query_id, event_hash=fingerprint)
                .on_conflict_do_nothing()
                .returning(analysis_event_keys.c.event_hash)
            ).scalar_one_or_none()
            if inserted is None:
                return False
            QueryJournal._append(connection, token.query_id, event)
            return True

    def finalize(self, token, scope, result):
        _scope(scope)
        snapshot = _snapshot(token.query_id, result)
        result_sha = digest(snapshot)
        if (
            scope.principal_id != token.principal_id
            or scope.org_id != token.org_id
            or digest(scope) != token.scope_sha256
        ):
            raise _error("recovery_not_found", "未找到当前身份可见的任务", 404)
        with self._transaction() as connection:
            job = self._job(connection, token.query_id, scope)
            if job is None:
                raise _error("recovery_not_found", "未找到当前身份可见的任务", 404)
            # Idempotent read-back does not grant an expired worker a write.
            if job["status"] in TERMINAL:
                if job["result_sha256"] != result_sha:
                    raise _error("recovery_result_conflict", "任务终态不可重写")
                return connection.scalar(
                    sa.select(query_runs.c.result).where(QueryJournal._owned(token.query_id, scope))
                )
            require_epoch = self._finalize_requires_epoch(connection, token)
            self._checked(connection, token, epoch=require_epoch)
            snapshot = _snapshot(
                token.query_id,
                self._before_finalize(connection, token, scope, snapshot),
            )
            result_sha = digest(snapshot)
            journal_row = (
                connection.execute(
                    sa.select(query_runs)
                    .where(QueryJournal._owned(token.query_id, scope))
                    .with_for_update()
                )
                .mappings()
                .one()
            )
            if journal_row["status"] != "running":
                raise _error("recovery_result_conflict", "查询已经结束")
            QueryJournal._append(
                connection, token.query_id, _event("finished", snapshot["status"], None)
            )
            connection.execute(
                sa.update(query_runs)
                .where(QueryJournal._owned(token.query_id, scope))
                .values(
                    status=snapshot["status"],
                    result=snapshot,
                    finished_at=sa.func.clock_timestamp(),
                )
            )
            status = snapshot["status"] if snapshot["status"] in TERMINAL else "completed"
            connection.execute(
                sa.update(analysis_jobs)
                .where(analysis_jobs.c.query_id == token.query_id)
                .values(
                    status=status,
                    code=terminal_code(status, snapshot),
                    result_sha256=result_sha,
                )
            )
            self._finish_attempt(connection, token.attempt_id, status, self._clock(connection))
            self._checked(connection, token, running=False, epoch=require_epoch)
            return snapshot
