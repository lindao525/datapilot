"""Cooperative cancellation serialized with operation admission and finalization.

Cancellation does not interrupt in-flight HTTP, receipt settlement or checkpoint
writes. The current fenced worker acknowledges intent at a safe boundary.
"""

import sqlalchemy as sa

from datapilot.analysis.journal import QueryJournal, _event, _scope, _snapshot
from datapilot.persistence.schema_interactions import task_cancellations as cancellations
from datapilot.persistence.schema_queries import query_runs
from datapilot.persistence.schema_recovery import analysis_jobs, analysis_operations
from datapilot.recovery.store import TERMINAL
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.store import ACTIVE, QueueStore, _id, _live


class TaskCancellationRequested(SemanticError):
    """Internal control signal; it must not become an analysis failure/retry."""

    def __init__(self):
        super().__init__("task_cancel_requested", "任务已请求取消", status=409)


def cancellation_dto(row):
    return {
        "requested_at": row["requested_at"].isoformat() if row else None,
        "acknowledged_at": row["acknowledged_at"].isoformat()
        if row and row["acknowledged_at"]
        else None,
        "state": "none" if row is None else "confirmed" if row["acknowledged_at"] else "requested",
    }


def cancelled_result(query_id, result=None, *, execution_uncertain=None):
    """Discard business conclusions, while retaining existing execution evidence."""
    output = {
        "query_id": str(query_id),
        "status": "cancelled",
        "error": {"code": "task_cancelled", "message": "任务已取消"},
    }
    if result is not None:
        previous_error = result.get("error")
        if type(previous_error) is dict and type(previous_error.get("execution_uncertain")) is bool:
            output["error"]["execution_uncertain"] = previous_error["execution_uncertain"]
        for key in ("kind", "mode", "plan", "evidence"):
            if key in result:
                output[key] = result[key]
        if "evidence" in output and "workflow" in output["evidence"]:
            output["evidence"] = {
                **output["evidence"],
                "workflow": {
                    **output["evidence"]["workflow"],
                    "terminal": "cancelled",
                    "termination": "task_cancel_requested",
                },
            }
    if execution_uncertain is not None:
        output["error"]["execution_uncertain"] = bool(
            execution_uncertain or output["error"].get("execution_uncertain", False)
        )
    return output


class InteractiveStore(QueueStore):
    @staticmethod
    def _cancellation(connection, query_id):
        return (
            connection.execute(sa.select(cancellations).where(cancellations.c.query_id == query_id))
            .mappings()
            .one_or_none()
        )

    def _visible(self, connection, query_id, scope):
        job = self._job(connection, query_id, scope)
        dispatch = self._latest(connection, query_id) if job is not None else None
        if job is None or dispatch is None:
            raise SemanticError("queue_not_found", "未找到当前身份可见的任务", status=404)
        return job, dispatch

    def cancellation(self, query_id, scope):
        query_id = _id(query_id)
        _scope(scope)
        with self._transaction() as connection:
            self._visible(connection, query_id, scope)
            return cancellation_dto(self._cancellation(connection, query_id))

    def request_cancel(self, query_id, scope):
        query_id = _id(query_id)
        _scope(scope)
        with self._transaction() as connection:
            # Shared ordering with queue take/settle: job -> dispatch -> query run.
            job, dispatch = self._visible(connection, query_id, scope)
            row = self._cancellation(connection, query_id)
            if job["status"] in TERMINAL:
                return cancellation_dto(row)
            now = self._clock(connection)
            QueryJournal._locked(connection, query_id, scope)
            if row is None:
                connection.execute(
                    sa.insert(cancellations).values(query_id=query_id, requested_at=now)
                )
                QueryJournal._append(
                    connection, query_id, _event("cancelled", "cancel_requested", None)
                )
            if job["status"] != "running" or not _live(job, now):
                # No live owner can drain this task. Finalize directly and revoke
                # the old fence; never manufacture a lease for an expired worker.
                snapshot = _snapshot(
                    query_id,
                    cancelled_result(
                        query_id, execution_uncertain=self._uncertain(connection, query_id, job)
                    ),
                )
                QueryJournal._append(connection, query_id, _event("finished", "cancelled", None))
                connection.execute(
                    sa.update(query_runs)
                    .where(QueryJournal._owned(query_id, scope))
                    .values(
                        status="cancelled",
                        result=snapshot,
                        finished_at=now,
                    )
                )
                connection.execute(
                    sa.update(analysis_jobs)
                    .where(analysis_jobs.c.query_id == query_id)
                    .values(
                        status="cancelled",
                        code="task_cancelled",
                        result_sha256=digest(snapshot),
                        fence=job["fence"] + 1,
                        lease_until=now,
                    )
                )
                if job["attempt_id"] is not None:
                    self._finish_attempt(connection, job["attempt_id"], "cancelled", now)
                if dispatch["status"] in ACTIVE:
                    self._update(
                        connection,
                        dispatch,
                        now,
                        status="done",
                        lease_until=None,
                        finished_at=now,
                        last_code="task_cancelled",
                    )
                self._acknowledge(connection, query_id, now)
            return cancellation_dto(self._cancellation(connection, query_id))

    @staticmethod
    def _acknowledge(connection, query_id, now):
        connection.execute(
            sa.update(cancellations)
            .where(cancellations.c.query_id == query_id, cancellations.c.acknowledged_at.is_(None))
            .values(acknowledged_at=now)
        )

    def check_cancelled(self, token):
        with self._transaction() as connection:
            self._checked(connection, token, epoch=False)
            self._before_operation(connection, token)

    def _before_operation(self, connection, token):
        if self._cancellation(connection, token.query_id) is not None:
            raise TaskCancellationRequested()

    @staticmethod
    def _uncertain(connection, query_id, job=None):
        # A cancellation result never claims an unresolved external operation
        # was rolled back or free. Financial receipts can still arrive later.
        if job is not None and job["reserved_micro"] > 0:
            return True
        return bool(
            connection.scalar(
                sa.select(
                    sa.exists().where(
                        analysis_operations.c.query_id == query_id,
                        analysis_operations.c.status.in_(("dispatching", "uncertain")),
                    )
                )
            )
        )

    def _finalize_requires_epoch(self, connection, token):
        # Only the control-plane acknowledgement may ignore a changed data
        # epoch. Scope, current fence and live lease remain mandatory, and the
        # corresponding finalize hook below always removes business output.
        return self._cancellation(connection, token.query_id) is None

    def _before_finalize(self, connection, token, scope, result):
        if self._cancellation(connection, token.query_id) is None:
            return result
        self._acknowledge(connection, token.query_id, self._clock(connection))
        return cancelled_result(
            token.query_id,
            result,
            execution_uncertain=self._uncertain(connection, token.query_id),
        )
