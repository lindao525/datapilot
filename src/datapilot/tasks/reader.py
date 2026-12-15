"""Scoped, bounded read models. No read acquires a job/dispatch row lock."""

from contextlib import contextmanager
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError

from datapilot.analysis.journal import LINKS, _scope
from datapilot.persistence.schema_interactions import task_cancellations, task_followups
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.recovery.store import TERMINAL
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.control import cancellation_dto
from datapilot.tasks.store import _id

MAX_SEQUENCE = 2**31 - 1
DISPATCH_FIELDS = (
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


def _not_found():
    return SemanticError("queue_task_not_found", "未找到当前身份可见的后台任务", status=404)


def _bounded(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise SemanticError("task_read_invalid_input", "任务读取参数无效", status=422)


def _public(value):
    if isinstance(value, UUID):
        return str(value)
    return value.isoformat() if hasattr(value, "isoformat") else value


class TaskReader:
    def __init__(self, engine):
        self.engine = engine

    @contextmanager
    def _transaction(self):
        try:
            with self.engine.begin() as connection:
                # A single bounded page is consistent, but no transaction survives a poll.
                connection.exec_driver_sql(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                )
                connection.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                connection.exec_driver_sql("SET LOCAL lock_timeout='3s'")
                if (
                    connection.exec_driver_sql("SELECT current_user").scalar_one()
                    != "datapilot_app"
                ):
                    raise SemanticError("task_read_unavailable", "任务读取身份无效", status=503)
                yield connection
        except SQLAlchemyError:
            raise SemanticError("task_read_unavailable", "任务读取暂时不可用", status=503) from None

    @staticmethod
    def _owned(scope):
        return sa.and_(
            analysis_jobs.c.principal_id == scope.principal_id,
            analysis_jobs.c.org_id == scope.org_id,
            analysis_jobs.c.scope_sha256 == digest(scope),
            query_runs.c.principal_id == scope.principal_id,
            query_runs.c.org_id == scope.org_id,
            query_runs.c.scope_sha256 == digest(scope),
            sa.exists().where(task_dispatches.c.query_id == analysis_jobs.c.query_id),
        )

    @staticmethod
    def _base(scope):
        return (
            sa.select(
                analysis_jobs.c.query_id,
                analysis_jobs.c.created_at,
                analysis_jobs.c.status,
                analysis_jobs.c.code,
                query_runs.c.reference_date,
                query_runs.c.status.label("result_status"),
            )
            .select_from(
                analysis_jobs.join(query_runs, analysis_jobs.c.query_id == query_runs.c.query_id)
            )
            .where(TaskReader._owned(scope))
        )

    def snapshot(self, query_id, scope):
        """Internal snapshot: raw encrypted input is for the service's vault only."""
        query_id = _id(query_id)
        _scope(scope)
        with self._transaction() as connection:
            row = (
                connection.execute(
                    sa.select(
                        analysis_jobs,
                        query_runs.c.result.label("_result"),
                        query_runs.c.reference_date.label("_reference_date"),
                    )
                    .select_from(
                        analysis_jobs.join(
                            query_runs, analysis_jobs.c.query_id == query_runs.c.query_id
                        )
                    )
                    .where(self._owned(scope), analysis_jobs.c.query_id == query_id)
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise _not_found()
            dispatch = (
                connection.execute(
                    sa.select(*(task_dispatches.c[key] for key in DISPATCH_FIELDS))
                    .where(task_dispatches.c.query_id == query_id)
                    .order_by(task_dispatches.c.generation.desc())
                    .limit(1)
                )
                .mappings()
                .one()
            )
            cancellation = (
                connection.execute(
                    sa.select(task_cancellations).where(task_cancellations.c.query_id == query_id)
                )
                .mappings()
                .one_or_none()
            )
            parent = connection.scalar(
                sa.select(task_followups.c.parent_query_id).where(
                    task_followups.c.child_query_id == query_id
                )
            )
            return {
                "job": {column.name: row[column.name] for column in analysis_jobs.columns},
                "result": row["_result"],
                "dispatch": {key: _public(value) for key, value in dispatch.items()},
                "cancellation": cancellation_dto(cancellation),
                "parent_query_id": str(parent) if parent else None,
                "reference_date": row["_reference_date"].isoformat(),
                "created_at": row["created_at"].isoformat(),
            }

    def list(self, scope, limit=20, before: UUID | None = None):
        _scope(scope)
        _bounded(limit, 1, 100)
        before = _id(before) if before is not None else None
        with self._transaction() as connection:
            statement = self._base(scope)
            if before is not None:
                cursor = (
                    connection.execute(statement.where(analysis_jobs.c.query_id == before))
                    .mappings()
                    .one_or_none()
                )
                if cursor is None:
                    raise _not_found()
                statement = statement.where(
                    sa.tuple_(analysis_jobs.c.created_at, analysis_jobs.c.query_id)
                    < sa.tuple_(cursor["created_at"], before)
                )
            rows = (
                connection.execute(
                    statement.order_by(
                        analysis_jobs.c.created_at.desc(), analysis_jobs.c.query_id.desc()
                    ).limit(limit + 1)
                )
                .mappings()
                .all()
            )
            items = []
            for row in rows[:limit]:
                query_id = row["query_id"]
                dispatch = (
                    connection.execute(
                        sa.select(*(task_dispatches.c[key] for key in DISPATCH_FIELDS))
                        .where(task_dispatches.c.query_id == query_id)
                        .order_by(task_dispatches.c.generation.desc())
                        .limit(1)
                    )
                    .mappings()
                    .one()
                )
                cancellation = (
                    connection.execute(
                        sa.select(task_cancellations).where(
                            task_cancellations.c.query_id == query_id
                        )
                    )
                    .mappings()
                    .one_or_none()
                )
                parent = connection.scalar(
                    sa.select(task_followups.c.parent_query_id).where(
                        task_followups.c.child_query_id == query_id
                    )
                )
                items.append(
                    {
                        **{key: _public(value) for key, value in row.items()},
                        "dispatch": {key: _public(value) for key, value in dispatch.items()},
                        "cancellation": cancellation_dto(cancellation),
                        "parent_query_id": str(parent) if parent else None,
                    }
                )
            return {
                "items": items,
                "next_cursor": str(rows[limit - 1]["query_id"]) if len(rows) > limit else None,
            }

    def events(self, query_id, scope, after=0, limit=100):
        query_id = _id(query_id)
        _scope(scope)
        _bounded(after, 0, MAX_SEQUENCE)
        _bounded(limit, 1, 100)
        with self._transaction() as connection:
            row = (
                connection.execute(self._base(scope).where(analysis_jobs.c.query_id == query_id))
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise _not_found()
            latest = connection.scalar(
                sa.select(sa.func.coalesce(sa.func.max(query_events.c.sequence), 0)).where(
                    query_events.c.query_id == query_id
                )
            )
            if after > latest:
                raise SemanticError("task_event_cursor_invalid", "事件游标超出当前记录", status=409)
            events = (
                connection.execute(
                    sa.select(query_events)
                    .where(query_events.c.query_id == query_id, query_events.c.sequence > after)
                    .order_by(query_events.c.sequence)
                    .limit(limit)
                )
                .mappings()
                .all()
            )
            return {
                "events": [
                    {
                        "sequence": event["sequence"],
                        "stage": event["stage"],
                        "code": event["code"],
                        "created_at": event["created_at"].isoformat(),
                        "links": {key: str(event[key]) for key in LINKS if event[key] is not None},
                    }
                    for event in events
                ],
                "latest_sequence": latest,
                "terminal": row["status"] in TERMINAL | {"blocked"},
                "status": row["status"],
                "result_status": row["result_status"],
            }
