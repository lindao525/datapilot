"""Scoped query snapshots and ordered, payload-free execution events."""

import json
import re
from contextlib import contextmanager
from datetime import date
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError

from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_v1 import import_batches
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

STAGES = frozenset(
    {
        "started",
        "model_intent",
        "semantic_plan",
        "model_sql",
        "query_metrics",
        "query_sql",
        "answer",
        "finished",
        "failure",
        "cancelled",
    }
)
TERMINAL = frozenset({"completed", "clarification_required", "unsupported", "failed", "cancelled"})
LINKS = frozenset({"model_call_id", "client_call_id", "server_call_id"})
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
HASH = re.compile(r"[0-9a-f]{64}\Z")
FORBIDDEN_KEYS = frozenset(
    {
        "question",
        "sql",
        "prompt",
        "proposal",
        "api_key",
        "token",
        "password",
        "credential",
        "credentials",
        "authorization",
        "raw_response",
        "raw_request",
        "database_url",
        "reader_database_url",
    }
)
MAX_RESULT_BYTES = 512 * 1024


def _invalid():
    return SemanticError("query_journal_invalid_input", "查询追踪参数无效", status=422)


def _uuid(value):
    try:
        if not isinstance(value, (UUID, str)):
            raise ValueError
        return value if isinstance(value, UUID) else UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise _invalid() from None


def _scope(scope):
    if (
        not isinstance(scope, TrustedScope)
        or not scope.principal_id.strip()
        or not scope.org_id.strip()
    ):
        raise _invalid()


def _links(links):
    if links is None:
        return {}
    if type(links) is not dict or not links.keys() <= LINKS:
        raise _invalid()
    return {key: _uuid(value) for key, value in links.items()}


def _event(stage, code, links):
    if not isinstance(stage, str) or stage not in STAGES:
        raise _invalid()
    if not isinstance(code, str) or CODE.fullmatch(code) is None:
        raise _invalid()
    return {"stage": stage, "code": code, **_links(links)}


def _snapshot(query_id, result):
    if (
        type(result) is not dict
        or result.get("query_id") != str(query_id)
        or not isinstance(result.get("status"), str)
        or result["status"] not in TERMINAL
    ):
        raise _invalid()
    try:
        # Disallow raw model/database payload fields at every depth, including error details.
        pending = [(result, 0)]
        while pending:
            value, depth = pending.pop()
            if depth > 32:
                raise ValueError
            if type(value) is dict:
                if any(
                    not isinstance(key, str) or key.casefold() in FORBIDDEN_KEYS for key in value
                ):
                    raise ValueError
                pending.extend((child, depth + 1) for child in value.values())
            elif type(value) in (list, tuple):
                pending.extend((child, depth + 1) for child in value)
            elif type(value) not in (str, int, float, bool, type(None)):
                raise ValueError
        text = json.dumps(result, ensure_ascii=False, allow_nan=False)
        if len(text.encode("utf-8")) > MAX_RESULT_BYTES:
            raise ValueError
        # Detach mutable dictionaries and normalise tuples before persistence.
        return json.loads(text)
    except (ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        raise _invalid() from None


class QueryJournal:
    def __init__(self, engine):
        self.engine = engine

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
                    raise SemanticError(
                        "query_journal_unavailable", "查询追踪必须使用平台服务身份", status=503
                    )
                yield connection
        except SQLAlchemyError:
            raise SemanticError(
                "query_journal_unavailable", "查询追踪暂时不可用", status=503
            ) from None

    @staticmethod
    def _owned(query_id, scope):
        return sa.and_(
            query_runs.c.query_id == query_id,
            query_runs.c.principal_id == scope.principal_id,
            query_runs.c.org_id == scope.org_id,
            query_runs.c.scope_sha256 == digest(scope),
        )

    @staticmethod
    def _locked(connection, query_id, scope):
        row = (
            connection.execute(
                sa.select(query_runs).where(QueryJournal._owned(query_id, scope)).with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        if row is None:
            raise SemanticError("query_not_found", "未找到当前身份可见的查询", status=404)
        if row["status"] != "running":
            raise SemanticError(
                "query_already_finished", "查询已经结束，不允许追加或重写", status=409
            )
        return row

    @staticmethod
    def _append(connection, query_id, metadata):
        sequence = connection.scalar(
            sa.select(sa.func.coalesce(sa.func.max(query_events.c.sequence), 0) + 1).where(
                query_events.c.query_id == query_id
            )
        )
        connection.execute(
            sa.insert(query_events).values(query_id=query_id, sequence=sequence, **metadata)
        )

    def start(self, scope, *, request_sha256, mode, reference_date):
        _scope(scope)
        if (
            not isinstance(request_sha256, str)
            or HASH.fullmatch(request_sha256) is None
            or mode not in ("intent", "sql")
            or type(reference_date) is not date
        ):
            raise _invalid()
        query_id = uuid4()
        with self._transaction() as connection:
            connection.execute(
                sa.insert(query_runs).values(
                    query_id=query_id,
                    principal_id=scope.principal_id,
                    org_id=scope.org_id,
                    scope_sha256=digest(scope),
                    request_sha256=request_sha256,
                    mode=mode,
                    reference_date=reference_date,
                )
            )
            self._append(connection, query_id, _event("started", "ok", None))
        return str(query_id)

    def append(self, run_id, scope, stage, code, links=None):
        query_id = _uuid(run_id)
        _scope(scope)
        metadata = _event(stage, code, links)
        if stage in {"started", "finished"}:
            raise _invalid()
        with self._transaction() as connection:
            self._locked(connection, query_id, scope)
            self._append(connection, query_id, metadata)

    def finish(self, run_id, scope, result):
        query_id = _uuid(run_id)
        _scope(scope)
        snapshot = _snapshot(query_id, result)
        with self._transaction() as connection:
            self._locked(connection, query_id, scope)
            self._append(connection, query_id, _event("finished", snapshot["status"], None))
            connection.execute(
                sa.update(query_runs)
                .where(self._owned(query_id, scope))
                .values(
                    status=snapshot["status"],
                    result=snapshot,
                    finished_at=sa.func.clock_timestamp(),
                )
            )

    def read(self, run_id, scope):
        query_id = _uuid(run_id)
        _scope(scope)
        with self._transaction() as connection:
            row = (
                connection.execute(
                    sa.select(query_runs)
                    .where(self._owned(query_id, scope))
                    .with_for_update(read=True)
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                return None
            events = (
                connection.execute(
                    sa.select(query_events)
                    .where(query_events.c.query_id == query_id)
                    .order_by(query_events.c.sequence)
                )
                .mappings()
                .all()
            )
            return {
                "query_id": str(query_id),
                "status": row["status"],
                "result": row["result"],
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
            }

    def data_batch(self):
        with self._transaction() as connection:
            rows = (
                connection.execute(
                    sa.select(
                        import_batches.c.dataset_id,
                        import_batches.c.manifest_sha256,
                        import_batches.c.imported_at,
                    ).limit(2)
                )
                .mappings()
                .all()
            )
            if len(rows) != 1:
                raise SemanticError(
                    "provenance_unavailable", "当前数据批次无法唯一确定", status=503
                )
            row = rows[0]
            return {
                "dataset_id": row["dataset_id"],
                "manifest_sha256": row["manifest_sha256"],
                "imported_at": row["imported_at"].isoformat(),
            }
