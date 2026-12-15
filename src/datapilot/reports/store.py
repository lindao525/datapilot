"""PostgreSQL publication leases and an immutable, scope-bound report index.

No filesystem access, model call, business query or data-epoch check occurs here.
The service publishes files between begin and finish, outside these short TXs.
All mutation lock ordering is completed analysis job -> report row.
"""

import hashlib
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

import sqlalchemy as sa
from pydantic import TypeAdapter
from sqlalchemy.exc import SQLAlchemyError

from datapilot.analysis.journal import CODE, HASH, _scope
from datapilot.persistence.schema_queries import query_runs
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_reports import report_artifacts as reports
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.reports.models import (
    MAX_MANIFEST_BYTES,
    PublicationManifest,
    Version,
    manifest_bytes,
)
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

LEASE_SECONDS = 60
MAX_ATTEMPTS = 3
VERSION_ADAPTER = TypeAdapter(Version)
IDENTITY = (
    "report_id",
    "query_id",
    "principal_id",
    "org_id",
    "scope_sha256",
    "result_sha256",
    "chart_sha256",
    "report_version",
    "chart_version",
    "attempt_id",
    "fence",
)


def _error(code, message, status=409):
    return SemanticError(code, message, status=status)


def _invalid():
    return _error("report_invalid_input", "报告参数无效", 422)


def _id(value):
    try:
        if not isinstance(value, (UUID, str)):
            raise ValueError
        return value if isinstance(value, UUID) else UUID(value)
    except (ValueError, TypeError, AttributeError):
        raise _invalid() from None


def _hash(value):
    if not isinstance(value, str) or HASH.fullmatch(value) is None:
        raise _invalid()
    return value


def _version(value):
    try:
        return VERSION_ADAPTER.validate_python(value, strict=True)
    except (ValueError, TypeError):
        raise _invalid() from None


def _validated_scope(scope):
    try:
        _scope(scope)
    except SemanticError:
        raise _invalid() from None


def _manifest(value, expected_sha256, expected_size):
    """Use the shared strict protocol and precisely its canonical serialization."""
    try:
        parsed = PublicationManifest.model_validate(value)
        raw = manifest_bytes(parsed)
        if (
            type(expected_size) is not int
            or not 1 <= expected_size <= MAX_MANIFEST_BYTES
            or len(raw) != expected_size
            or not isinstance(expected_sha256, str)
            or HASH.fullmatch(expected_sha256) is None
            or hashlib.sha256(raw).hexdigest() != expected_sha256
        ):
            raise ValueError
        return parsed.model_dump(mode="json")
    except (ValueError, TypeError, AttributeError, OverflowError, RecursionError):
        raise _error("report_manifest_invalid", "报告清单或摘要无效", 422) from None


@dataclass(frozen=True)
class ClaimToken:
    report_id: UUID
    query_id: UUID
    principal_id: str
    org_id: str
    scope_sha256: str
    result_sha256: str
    chart_sha256: str
    report_version: str
    chart_version: str
    attempt_id: UUID
    fence: int
    lease_until: datetime


def _token(value):
    if not isinstance(value, ClaimToken):
        raise _invalid()
    for field in ("report_id", "query_id", "attempt_id"):
        if not isinstance(getattr(value, field), UUID):
            raise _invalid()
    for field in ("scope_sha256", "result_sha256", "chart_sha256"):
        _hash(getattr(value, field))
    _version(value.report_version)
    _version(value.chart_version)
    if (
        type(value.fence) is not int
        or value.fence <= 0
        or not isinstance(value.lease_until, datetime)
        or value.lease_until.tzinfo is None
        or any(
            not isinstance(v, str) or not 1 <= len(v) <= 64
            for v in (value.principal_id, value.org_id)
        )
    ):
        raise _invalid()
    return value


class ReportStore:
    def __init__(self, engine):
        self.engine = engine

    @contextmanager
    def _transaction(self, *, readonly=False):
        try:
            with self.engine.begin() as connection:
                connection.exec_driver_sql(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                    if readonly
                    else "SET TRANSACTION ISOLATION LEVEL READ COMMITTED"
                )
                connection.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                connection.exec_driver_sql("SET LOCAL lock_timeout='3s'")
                if (
                    connection.exec_driver_sql("SELECT current_user").scalar_one()
                    != "datapilot_app"
                ):
                    raise _error("report_storage_unavailable", "报告存储身份无效", 503)
                yield connection
        except SQLAlchemyError:
            raise _error("report_storage_unavailable", "报告存储暂时不可用", 503) from None

    @staticmethod
    def _clock(connection):
        return connection.scalar(sa.select(sa.func.clock_timestamp()))

    @staticmethod
    def _source(connection, query_id, principal_id, org_id, scope_sha256, *, lock=False):
        statement = sa.select(analysis_jobs).where(
            analysis_jobs.c.query_id == query_id,
            analysis_jobs.c.principal_id == principal_id,
            analysis_jobs.c.org_id == org_id,
            analysis_jobs.c.scope_sha256 == scope_sha256,
            sa.exists().where(task_dispatches.c.query_id == query_id),
        )
        if lock:
            statement = statement.with_for_update()
        job = connection.execute(statement).mappings().one_or_none()
        result = (
            connection.execute(
                sa.select(query_runs).where(
                    query_runs.c.query_id == query_id,
                    query_runs.c.principal_id == principal_id,
                    query_runs.c.org_id == org_id,
                    query_runs.c.scope_sha256 == scope_sha256,
                )
            )
            .mappings()
            .one_or_none()
        )
        if job is None or result is None:
            raise _error("report_not_found", "未找到当前身份可见的报告来源", 404)
        if job["status"] != "completed" or result["status"] != "completed":
            raise _error("report_source_not_completed", "仅已完成分析可以生成报告")
        payload = result["result"]
        try:
            valid = (
                type(payload) is dict
                and payload.get("query_id") == str(query_id)
                and payload.get("status") == "completed"
                and job["result_sha256"] is not None
                and digest(payload) == job["result_sha256"]
            )
        except (TypeError, ValueError, RecursionError):
            valid = False
        if not valid:
            raise _error("report_source_integrity", "报告来源摘要核验失败")
        return job

    @staticmethod
    def _owner(scope):
        return sa.and_(
            reports.c.principal_id == scope.principal_id,
            reports.c.org_id == scope.org_id,
            reports.c.scope_sha256 == digest(scope),
        )

    @staticmethod
    def _update(connection, row, **values):
        updated = (
            connection.execute(
                sa.update(reports)
                .where(
                    reports.c.report_id == row["report_id"],
                    reports.c.attempt_id == row["attempt_id"],
                    reports.c.fence == row["fence"],
                    reports.c.status == "building",
                    reports.c.lease_until > sa.func.clock_timestamp(),
                )
                .values(**values)
                .returning(reports)
            )
            .mappings()
            .one_or_none()
        )
        if updated is None:
            raise _error("report_lease_lost", "报告发布租约已失效")
        return dict(updated)

    def begin(
        self,
        query_id,
        scope,
        idempotency_key,
        *,
        report_version,
        chart_version,
        chart_sha256,
        request_sha256,
    ):
        query_id, idem = _id(query_id), digest(str(_id(idempotency_key)))
        _validated_scope(scope)
        _version(report_version)
        _version(chart_version)
        _hash(chart_sha256)
        _hash(request_sha256)
        scope_sha = digest(scope)
        wanted = {
            "query_id": query_id,
            "scope_sha256": scope_sha,
            "report_version": report_version,
            "chart_version": chart_version,
            "chart_sha256": chart_sha256,
            "request_sha256": request_sha256,
        }
        owner_idem = sa.and_(
            reports.c.principal_id == scope.principal_id,
            reports.c.org_id == scope.org_id,
            reports.c.idem_sha256 == idem,
        )
        with self._transaction() as connection:
            # Check a changed scope/key binding before filtering the source; do not
            # reveal this owner's earlier report under its now-incompatible scope.
            existing = (
                connection.execute(sa.select(reports).where(owner_idem)).mappings().one_or_none()
            )
            if existing is not None and any(
                existing[key] != value for key, value in wanted.items()
            ):
                raise _error("report_idempotency_conflict", "幂等键已绑定其他报告请求或权限范围")
            job = self._source(
                connection, query_id, scope.principal_id, scope.org_id, scope_sha, lock=True
            )
            # Serialize absent owner+key rows too, including requests for distinct jobs.
            lock_key = int(digest(["report", scope.principal_id, scope.org_id, idem])[:16], 16)
            if lock_key >= 2**63:
                lock_key -= 2**64
            connection.execute(sa.text("SELECT pg_advisory_xact_lock(:key)"), {"key": lock_key})
            row = (
                connection.execute(sa.select(reports).where(owner_idem).with_for_update())
                .mappings()
                .one_or_none()
            )
            now = self._clock(connection)
            if row is not None:
                if (
                    any(row[key] != value for key, value in wanted.items())
                    or row["result_sha256"] != job["result_sha256"]
                ):
                    raise _error("report_idempotency_conflict", "幂等键已绑定其他报告请求或来源")
                if row["status"] == "ready":
                    return {"action": "ready", "row": dict(row)}
                if row["status"] == "building" and row["lease_until"] > now:
                    return {"action": "busy", "row": dict(row)}
                if row["attempt_count"] >= MAX_ATTEMPTS:
                    raise _error("report_attempt_limit", "该幂等键的报告生成次数已达上限")
                # A failed row must first become building for the shared CAS update.
                row = dict(
                    connection.execute(
                        sa.update(reports)
                        .where(
                            reports.c.report_id == row["report_id"],
                            reports.c.fence == row["fence"],
                        )
                        .values(
                            status="building",
                            attempt_id=uuid4(),
                            fence=row["fence"] + 1,
                            attempt_count=row["attempt_count"] + 1,
                            lease_until=now + timedelta(seconds=LEASE_SECONDS),
                            finished_at=None,
                            code="ok",
                        )
                        .returning(reports)
                    )
                    .mappings()
                    .one()
                )
            else:
                row = dict(
                    connection.execute(
                        sa.insert(reports)
                        .values(
                            report_id=uuid4(),
                            principal_id=scope.principal_id,
                            org_id=scope.org_id,
                            idem_sha256=idem,
                            result_sha256=job["result_sha256"],
                            **wanted,
                            created_at=now,
                            status="building",
                            attempt_id=uuid4(),
                            fence=1,
                            attempt_count=1,
                            lease_until=now + timedelta(seconds=LEASE_SECONDS),
                        )
                        .returning(reports)
                    )
                    .mappings()
                    .one()
                )
            token = ClaimToken(**{key: row[key] for key in (*IDENTITY, "lease_until")})
            return {"action": "claimed", "row": row, "token": token}

    def _checked(self, connection, token):
        self._source(
            connection,
            token.query_id,
            token.principal_id,
            token.org_id,
            token.scope_sha256,
            lock=True,
        )
        row = (
            connection.execute(
                sa.select(reports).where(reports.c.report_id == token.report_id).with_for_update()
            )
            .mappings()
            .one_or_none()
        )
        now = self._clock(connection)
        if (
            row is None
            or row["status"] != "building"
            or row["lease_until"] <= now
            or any(row[key] != getattr(token, key) for key in IDENTITY)
        ):
            raise _error("report_lease_lost", "报告发布租约已失效")
        job_sha = connection.scalar(
            sa.select(analysis_jobs.c.result_sha256).where(
                analysis_jobs.c.query_id == token.query_id
            )
        )
        if job_sha != token.result_sha256:
            raise _error("report_source_integrity", "报告来源绑定已变化")
        return row, now

    def renew(self, token):
        token = _token(token)
        with self._transaction() as connection:
            row, now = self._checked(connection, token)
            until = now + timedelta(seconds=LEASE_SECONDS)
            self._update(connection, row, lease_until=until)
            return until

    def fail(self, token, code):
        token = _token(token)
        if not isinstance(code, str) or CODE.fullmatch(code) is None:
            raise _invalid()
        try:
            with self._transaction() as connection:
                row, now = self._checked(connection, token)
                self._update(
                    connection, row, status="failed", code=code, finished_at=now, lease_until=None
                )
                return True
        except SemanticError as exc:
            if exc.code == "report_lease_lost":
                return False
            raise

    def finish(self, token, scope, manifest, manifest_sha256, manifest_size):
        token = _token(token)
        _validated_scope(scope)
        if (
            scope.principal_id != token.principal_id
            or scope.org_id != token.org_id
            or digest(scope) != token.scope_sha256
        ):
            raise _error("report_not_found", "未找到当前身份可见的报告", 404)
        manifest = _manifest(manifest, manifest_sha256, manifest_size)
        for field in (
            "report_id",
            "attempt_id",
            "query_id",
            "scope_sha256",
            "result_sha256",
            "chart_sha256",
            "report_version",
            "chart_version",
        ):
            if manifest.get(field) != str(getattr(token, field)):
                raise _error("report_manifest_invalid", "报告清单来源绑定无效", 422)
        if manifest["publication_fence"] != token.fence:
            raise _error("report_manifest_invalid", "报告清单发布批次无效", 422)
        with self._transaction() as connection:
            row, now = self._checked(connection, token)
            return self._update(
                connection,
                row,
                status="ready",
                code="ok",
                finished_at=now,
                lease_until=None,
                manifest=manifest,
                manifest_sha256=manifest_sha256,
                manifest_size=manifest_size,
            )

    def read(self, report_id, query_id, scope):
        report_id, query_id = _id(report_id), _id(query_id)
        _validated_scope(scope)
        with self._transaction(readonly=True) as connection:
            job = self._source(
                connection, query_id, scope.principal_id, scope.org_id, digest(scope)
            )
            row = (
                connection.execute(
                    sa.select(reports).where(
                        self._owner(scope),
                        reports.c.report_id == report_id,
                        reports.c.query_id == query_id,
                    )
                )
                .mappings()
                .one_or_none()
            )
            if row is None:
                raise _error("report_not_found", "未找到当前身份可见的报告", 404)
            if row["result_sha256"] != job["result_sha256"]:
                raise _error("report_source_integrity", "报告来源绑定已变化")
            return dict(row)

    def list(self, query_id, scope, limit=20):
        query_id = _id(query_id)
        _validated_scope(scope)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise _invalid()
        with self._transaction(readonly=True) as connection:
            job = self._source(
                connection, query_id, scope.principal_id, scope.org_id, digest(scope)
            )
            rows = (
                connection.execute(
                    sa.select(*(column for column in reports.c if column.name != "manifest"))
                    .where(
                        self._owner(scope),
                        reports.c.query_id == query_id,
                        reports.c.result_sha256 == job["result_sha256"],
                    )
                    .order_by(reports.c.created_at.desc(), reports.c.report_id.desc())
                    .limit(limit)
                )
                .mappings()
                .all()
            )
            return [dict(row) for row in rows]
