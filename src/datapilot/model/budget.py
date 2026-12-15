"""Fail-closed, project-wide PostgreSQL billing reservations in integer micro CNY.

No prompt, response, key, endpoint or provider exception text enters this ledger.
All writers take one transaction advisory lock before reading or changing totals.
"""

import re
from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError

from datapilot.model.errors import ModelError
from datapilot.persistence.schema_model import model_calls
from datapilot.semantic.catalog import digest
from datapilot.semantic.models import TrustedScope

TOTAL_LIMIT_MICRO = 100_000_000
DAILY_LIMIT_MICRO = 10_000_000
STALE_AFTER_SECONDS = 300
MAX_INFLIGHT_CALLS = 2
ADVISORY_LOCK = 0x44504D4F44454C  # Stable across processes, principals and profiles.
MAX_INTEGER = 2**63 - 1
HASH = re.compile(r"[0-9a-f]{64}\Z")
CODE = re.compile(r"[a-z][a-z0-9_]{0,63}\Z")
REQUEST_ID = re.compile(r"[A-Za-z0-9._:/-]{1,200}\Z")


def _invalid():
    return ModelError("model_budget_invalid_input", "预算账本参数无效", status=422)


def _integer(value, *, positive=False, optional=False, maximum=MAX_INTEGER):
    if optional and value is None:
        return
    if type(value) is not int or not (int(positive) <= value <= maximum):
        raise _invalid()


def _hash(value):
    if not isinstance(value, str) or HASH.fullmatch(value) is None:
        raise _invalid()


class BudgetLedger:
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
                    raise ModelError(
                        "model_budget_unavailable", "预算账本必须使用平台服务身份", status=503
                    )
                connection.execute(
                    sa.text("SELECT pg_advisory_xact_lock(:key)"), {"key": ADVISORY_LOCK}
                )
                # clock_timestamp, rather than transaction start, observes the day after lock wait.
                now, day = connection.execute(
                    sa.text(
                        "SELECT instant, (instant AT TIME ZONE 'Asia/Shanghai')::date "
                        "FROM (SELECT clock_timestamp() AS instant) AS clock"
                    )
                ).one()
                yield connection, now, day
        except SQLAlchemyError:
            raise ModelError(
                "model_budget_unavailable", "预算账本不可用，本次模型请求未获预算许可", status=503
            ) from None

    @staticmethod
    def _snapshot(connection, now, day):
        c = model_calls.c
        sums = (
            connection.execute(
                sa.select(
                    sa.func.coalesce(sa.func.sum(c.actual_micro), 0).label("total_actual_micro"),
                    sa.func.coalesce(
                        sa.func.sum(c.actual_micro).filter(c.settled_day == day), 0
                    ).label("daily_actual_micro"),
                    sa.func.coalesce(
                        sa.func.sum(c.estimated_micro).filter(c.state != "settled"), 0
                    ).label("reserved_micro"),
                    sa.func.count().filter(c.state == "uncertain").label("uncertain_count"),
                    sa.func.count().filter(c.state == "reserved").label("inflight_count"),
                    sa.func.count()
                    .filter(
                        sa.and_(
                            c.state == "reserved",
                            c.created_at <= now - timedelta(seconds=STALE_AFTER_SECONDS),
                        )
                    )
                    .label("stale_reserved_count"),
                    sa.func.count().filter(c.overrun).label("overrun_count"),
                )
            )
            .mappings()
            .one()
        )
        result = {key: int(value) for key, value in sums.items()}
        result.update(
            {
                "total_limit_micro": TOTAL_LIMIT_MICRO,
                "daily_limit_micro": DAILY_LIMIT_MICRO,
                "business_day": day.isoformat(),
            }
        )
        for prefix in ("total", "daily"):
            committed = result[f"{prefix}_actual_micro"] + result["reserved_micro"]
            result[f"{prefix}_committed_micro"] = committed
            result[f"{prefix}_remaining_micro"] = max(
                0, result[f"{prefix}_limit_micro"] - committed
            )
        codes = []
        if result["uncertain_count"] or result["stale_reserved_count"]:
            codes.append("model_budget_uncertain")
        if result["overrun_count"]:
            codes.append("model_budget_overrun")
        if not result["total_remaining_micro"] or not result["daily_remaining_micro"]:
            codes.append("model_budget_exhausted")
        result["blocked"] = bool(codes)
        result["block_codes"] = codes
        return result

    def snapshot(self):
        with self._transaction() as (connection, now, day):
            return self._snapshot(connection, now, day)

    def reserve(self, scope, *, request_sha256, estimated_micro, profile_sha256, on_reserved=None):
        """Reserve before HTTP; an internal binding callback shares lock, connection and commit."""
        if (
            not isinstance(scope, TrustedScope)
            or not scope.principal_id.strip()
            or not scope.org_id.strip()
        ):
            raise _invalid()
        _hash(request_sha256)
        _hash(profile_sha256)
        _integer(estimated_micro, positive=True)
        with self._transaction() as (connection, now, day):
            snapshot = self._snapshot(connection, now, day)
            if snapshot["blocked"]:
                raise ModelError(
                    snapshot["block_codes"][0],
                    "预算暂停，需先核对账本中的未决或超额记录",
                    status=409,
                )
            if any(
                estimated_micro > snapshot[f"{prefix}_remaining_micro"]
                for prefix in ("total", "daily")
            ):
                raise ModelError("model_budget_exhausted", "保守预留将超过模型调用预算", status=429)
            if snapshot["inflight_count"] >= MAX_INFLIGHT_CALLS:
                raise ModelError(
                    "model_capacity_exceeded",
                    "模型调用容量已满，尚未发送本次请求",
                    status=429,
                    details={"admission_refused": True, "dispatched": False},
                )
            call_id = uuid4()
            connection.execute(
                sa.insert(model_calls).values(
                    call_id=call_id,
                    principal_id=scope.principal_id,
                    org_id=scope.org_id,
                    scope_sha256=digest(scope),
                    request_sha256=request_sha256,
                    profile_sha256=profile_sha256,
                    estimated_micro=estimated_micro,
                    business_day=day,
                    created_at=now,
                )
            )
            if on_reserved is not None:
                on_reserved(connection, call_id)
            return call_id

    def settle(
        self,
        id,
        *,
        actual_micro=None,
        input_tokens=None,
        output_tokens=None,
        code="ok",
        provider_request_id=None,
        on_settled=None,
    ):
        """Settle a fact; an internal receipt callback must commit or roll back with the charge."""
        try:
            call_id = id if isinstance(id, UUID) else UUID(str(id))
        except (ValueError, TypeError, AttributeError):
            raise _invalid() from None
        _integer(actual_micro, optional=True)
        _integer(input_tokens, optional=True, maximum=1_000_000_000)
        _integer(output_tokens, optional=True, maximum=1_000_000_000)
        if not isinstance(code, str) or CODE.fullmatch(code) is None:
            raise _invalid()
        if provider_request_id is not None and (
            not isinstance(provider_request_id, str)
            or REQUEST_ID.fullmatch(provider_request_id) is None
        ):
            raise _invalid()
        with self._transaction() as (connection, now, day):
            row = connection.execute(sa.select(model_calls).where(model_calls.c.call_id == call_id))
            row = row.mappings().one_or_none()
            if row is None:
                raise ModelError("model_budget_not_found", "未找到模型调用预留", status=404)
            if row["state"] == "settled" or (row["state"] == "uncertain" and actual_micro is None):
                raise ModelError(
                    "model_budget_already_settled", "该模型调用已处理，不允许重复结算", status=409
                )
            known = actual_micro is not None
            values = {
                "actual_micro": actual_micro,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "code": code,
                "provider_request_id": provider_request_id,
                "state": "settled" if known else "uncertain",
                "overrun": code == "usage_overrun"
                or (known and actual_micro > row["estimated_micro"]),
                "settled_at": now if known else None,
                "settled_day": day if known else None,
            }
            connection.execute(
                sa.update(model_calls).where(model_calls.c.call_id == call_id).values(**values)
            )
            result = {"call_id": str(call_id), **values}
            result["settled_at"] = now.isoformat() if known else None
            result["settled_day"] = day.isoformat() if known else None
            result["budget"] = self._snapshot(connection, now, day)
            if on_settled is not None:
                on_settled(connection, result)
            return result
