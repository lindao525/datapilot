"""Validate afresh, estimate without ANALYZE, and execute through the reader role only."""

import json
import math
from datetime import date, datetime
from decimal import Decimal
from time import monotonic

from sqlalchemy.exc import DBAPIError, TimeoutError

from datapilot.identity.database import (
    bind_reader_scope,
    prepare_reader_delegation,
    verify_reader_scope,
)
from datapilot.query.policy import DEFAULT_LIMITS, POLICY_VERSION, check_query, deny
from datapilot.semantic.errors import SemanticError


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


def cell(value):
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    if isinstance(value, Decimal) and value.is_finite():
        return str(value)  # Never lose exact PostgreSQL NUMERIC precision through float.
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    deny("unsupported_result", "查询返回了不支持的值类型")


def inspect_plan(plan, limits):
    pending = [plan]
    maximum_cost = 0.0
    maximum_rows = 0
    while pending:
        node = pending.pop()
        if not isinstance(node, dict):
            deny("invalid_query_plan", "数据库未返回可检查的执行计划")
        cost, rows = node.get("Total Cost", 0), node.get("Plan Rows", 0)
        if not isinstance(cost, (int, float)) or not math.isfinite(cost):
            deny("invalid_query_plan", "执行计划成本不可用")
        if not isinstance(rows, int) or rows < 0:
            deny("invalid_query_plan", "执行计划行数不可用")
        maximum_cost = max(maximum_cost, cost)
        maximum_rows = max(maximum_rows, rows)
        pending.extend(node.get("Plans", []))
    # Inspect children too: an outer LIMIT can conceal a very large inner sort or join.
    if maximum_cost > limits.max_plan_cost or maximum_rows > limits.max_plan_rows:
        deny("query_cost_exceeded", "查询估算成本或中间行数过高，请缩小范围或先聚合")
    return {"maximum_total_cost": maximum_cost, "maximum_plan_rows": maximum_rows}


def execute_query(engine, sql, scope, *, catalog=None, limits=DEFAULT_LIMITS):
    checked = check_query(sql, scope, catalog=catalog, limits=limits)
    delegation = prepare_reader_delegation(engine, scope)
    started = monotonic()

    def refresh_timeout(connection):
        remaining = limits.statement_timeout_ms - int((monotonic() - started) * 1000)
        if remaining < 1:
            deny("query_timeout", "查询超过应用执行时限")
        # SET uses an ordinary cursor even while the named result cursor stays open.
        connection.execution_options(stream_results=False, yield_per=None).exec_driver_sql(
            f"SET LOCAL statement_timeout = {remaining}"
        )

    try:
        with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
            with connection.begin():
                connection.exec_driver_sql("SET TRANSACTION READ ONLY")
                connection.exec_driver_sql("SET LOCAL search_path = pg_catalog")
                connection.exec_driver_sql("SET LOCAL timezone = 'UTC'")
                connection.exec_driver_sql("SET LOCAL standard_conforming_strings = on")
                connection.exec_driver_sql(
                    f"SET LOCAL statement_timeout = {limits.statement_timeout_ms}"
                )
                connection.exec_driver_sql(f"SET LOCAL lock_timeout = {limits.lock_timeout_ms}")
                connection.exec_driver_sql("SET LOCAL idle_in_transaction_session_timeout = '5s'")
                bind_reader_scope(connection, scope, delegation=delegation)
                refresh_timeout(connection)
                explained = connection.exec_driver_sql(
                    "EXPLAIN (FORMAT JSON) " + checked.sql, checked.parameters
                ).scalar_one()
                estimates = inspect_plan(explained[0]["Plan"], limits)
                rows = []
                size = 0
                refresh_timeout(connection)
                # Fetch bounded batches to avoid hundreds of control round trips.
                # Each row is checked; byte limits bound the response, not driver memory.
                result = connection.execution_options(
                    stream_results=True, max_row_buffer=32, yield_per=32
                ).exec_driver_sql(checked.sql, checked.parameters)
                try:
                    columns = list(result.keys())
                    while True:
                        refresh_timeout(connection)
                        batch = result.fetchmany(32)
                        if not batch:
                            break
                        for raw in batch:
                            if monotonic() - started > limits.statement_timeout_ms / 1000:
                                deny("query_timeout", "查询超过应用执行时限")
                            if len(rows) >= limits.max_rows:
                                deny("result_rows_exceeded", "结果行数超过上限，请缩小范围或聚合")
                            row = [cell(value) for value in raw]
                            size += len(json_bytes(row))
                            if size > limits.max_result_bytes:
                                deny("result_bytes_exceeded", "结果字节数超过上限，请缩小范围")
                            rows.append(row)
                finally:
                    result.close()
                verify_reader_scope(connection, scope)
                response = {
                    "fingerprint": checked.fingerprint,
                    "policy_version": POLICY_VERSION,
                    "scope_sha256": checked.scope_sha256,
                    "columns": columns,
                    "rows": rows,
                    "row_count": len(rows),
                    "truncated": False,
                    "estimates": estimates,
                    "execution_source": "postgresql_sql_gateway",
                }
                if len(json_bytes(response)) > limits.max_result_bytes:
                    deny("result_bytes_exceeded", "结果含元数据后的字节数超过上限")
                return response
    except DBAPIError as error:
        state = getattr(error.orig, "sqlstate", None)
        code, message = {
            "57014": ("query_timeout", "数据库已终止超时查询"),
            "55P03": ("query_lock_timeout", "查询等待锁超时"),
            "42501": ("database_access_denied", "数据库拒绝该操作"),
        }.get(state, ("query_execution_failed", "查询执行失败，请检查类型、计算或连接状态"))
        raise SemanticError(code, message) from None
    except TimeoutError:
        raise SemanticError("query_pool_busy", "查询连接繁忙，请稍后重试", status=503) from None
