"""Scoped, bounded audit/metrics reads. Never decrypt, execute, or repair facts."""

from contextlib import contextmanager
from datetime import timedelta
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.exc import SQLAlchemyError

from datapilot.analysis.journal import _scope, _uuid
from datapilot.observability.audit_models import (
    ATTEMPT_FIELDS,
    BUCKETS_MS,
    DISPATCH_FIELDS,
    EVENT_FIELDS,
    LIMITS,
    MCP_FIELDS,
    MODEL_FIELDS,
    REPORT_FIELDS,
    SPAN_FIELDS,
    financial_summary,
    project,
    public,
    tool_projection,
)
from datapilot.observability.models import KINDS, NAMES
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_observability import execution_spans
from datapilot.persistence.schema_queries import query_events, query_runs
from datapilot.persistence.schema_recovery import (
    analysis_attempts,
    analysis_jobs,
    analysis_operations,
)
from datapilot.persistence.schema_reports import report_artifacts
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.persistence.schema_tools import call_events
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

TOOLS = ("get_catalog", "plan_metrics", "query_metrics", "query_sql")
QUERY_STATUSES = (
    "running",
    "completed",
    "clarification_required",
    "unsupported",
    "failed",
    "cancelled",
)


def _owner(table, scope):
    return sa.and_(
        table.c.principal_id == scope.principal_id,
        table.c.org_id == scope.org_id,
        table.c.scope_sha256 == digest(scope),
    )


def _query_gate(scope):
    # A direct query may have no job. If it has one, both records must agree.
    job = analysis_jobs.alias("audit_job_gate")
    return sa.and_(
        _owner(query_runs, scope),
        ~sa.exists().where(job.c.query_id == query_runs.c.query_id, ~_owner(job, scope)),
    )


def _rows(connection, statement):
    return list(connection.execute(statement).mappings().all())


def _columns(table, names):
    return [table.c[name] for name in names]


def _identifiers(values, codes):
    result = set()
    for value in values:
        if value is None:
            continue
        try:
            result.add(value if isinstance(value, UUID) else UUID(value))
        except (ValueError, TypeError, AttributeError):
            codes.add("invalid_call_reference")
    return result


class AuditReader:
    def __init__(self, engine):
        self.engine = engine

    @contextmanager
    def _transaction(self):
        try:
            with self.engine.begin() as connection:
                connection.exec_driver_sql(
                    "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY"
                )
                connection.exec_driver_sql("SET LOCAL statement_timeout='5s'")
                connection.exec_driver_sql("SET LOCAL lock_timeout='1s'")
                if (
                    connection.exec_driver_sql("SELECT current_user").scalar_one()
                    != "datapilot_app"
                ):
                    raise SemanticError("audit_read_unavailable", "审计读取身份无效", status=503)
                yield connection
        except SQLAlchemyError:
            raise SemanticError(
                "audit_read_unavailable", "审计读取暂时不可用", status=503
            ) from None

    @staticmethod
    def _page(connection, table, fields, predicate, ordering, key, truncated):
        rows = _rows(
            connection,
            sa.select(*_columns(table, fields))
            .where(predicate)
            .order_by(*ordering)
            .limit(LIMITS[key] + 1),
        )
        truncated[key] = len(rows) > LIMITS[key]
        return rows[: LIMITS[key]]

    @staticmethod
    def _unambiguous(connection, table, column, identifiers, query_id, codes):
        if not identifiers:
            return identifiers
        conflicts = set(
            connection.scalars(
                sa.select(column)
                .where(column.in_(identifiers), table.c.query_id != query_id)
                .distinct()
            ).all()
        )
        if conflicts:
            codes.add("conflicting_call_reference")
        return identifiers - conflicts

    def audit(self, query_id, scope):
        query_id = _uuid(query_id)
        _scope(scope)
        codes, truncated = set(), {key: False for key in LIMITS}
        with self._transaction() as connection:
            run = (
                connection.execute(
                    sa.select(
                        query_runs.c.status,
                        query_runs.c.started_at,
                        query_runs.c.finished_at,
                        query_runs.c.result["evidence"]["model_call_refs"].label("model_refs"),
                        query_runs.c.result["evidence"]["tool_calls"].label("tool_refs"),
                    ).where(query_runs.c.query_id == query_id, _query_gate(scope))
                )
                .mappings()
                .one_or_none()
            )
            if run is None:
                raise SemanticError("audit_query_not_found", "未找到当前身份可见的任务", status=404)
            as_of = connection.scalar(sa.select(sa.func.current_timestamp()))
            job_status = connection.scalar(
                sa.select(analysis_jobs.c.status).where(
                    analysis_jobs.c.query_id == query_id, _owner(analysis_jobs, scope)
                )
            )

            def by_query(table):
                return table.c.query_id == query_id

            events = self._page(
                connection,
                query_events,
                EVENT_FIELDS,
                by_query(query_events),
                [query_events.c.sequence],
                "events",
                truncated,
            )
            spans = self._page(
                connection,
                execution_spans,
                SPAN_FIELDS,
                sa.and_(by_query(execution_spans), _owner(execution_spans, scope)),
                [execution_spans.c.started_at, execution_spans.c.span_id],
                "spans",
                truncated,
            )
            operations = self._page(
                connection,
                analysis_operations,
                ("model_call_id", "client_call_id"),
                by_query(analysis_operations),
                [analysis_operations.c.created_at, analysis_operations.c.op_key],
                "operations",
                truncated,
            )
            attempts = self._page(
                connection,
                analysis_attempts,
                ATTEMPT_FIELDS,
                by_query(analysis_attempts),
                [analysis_attempts.c.fence],
                "attempts",
                truncated,
            )
            dispatches = self._page(
                connection,
                task_dispatches,
                DISPATCH_FIELDS,
                by_query(task_dispatches),
                [task_dispatches.c.generation],
                "dispatches",
                truncated,
            )
            reports = self._page(
                connection,
                report_artifacts,
                REPORT_FIELDS,
                sa.and_(by_query(report_artifacts), _owner(report_artifacts, scope)),
                [report_artifacts.c.created_at, report_artifacts.c.report_id],
                "reports",
                truncated,
            )
            model_refs = run["model_refs"] if isinstance(run["model_refs"], list) else []
            tool_refs = run["tool_refs"] if isinstance(run["tool_refs"], list) else []
            if (run["model_refs"] is not None and not isinstance(run["model_refs"], list)) or (
                run["tool_refs"] is not None and not isinstance(run["tool_refs"], list)
            ):
                codes.add("invalid_call_reference")
            if len(model_refs) > LIMITS["model_calls"]:
                truncated["model_calls"] = True
            if len(tool_refs) > LIMITS["tool_calls"]:
                truncated["tool_calls"] = True
            linked = [*events, *spans, *operations]
            model_ids = _identifiers(
                [*(row["model_call_id"] for row in linked), *model_refs[: LIMITS["model_calls"]]],
                codes,
            )
            tool_ids = _identifiers(
                [
                    *(row["client_call_id"] for row in linked),
                    *(
                        row.get("client_call_id")
                        for row in tool_refs[: LIMITS["tool_calls"]]
                        if isinstance(row, dict)
                    ),
                ],
                codes,
            )
            for table in (analysis_operations, query_events, execution_spans):
                model_ids = self._unambiguous(
                    connection, table, table.c.model_call_id, model_ids, query_id, codes
                )
                tool_ids = self._unambiguous(
                    connection, table, table.c.client_call_id, tool_ids, query_id, codes
                )
            # Historical snapshots can be the only exact binding. Conflicts there
            # invalidate a binding just like conflicts in newer operation rows.
            legacy_refs = query_runs.c.result["evidence"]["model_call_refs"]
            legacy_conflicts = (
                set(
                    connection.scalars(
                        sa.select(model_calls.c.call_id).where(
                            model_calls.c.call_id.in_(model_ids),
                            sa.exists().where(
                                query_runs.c.query_id != query_id,
                                legacy_refs.op("@>")(
                                    sa.func.jsonb_build_array(
                                        sa.cast(model_calls.c.call_id, sa.Text)
                                    )
                                ),
                            ),
                        )
                    ).all()
                )
                if model_ids
                else set()
            )
            if legacy_conflicts:
                codes.add("conflicting_call_reference")
                model_ids -= legacy_conflicts
            legacy_tool_refs = query_runs.c.result["evidence"]["tool_calls"]
            legacy_tool_conflicts = (
                set(
                    connection.scalars(
                        sa.select(call_events.c.client_call_id)
                        .where(
                            call_events.c.client_call_id.in_(tool_ids),
                            sa.exists().where(
                                query_runs.c.query_id != query_id,
                                legacy_tool_refs.op("@>")(
                                    sa.func.jsonb_build_array(
                                        sa.func.jsonb_build_object(
                                            "client_call_id",
                                            sa.cast(call_events.c.client_call_id, sa.Text),
                                        )
                                    )
                                ),
                            ),
                        )
                        .distinct()
                    ).all()
                )
                if tool_ids
                else set()
            )
            if legacy_tool_conflicts:
                codes.add("conflicting_call_reference")
                tool_ids -= legacy_tool_conflicts
            if len(model_ids) > LIMITS["model_calls"]:
                truncated["model_calls"] = True
            if len(tool_ids) > LIMITS["tool_calls"]:
                truncated["tool_calls"] = True
            model_ids = sorted(model_ids, key=str)[: LIMITS["model_calls"]]
            tool_ids = sorted(tool_ids, key=str)[: LIMITS["tool_calls"]]
            models = _rows(
                connection,
                sa.select(*_columns(model_calls, MODEL_FIELDS))
                .where(model_calls.c.call_id.in_(model_ids), _owner(model_calls, scope))
                .order_by(model_calls.c.created_at, model_calls.c.call_id),
            )
            tools = _rows(
                connection,
                sa.select(*_columns(call_events, MCP_FIELDS))
                .where(call_events.c.client_call_id.in_(tool_ids), _owner(call_events, scope))
                .order_by(
                    call_events.c.recorded_at, call_events.c.client_call_id, call_events.c.phase
                )
                .limit(LIMITS["tool_calls"] * 2),
            )
            allowed_models = {row["call_id"] for row in models}
            allowed_tools = {row["client_call_id"] for row in tools}
            if len(allowed_models) != len(model_ids) or len(allowed_tools) != len(tool_ids):
                codes.add("missing_or_inaccessible_call")
            # Do not expose a sidecar reference to another owner's ledger row.
            allowed_servers = {row["server_call_id"] for row in tools if row["server_call_id"]}
            allowed_reports = {row["report_id"] for row in reports}
            allowed_attempts = {row["attempt_id"] for row in attempts}
            allowed_dispatches = {row["dispatch_id"] for row in dispatches}
            server_by_client = {
                row["client_call_id"]: row["server_call_id"]
                for row in tools
                if row["phase"] == "finished"
            }
            reference_sets = (
                ("model_call_id", allowed_models),
                ("client_call_id", allowed_tools),
                ("server_call_id", allowed_servers),
                ("report_id", allowed_reports),
                ("attempt_id", allowed_attempts),
                ("dispatch_id", allowed_dispatches),
            )
            for rows in (events, spans):
                for row in rows:
                    for field, allowed in reference_sets:
                        if row.get(field) is not None and row[field] not in allowed:
                            codes.add("omitted_unverified_reference")
                    if (
                        row.get("server_call_id") is not None
                        and row.get("client_call_id") is not None
                        and server_by_client.get(row["client_call_id"]) != row["server_call_id"]
                    ):
                        codes.add("omitted_unverified_reference")

            def sanitized(row, fields):
                result = project(row, fields)
                for field, allowed in reference_sets:
                    if field in result and row[field] not in allowed:
                        result[field] = None
                if (
                    row.get("server_call_id") is not None
                    and row.get("client_call_id") is not None
                    and server_by_client.get(row["client_call_id"]) != row["server_call_id"]
                ):
                    result["server_call_id"] = None
                return result

            if any(truncated.values()):
                codes.add("bounded_projection_truncated")
            open_spans = any(row["status"] == "open" for row in spans)
            legacy = not spans
            historical = bool(
                allowed_models - {row["model_call_id"] for row in spans}
                or allowed_tools - {row["client_call_id"] for row in spans}
                or {row["attempt_id"] for row in attempts}
                - {row["attempt_id"] for row in spans if row["kind"] == "attempt"}
                or allowed_reports - {row["report_id"] for row in spans}
            )
            kind = (
                "legacy_facts_only"
                if legacy
                else "partial"
                if codes or open_spans or historical
                else "new_spans"
            )
            return {
                "version": "audit.v1",
                "query_id": str(query_id),
                "trace_id": query_id.hex,
                "as_of": public(as_of),
                "coverage": {
                    "kind": kind,
                    "limits": dict(LIMITS),
                    "truncated": truncated,
                    "notes": [
                        "trace_id_is_correlation_only",
                        "no_inferred_durations",
                        "model_cost_from_budget_ledger_only",
                        "model_cost_is_displayed_linked_calls_only",
                        *(["historical_facts_without_spans"] if historical else []),
                    ],
                },
                "summary": {
                    "status": job_status or run["status"],
                    "result_status": run["status"],
                    "started_at": public(run["started_at"]),
                    "finished_at": public(run["finished_at"]),
                    "model_cost": financial_summary(models),
                },
                "spans": [sanitized(row, SPAN_FIELDS) for row in spans],
                "events": [sanitized(row, EVENT_FIELDS) for row in events],
                "model_calls": [project(row, MODEL_FIELDS) for row in models],
                "tool_calls": tool_projection(tools),
                "attempts": [project(row, ATTEMPT_FIELDS) for row in attempts],
                "dispatches": [project(row, DISPATCH_FIELDS) for row in dispatches],
                "reports": [project(row, REPORT_FIELDS) for row in reports],
                "integrity": {"ok": not codes, "codes": sorted(codes)},
            }

    @staticmethod
    def _cost(connection, predicate):
        c = model_calls.c
        sums = [sa.func.count().label("calls")]
        for name, column, condition in (
            ("known_actual_micro", c.actual_micro, None),
            ("reserved_micro", c.estimated_micro, c.state == "reserved"),
            ("uncertain_reserved_micro", c.estimated_micro, c.state == "uncertain"),
            ("input_tokens_known", c.input_tokens, None),
            ("output_tokens_known", c.output_tokens, None),
        ):
            value = sa.func.sum(column)
            if condition is not None:
                value = value.filter(condition)
            sums.append(sa.func.coalesce(value, 0).label(name))
        for name, column in (
            ("unknown_actual_calls", c.actual_micro),
            ("unknown_input_token_calls", c.input_tokens),
            ("unknown_output_token_calls", c.output_tokens),
        ):
            sums.append(sa.func.count().filter(column.is_(None)).label(name))
        row = connection.execute(sa.select(*sums).where(predicate)).mappings().one()
        return {
            "currency": "CNY",
            "unit": "micro_CNY",
            **{key: int(value) for key, value in row.items()},
        }

    @staticmethod
    def _duration(connection, table, predicate, labels):
        duration = table.c.duration_ms if table is execution_spans else table.c.elapsed_ms
        statement = (
            sa.select(
                *labels,
                sa.func.count().label("count"),
                sa.func.sum(duration).label("sum_ms"),
                sa.func.max(duration).label("max_ms"),
                *(
                    sa.func.count().filter(duration <= bound).label(f"bucket_{bound}")
                    for bound in BUCKETS_MS
                ),
            )
            .where(predicate, duration.is_not(None))
            .group_by(*labels)
            .order_by(*labels)
        )
        result = []
        for row in _rows(connection, statement):
            item = {label.key: row[label.key] for label in labels}
            item.update(
                count=int(row["count"]),
                sum_ms=float(row["sum_ms"]),
                max_ms=float(row["max_ms"]),
                bucket_counts=[int(row[f"bucket_{bound}"]) for bound in BUCKETS_MS],
            )
            result.append(item)
        return result

    def metrics(self, scope, window_hours=24):
        _scope(scope)
        if type(window_hours) is not int or not 1 <= window_hours <= 168:
            raise SemanticError("audit_window_invalid", "统计窗口必须为1至168小时", status=422)
        with self._transaction() as connection:
            now = connection.scalar(sa.select(sa.func.current_timestamp()))
            since = now - timedelta(hours=window_hours)
            scoped = (
                sa.select(query_runs.c.query_id)
                .where(
                    _query_gate(scope),
                    query_runs.c.started_at >= since,
                    query_runs.c.started_at <= now,
                )
                .cte("scoped_queries")
            )
            counts = dict(
                connection.execute(
                    sa.select(query_runs.c.status, sa.func.count())
                    .where(query_runs.c.query_id.in_(sa.select(scoped.c.query_id)))
                    .group_by(query_runs.c.status)
                ).all()
            )
            statuses = {status: int(counts.get(status, 0)) for status in QUERY_STATUSES}
            total = sum(statuses.values())
            terminal = total - statuses["running"]
            ledger_gate = sa.and_(
                _owner(model_calls, scope),
                model_calls.c.created_at >= since,
                model_calls.c.created_at <= now,
            )

            # EXISTS avoids multiplying money by repeated events, retries, or span references.
            def linked(ids):
                links = [
                    sa.exists().where(
                        table.c.query_id.in_(ids),
                        table.c.model_call_id == model_calls.c.call_id,
                        *([_owner(table, scope)] if table is execution_spans else []),
                    )
                    for table in (analysis_operations, query_events, execution_spans)
                ]
                refs = query_runs.c.result["evidence"]["model_call_refs"]
                links.append(
                    sa.exists().where(
                        query_runs.c.query_id.in_(ids),
                        _query_gate(scope),
                        refs.op("@>")(
                            sa.func.jsonb_build_array(sa.cast(model_calls.c.call_id, sa.Text))
                        ),
                    )
                )
                return sa.or_(*links)

            task_link = linked(sa.select(scoped.c.query_id))
            scope_cost = self._cost(connection, ledger_gate)
            task_cost = self._cost(connection, sa.and_(ledger_gate, task_link))
            all_scoped = sa.select(query_runs.c.query_id).where(_query_gate(scope))
            unlinked = connection.scalar(
                sa.select(sa.func.count())
                .select_from(model_calls)
                .where(ledger_gate, ~linked(all_scoped))
            )
            span_gate = sa.and_(
                execution_spans.c.query_id.in_(sa.select(scoped.c.query_id)),
                _owner(execution_spans, scope),
                execution_spans.c.status != "open",
                execution_spans.c.started_at >= since,
                execution_spans.c.started_at <= now,
                execution_spans.c.ended_at.is_not(None),
            )
            span_labels = [
                sa.case(
                    (execution_spans.c.kind.in_(tuple(KINDS)), execution_spans.c.kind),
                    else_="other",
                ).label("kind"),
                sa.case(
                    (execution_spans.c.name.in_(tuple(NAMES)), execution_spans.c.name),
                    else_="other",
                ).label("name"),
            ]
            tools_link = sa.or_(
                *(
                    sa.exists().where(
                        table.c.query_id.in_(sa.select(scoped.c.query_id)),
                        table.c.client_call_id == call_events.c.client_call_id,
                        *([_owner(table, scope)] if table is execution_spans else []),
                    )
                    for table in (analysis_operations, query_events, execution_spans)
                ),
                sa.exists().where(
                    query_runs.c.query_id.in_(sa.select(scoped.c.query_id)),
                    _query_gate(scope),
                    query_runs.c.result["evidence"]["tool_calls"].op("@>")(
                        sa.func.jsonb_build_array(
                            sa.func.jsonb_build_object(
                                "client_call_id", sa.cast(call_events.c.client_call_id, sa.Text)
                            )
                        )
                    ),
                ),
            )
            tool_gate = sa.and_(
                _owner(call_events, scope),
                tools_link,
                call_events.c.phase == "finished",
                call_events.c.recorded_at >= since,
                call_events.c.recorded_at <= now,
            )
            tool_label = sa.case(
                (call_events.c.tool.in_(TOOLS), call_events.c.tool), else_="other"
            ).label("tool")
            return {
                "version": "metrics.v1",
                "as_of": public(now),
                "window_hours": window_hours,
                "window_start": public(since),
                "coverage": {
                    "scope": "current_principal_org_full_scope",
                    "task_window_basis": "query_started_at",
                    "ledger_window_basis": "call_created_at",
                    "notes": [
                        "not_project_global_billing",
                        "legacy_duration_unknown",
                        "unlinked_includes_standalone_or_missing_task_links",
                        "duration_buckets_are_cumulative",
                    ],
                },
                "tasks": {
                    "total": total,
                    "terminal": terminal,
                    "succeeded": statuses["completed"],
                    "success_rate": statuses["completed"] / terminal if terminal else None,
                    "status_counts": statuses,
                },
                "model_cost": {
                    "scope_window": scope_cost,
                    "task_linked": task_cost,
                    "legacy_unlinked_calls": int(unlinked),
                },
                "durations": {
                    "unit": "ms",
                    "buckets_ms": list(BUCKETS_MS),
                    "spans": self._duration(connection, execution_spans, span_gate, span_labels),
                    "mcp": self._duration(connection, call_events, tool_gate, [tool_label]),
                },
            }
