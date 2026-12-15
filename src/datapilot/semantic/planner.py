"""Normalize metric meaning, comparable periods and trusted access scope before SQL."""

from datetime import date, datetime, time
from zoneinfo import ZoneInfo

from datapilot.semantic.catalog import (
    PUBLISHED_SHA256,
    digest,
    normalize_term,
    resolve_metric,
    validate_scope,
)
from datapilot.semantic.dimension_values import mandatory_value_sets, normalize_filter_values
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import QueryPlan, QueryRequest


def next_month(value):
    try:
        return date(value.year + value.month // 12, value.month % 12 + 1, 1)
    except (ValueError, OverflowError):
        raise SemanticError("invalid_period", "日期超出可表示的日历范围") from None


def validate_period(period):
    days = (period.end - period.start).days
    if not 1 <= days <= 366:
        raise SemanticError("invalid_period", "时间范围必须为正且不超过366天")
    if period.kind == "calendar_month" and (
        period.start.day != 1 or period.end != next_month(period.start)
    ):
        raise SemanticError("invalid_calendar_month", "自然月必须从月初到下月月初，结束边界不包含")
    if period.kind == "month_to_date" and (
        period.start.day != 1 or period.end > next_month(period.start)
    ):
        raise SemanticError("invalid_month_to_date", "月内截至期间必须从月初开始且不超过该月")


def validate_comparison(request):
    current = request.period
    validate_period(current)
    if request.comparison is None:
        return
    previous = request.comparison.period
    validate_period(previous)
    comparable = current.kind == previous.kind and previous.end <= current.start
    if comparable and current.kind != "calendar_month":
        comparable = (current.end - current.start) == (previous.end - previous.start)
    basis = request.comparison.basis
    if comparable and basis == "previous_period":
        if current.kind == "month_to_date":
            comparable = next_month(previous.start) == current.start
        else:
            comparable = previous.end == current.start
    if comparable and basis == "year_over_year":
        try:
            comparable = previous.start == current.start.replace(
                year=current.start.year - 1
            ) and previous.end == current.end.replace(year=current.end.year - 1)
        except ValueError:
            comparable = False
    if not comparable:
        raise SemanticError(
            "incomparable_periods", "比较期间的类型、长度或对齐方式不一致，需要调整时间口径"
        )


def utc_bounds(period, catalog):
    from datetime import UTC

    zone = ZoneInfo(catalog.business_timezone)
    try:
        return (
            datetime.combine(period.start, time.min, zone).astimezone(UTC),
            datetime.combine(period.end, time.min, zone).astimezone(UTC),
        )
    except (ValueError, OverflowError):
        raise SemanticError("invalid_period", "日期无法转换为有效的业务时间边界") from None


def plan_query(request, scope, catalog):
    validate_scope(scope, catalog)
    if request.catalog_version != catalog.version:
        raise SemanticError(
            "catalog_version_unavailable", "计划必须使用指定的已发布目录版本", status=409
        )
    validate_comparison(request)
    utc_bounds(request.period, catalog)
    if request.comparison:
        utc_bounds(request.comparison.period, catalog)
    metrics = [resolve_metric(name, scope, catalog) for name in request.metrics]
    if (
        any(normalize_term(term) == "净销售额环比" for term in request.metrics)
        and request.comparison
        and request.comparison.basis != "previous_period"
    ):
        raise SemanticError("comparison_basis_mismatch", "环比名称要求相邻期间比较")
    if len({metric.id for metric in metrics}) != len(metrics):
        raise SemanticError("duplicate_metric", "不同名称指向同一指标，请去掉重复选择")
    if len(set(request.group_by)) != len(request.group_by):
        raise SemanticError("duplicate_dimension", "分组维度不能重复")
    if set(request.group_by) - scope.dimension_ids:
        raise SemanticError(
            "dimension_not_available", "分组维度不存在或不在当前授权范围", status=403
        )
    filters = []
    names = set()
    mandatory = mandatory_value_sets(scope)
    for item in request.filters:
        if item.dimension not in scope.dimension_ids or item.dimension in names:
            raise SemanticError("filter_not_available", "筛选维度不可用或重复", status=403)
        names.add(item.dimension)
        canonical_values = normalize_filter_values(item.dimension, item.values, catalog)
        if item.dimension in mandatory and set(canonical_values) - mandatory[item.dimension]:
            raise SemanticError("scope_conflict", "筛选条件超出当前主体的数据范围", status=403)
        filters.append(item.model_copy(update={"values": canonical_values}))
    for metric in metrics:
        if set(request.group_by) - set(metric.dimensions):
            raise SemanticError("metric_dimension_mismatch", "指标不支持所选维度")
        if metric.requires_comparison and request.comparison is None:
            raise SemanticError("comparison_required", "变化指标需要明确的可比基期")
        if metric.requires_grouping and not request.group_by:
            raise SemanticError("grouping_required", "贡献率需要至少一个分组维度")
    normalized = QueryRequest(
        **(
            request.model_dump()
            | {
                "metrics": tuple(item.id for item in metrics),
                "filters": tuple(sorted(filters, key=lambda item: item.dimension)),
            }
        )
    )
    warnings = []
    if any(not item.additive for item in metrics):
        warnings.append("去重数和比率不能直接跨组或跨期间相加；总体会独立计算")
    warnings.append("期间净额按支付与退款各自成功时间归期；不从变化贡献直接推断因果")
    scope_hash = digest(scope)
    payload = {
        "request": normalized.model_dump(mode="json"),
        "catalog": PUBLISHED_SHA256[catalog.version],
        "scope": scope_hash,
    }
    return QueryPlan(
        plan_id=digest(payload),
        catalog_sha256=PUBLISHED_SHA256[catalog.version],
        scope_sha256=scope_hash,
        request=normalized,
        warnings=tuple(warnings),
    )


def public_plan(plan, scope, catalog):
    start, end = utc_bounds(plan.request.period, catalog)
    return {
        "plan_id": plan.plan_id,
        "catalog_version": catalog.version,
        "catalog_sha256": plan.catalog_sha256,
        "scope": {"principal_id": scope.principal_id, "org_id": scope.org_id, "label": scope.label},
        "selection": plan.request.model_dump(mode="json"),
        "utc_period": {"start_inclusive": start.isoformat(), "end_exclusive": end.isoformat()},
        "warnings": list(plan.warnings),
        "execution_status": "planned_not_executed",
    }
