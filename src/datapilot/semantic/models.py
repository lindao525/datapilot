"""Immutable semantic contracts; request objects cannot claim identity or SQL."""

import re
from datetime import date
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer, field_validator

Name = Annotated[str, Field(min_length=1, max_length=64)]


class Contract(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)


class Metric(Contract):
    id: Name
    title: Name
    aliases: tuple[Name, ...]
    formula_id: Literal[
        "paid", "refund", "net", "orders", "aov", "change", "growth", "contribution"
    ]
    formula: str
    unit: Literal["CNY_cent", "CNY", "orders", "ratio"]
    dimensions: tuple[Name, ...]
    additive: bool
    requires_comparison: bool = False
    requires_grouping: bool = False
    empty_policy: str
    time_policy: Literal["success_event_time"] = "success_event_time"


class Dimension(Contract):
    id: Name
    title: Name
    column: Name
    description: str


class ColumnDefinition(Contract):
    name: Name
    datatype: Literal["varchar", "text", "timestamptz", "bigint"]
    nullable_in_contract: bool = False


class DatasetDefinition(Contract):
    id: Name
    source: Literal["retail.metric_events"]
    grain: str
    columns: tuple[Name, ...]
    column_types: tuple[ColumnDefinition, ...]
    relation_paths: tuple[str, ...]
    join_rule: str


class Catalog(Contract):
    version: Name
    business_timezone: Literal["Asia/Shanghai"]
    currency: Literal["CNY"]
    dataset: DatasetDefinition
    dimensions: tuple[Dimension, ...]
    metrics: tuple[Metric, ...]


class DimensionFilter(Contract):
    dimension: Name
    values: Annotated[
        tuple[Annotated[str, Field(min_length=1, max_length=100)], ...],
        Field(min_length=1, max_length=20),
    ]


class TrustedScope(Contract):
    principal_id: Name
    label: str
    org_id: Name
    metric_ids: frozenset[Name]
    dimension_ids: frozenset[Name]
    mandatory_filters: tuple[DimensionFilter, ...] = ()

    @field_serializer("metric_ids", "dimension_ids")
    def sorted_permissions(self, value):
        return sorted(value)


class AccessRecord(Contract):
    token: SecretStr
    scope: TrustedScope


class AccessFile(Contract):
    principals: Annotated[tuple[AccessRecord, ...], Field(min_length=1, max_length=20)]


class PeriodSpec(Contract):
    kind: Literal["calendar_month", "date_range", "month_to_date"]
    start: date = Field(
        description="业务时区的YYYY-MM-DD日历日期，包含该日；期间统一为[start,end)。"
    )
    end: date = Field(
        description=(
            "业务时区的YYYY-MM-DD排他结束日期，不包含该日。用户明确包含末日时，"
            "在业务时区按日历给末日加一个自然日作为end；用户已给左闭右开边界时保持原end，不重复加一天。"
            "完整自然月的end为下月1日；此规则同样适用于comparison.period。"
        )
    )

    @field_validator("start", "end", mode="before")
    @classmethod
    def calendar_dates_only(cls, value):
        if type(value) is date or (
            isinstance(value, str) and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value)
        ):
            return value
        raise ValueError("period dates must be explicit YYYY-MM-DD business calendar dates")


class ComparisonSpec(Contract):
    basis: Literal["previous_period", "year_over_year", "custom"]
    period: PeriodSpec


class QueryRequest(Contract):
    catalog_version: Name
    metrics: Annotated[tuple[Name, ...], Field(min_length=1, max_length=8)]
    period: PeriodSpec
    comparison: ComparisonSpec | None = None
    group_by: Annotated[tuple[Name, ...], Field(max_length=2)] = ()
    filters: Annotated[tuple[DimensionFilter, ...], Field(max_length=3)] = ()


class QueryPlan(Contract):
    plan_id: str
    catalog_sha256: str
    scope_sha256: str
    request: QueryRequest
    warnings: tuple[str, ...]
