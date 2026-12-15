"""Finite chart protocol. Exact business numbers are strings; only geometry is float."""

import json
import re
from decimal import Decimal, localcontext
from typing import Annotated, Literal

from pydantic import ConfigDict, Field, model_validator

from datapilot.semantic.models import Contract, DimensionFilter, PeriodSpec

VERSION = "datapilot-charts-1.0.0"
MAX_BYTES = 1024 * 1024
Hash = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Label = Annotated[str, Field(min_length=1, max_length=160)]
Exact = Annotated[str, Field(pattern=r"^-?(?:0|[1-9][0-9]{0,39})(?:\.[0-9]{1,6})?$")]
Coordinate = Annotated[float, Field(ge=0, le=1, allow_inf_nan=False, strict=True)]
Status = Literal["available", "empty", "unavailable"]
StepID = Annotated[str, Field(pattern=r"^s[1-9][0-9]?$")]
UUIDText = Annotated[str, Field(pattern=r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")]


class StrictChart(Contract):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True, strict=True)


class Evidence(StrictChart):
    step_id: StepID
    plan_id: Hash
    component: Literal["current", "baseline_inferred", "group", "change"]


class ChartMetric(StrictChart):
    id: Annotated[str, Field(min_length=1, max_length=64)]
    title: Label
    unit: Literal["CNY_cent", "CNY", "orders", "ratio"]
    display_unit: Literal["元", "单", "%"]


class Point(StrictChart):
    key: Hash
    label: Label
    dimensions: Annotated[
        dict[
            Literal["channel", "region", "category"],
            Annotated[str, Field(min_length=1, max_length=100)],
        ],
        Field(max_length=3),
    ]
    series: Literal["value", "current", "baseline"]
    exact: Exact | None
    display: Annotated[str, Field(min_length=1, max_length=200)]
    unavailable_reason: Annotated[str, Field(max_length=80)] | None
    position: Coordinate | None
    x: Coordinate | None
    period: PeriodSpec | None
    evidence: Annotated[list[Evidence], Field(min_length=1, max_length=12)]
    contribution_ratio: Exact | None
    contribution_unavailable_reason: Literal["zero_total_change"] | None

    @model_validator(mode="after")
    def null_geometry(self):
        if (self.exact is None) != (self.position is None):
            raise ValueError("missing values must have no numerical position")
        if self.exact is None and not self.unavailable_reason:
            raise ValueError("missing values require an explicit reason")
        if self.exact is not None and self.unavailable_reason is not None:
            raise ValueError("available values cannot have a missing-value reason")
        return self


class Tick(StrictChart):
    position: Coordinate
    exact: Exact
    label: Annotated[str, Field(min_length=1, max_length=200)]


class Axis(StrictChart):
    min_exact: Exact
    max_exact: Exact
    zero: Coordinate
    ticks: Annotated[list[Tick], Field(min_length=2, max_length=5)]


class Link(StrictChart):
    from_key: Hash
    to_key: Hash


class Chart(StrictChart):
    id: Hash
    type: Literal["grouped_bar", "period_comparison", "contribution_bar", "time_series"]
    title: Label
    metric: ChartMetric
    status: Status
    reason: Annotated[str, Field(max_length=80)] | None
    period: PeriodSpec
    baseline_period: PeriodSpec | None
    filters: Annotated[list[DimensionFilter], Field(max_length=3)]
    points: Annotated[list[Point], Field(max_length=100)]
    axis: Axis
    point_count: Annotated[int, Field(ge=0, le=100)]
    omitted_count: Annotated[int, Field(ge=0)]
    warnings: Annotated[list[Label], Field(max_length=12)]
    links: Annotated[list[Link], Field(max_length=99)]

    @model_validator(mode="after")
    def identities(self):
        keys = [point.key for point in self.points]
        if self.point_count != len(keys) or len(set(keys)) != len(keys):
            raise ValueError("chart point identities/count mismatch")
        if self.type != "time_series" and self.links:
            raise ValueError("only time series may have links")
        if any(link.from_key not in keys or link.to_key not in keys for link in self.links):
            raise ValueError("link references a missing point")
        expected = (
            "empty"
            if not self.points
            else "unavailable"
            if all(p.exact is None for p in self.points)
            else "available"
        )
        if self.status != expected or (self.reason is None) != (self.status == "available"):
            raise ValueError("chart status does not describe its observations")
        units = {"CNY_cent": "元", "CNY": "元", "orders": "单", "ratio": "%"}
        if self.metric.display_unit != units[self.metric.unit]:
            raise ValueError("display unit does not match canonical unit")
        grammar = (
            r"-?\d{1,40}"
            if self.metric.unit in {"CNY_cent", "orders"}
            else rf"-?\d{{1,40}}\.\d{{{2 if self.metric.unit == 'CNY' else 6}}}"
        )
        with localcontext() as context:
            context.prec = 100
            minimum, maximum = Decimal(self.axis.min_exact), Decimal(self.axis.max_exact)
            if not minimum <= 0 <= maximum or minimum == maximum:
                raise ValueError("axis must span zero with a positive range")
            width = maximum - minimum

            def matches(position, exact):
                return abs(Decimal(str(position)) - (Decimal(exact) - minimum) / width) < Decimal(
                    "1e-12"
                )

            if not matches(self.axis.zero, "0"):
                raise ValueError("zero axis position mismatch")
            if [t.position for t in self.axis.ticks] != sorted(
                {t.position for t in self.axis.ticks}
            ):
                raise ValueError("axis ticks must be distinct and ordered")
            for tick in self.axis.ticks:
                if not matches(tick.position, tick.exact):
                    raise ValueError("tick position mismatch")
            for point in self.points:
                if point.exact is not None and (
                    not re.fullmatch(grammar, point.exact)
                    or abs(Decimal(point.exact)) >= 10**40
                    or not matches(point.position, point.exact)
                ):
                    raise ValueError("point canonical unit/position mismatch")
                if self.type == "time_series":
                    if point.x is None or point.period is None:
                        raise ValueError("time observations require a date coordinate")
                elif point.x is not None:
                    raise ValueError("only time observations may have date coordinates")
                if self.type == "time_series" and point.dimensions:
                    raise ValueError("total time observations cannot claim group dimensions")
                if self.type == "contribution_bar":
                    if (point.contribution_ratio is None) != (
                        point.contribution_unavailable_reason == "zero_total_change"
                    ):
                        raise ValueError("missing contribution ratios require a separate reason")
                elif (
                    point.contribution_ratio is not None
                    or point.contribution_unavailable_reason is not None
                ):
                    raise ValueError("only contribution charts may contain contribution ratios")
        by_key = {p.key: p for p in self.points}
        seen_links = set()
        for link in self.links:
            left, right = by_key[link.from_key], by_key[link.to_key]
            pair = (link.from_key, link.to_key)
            if (
                pair in seen_links
                or left.exact is None
                or right.exact is None
                or left.series != right.series
                or left.x >= right.x
                or left.period.end != right.period.start
                or left.period.kind != right.period.kind
            ):
                raise ValueError("link crosses a missing or nonadjacent observation")
            seen_links.add(pair)
        return self


class DataBatch(StrictChart):
    dataset_id: Annotated[str, Field(min_length=1, max_length=100)]
    manifest_sha256: Hash
    imported_at: Annotated[str, Field(min_length=1, max_length=64)]


class Source(StrictChart):
    catalog_version: Annotated[str, Field(min_length=1, max_length=64)]
    catalog_sha256: Hash
    step_ids: Annotated[list[StepID], Field(max_length=6)]
    plan_ids: Annotated[list[Hash], Field(max_length=6)]
    data_batch: DataBatch | None
    model_call_refs: Annotated[list[UUIDText], Field(max_length=8)]


class ChartBundle(StrictChart):
    version: Literal["datapilot-charts-1.0.0"] = VERSION
    query_id: UUIDText
    result_sha256: Hash
    status: Status
    reason: Annotated[str, Field(max_length=80)] | None
    charts: Annotated[list[Chart], Field(max_length=64)]
    warnings: Annotated[list[Label], Field(max_length=12)]
    omitted_count: Annotated[int, Field(ge=0)]
    source: Source

    @model_validator(mode="after")
    def byte_limit(self):
        encoded = json.dumps(self.model_dump(mode="json"), ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > MAX_BYTES:
            raise ValueError("chart bundle exceeds one MiB")
        if len({chart.id for chart in self.charts}) != len(self.charts):
            raise ValueError("duplicate chart identity")
        if len(self.source.step_ids) != len(self.source.plan_ids) or len(
            set(self.source.step_ids)
        ) != len(self.source.step_ids):
            raise ValueError("source step/plan identities mismatch")
        plans = dict(zip(self.source.step_ids, self.source.plan_ids, strict=True))
        if any(
            plans.get(reference.step_id) != reference.plan_id
            for chart in self.charts
            for point in chart.points
            for reference in point.evidence
        ):
            raise ValueError("point evidence is outside the bundle source")
        return self
