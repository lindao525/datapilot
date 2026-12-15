"""Versioned benchmark contracts. Saved observations contain no credentials."""

from datetime import date
from typing import Literal

from pydantic import Field, model_validator

from datapilot.semantic.models import Contract, DimensionFilter, QueryRequest


class DatasetPin(Contract):
    dataset_id: str
    seed: int
    background_orders: int
    table_files: dict[str, dict]
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")


class EvaluationCase(Contract):
    id: str = Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")
    question: str = Field(min_length=1, max_length=2000)
    principal_id: str
    org_id: str
    mandatory_filters: tuple[DimensionFilter, ...] = ()
    expected_status: Literal["completed", "clarification_required", "unsupported"]
    expected_requests: tuple[QueryRequest, ...] = ()
    require_report: bool = True

    @model_validator(mode="after")
    def complete_contract(self):
        if (self.expected_status == "completed") != bool(self.expected_requests):
            raise ValueError("only completed cases have expected requests")
        if self.expected_status != "completed" and self.require_report:
            raise ValueError("non-completed cases cannot require reports")
        return self


class EvaluationSuite(Contract):
    version: Literal["retail-eval-1.0.0"]
    reference_date: date
    dataset: DatasetPin
    cases: tuple[EvaluationCase, ...] = Field(min_length=8, max_length=8)

    @model_validator(mode="after")
    def unique_cases(self):
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("duplicate evaluation case")
        return self


class CaseScore(Contract):
    case_id: str
    status: Literal["passed", "failed", "missing", "incomplete"]
    passed: bool
    dimensions: dict[str, bool | None]
    failures: tuple[str, ...]
