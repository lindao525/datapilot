"""Final acceptance contracts, independent of the frozen lesson-21 evaluator."""

import hashlib
from datetime import date
from typing import Literal

from pydantic import Field, model_validator

from datapilot.analysis.plans import TaskLimits
from datapilot.evaluation.models import DatasetPin, EvaluationCase
from datapilot.evaluation.suite import request_key
from datapilot.semantic.catalog import digest
from datapilot.semantic.models import Contract


class AcceptanceCase(EvaluationCase):
    question_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    request_sequence_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    coverage: tuple[str, ...] = Field(min_length=1)
    min_steps: int = Field(ge=1, le=6, strict=True)
    # Zero-based expected-request indices (prerequisite, dependent), not step names.
    expected_dependencies: tuple[tuple[int, int], ...] = ()

    @model_validator(mode="after")
    def numerical_contract(self):
        requests = [item.model_dump(mode="json") for item in self.expected_requests]
        if self.expected_status != "completed" or self.min_steps != len(requests):
            raise ValueError("acceptance denominator contains only exact numerical tasks")
        if self.question_sha256 != hashlib.sha256(self.question.encode("utf-8")).hexdigest():
            raise ValueError("question hash mismatch")
        if self.request_sequence_sha256 != digest(requests):
            raise ValueError("request sequence hash mismatch")
        keys = [request_key(item, self.mandatory_filters) for item in requests]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate request in acceptance task")
        edges = self.expected_dependencies
        if len(set(edges)) != len(edges) or any(
            not 0 <= before < after < len(requests) for before, after in edges
        ):
            raise ValueError("invalid acceptance dependency")
        return self


class AcceptanceSuite(Contract):
    version: Literal["retail-acceptance-24.1.0"]
    reference_date: date
    reference_date_policy: Literal["fixed_business_reference_not_execution_date"]
    dataset: DatasetPin
    cases: tuple[AcceptanceCase, ...] = Field(min_length=12, max_length=12)
    limits: TaskLimits
    oracle_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")

    @model_validator(mode="after")
    def suite_contract(self):
        if len({case.id for case in self.cases}) != len(self.cases):
            raise ValueError("duplicate acceptance case")
        if sum(case.min_steps >= 2 for case in self.cases) < 4:
            raise ValueError("acceptance needs at least four multi-step tasks")
        if not any(case.expected_dependencies for case in self.cases):
            raise ValueError("acceptance needs an explicit dependency obligation")
        signatures = [
            digest(
                {
                    "principal_id": case.principal_id,
                    "org_id": case.org_id,
                    "requests": [
                        request_key(request, case.mandatory_filters)
                        for request in case.expected_requests
                    ],
                }
            )
            for case in self.cases
        ]
        if len(set(signatures)) != len(signatures):
            raise ValueError("duplicate numerical acceptance task")
        expected_limits = TaskLimits(max_cost_micro_cny=250_000)
        if self.limits != expected_limits:
            raise ValueError("acceptance cannot change the existing task limits or batch cap")
        return self
