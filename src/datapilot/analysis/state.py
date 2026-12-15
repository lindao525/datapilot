"""Serializable run state; live resources stay in a per-invocation context."""

import json
import re
from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    JsonValue,
    field_validator,
    model_validator,
)

from datapilot.model.contracts import Proposal
from datapilot.semantic.models import QueryRequest

NodeName = Literal[
    "model_intent",
    "normalize",
    "tools",
    "semantic_plan",
    "model_sql",
    "query_sql",
    "query_metrics",
    "answer",
    "completed",
    "clarification",
    "unsupported",
    "failed",
]
RunStatus = Literal[
    "running", "completed", "clarification_required", "unsupported", "failed", "cancelled"
]


class GraphState(BaseModel):
    """Internal graph contract, deliberately excluding questions and credentials.

    ``frozen`` prevents attribute replacement; each node must build and validate
    a merged replacement rather than mutate this object in place. Candidate SQL
    is transient state and must never be included in the persisted public result.
    """

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        hide_input_in_errors=True,
        revalidate_instances="always",
    )

    query_id: str
    mode: Literal["intent", "sql"]
    scope_sha256: str
    catalog_sha256: str
    status: RunStatus = "running"
    selection: QueryRequest | None = None
    plan_id: str | None = None
    proposal: dict[str, JsonValue] | None = None
    candidate_sql: str | None = Field(default=None, max_length=8192)
    semantic_data: dict[str, JsonValue] | None = None
    sql_data: dict[str, JsonValue] | None = None
    answer: dict[str, JsonValue] | None = None
    clarification: str | None = None
    error: dict[str, JsonValue] | None = None
    model_calls: list[dict[str, JsonValue]] = Field(default_factory=list, max_length=2)
    tool_calls: list[dict[str, JsonValue]] = Field(default_factory=list, max_length=3)
    data_batch: dict[str, JsonValue] | None = None
    sql_verification: dict[str, JsonValue] | None = None
    visited: tuple[NodeName, ...] = Field(default=(), max_length=16)

    @field_validator("query_id")
    @classmethod
    def canonical_uuid(cls, value):
        if str(UUID(value)) != value:
            raise ValueError("query_id must be a canonical UUID string")
        return value

    @field_validator("scope_sha256", "catalog_sha256")
    @classmethod
    def sha256_hex(cls, value):
        if re.fullmatch(r"[0-9a-f]{64}", value) is None:
            raise ValueError("state identity digests must be lowercase SHA-256 hex")
        return value

    @field_validator("proposal")
    @classmethod
    def intent_proposal_only(cls, value):
        if value is None:
            return None
        proposal = Proposal.model_validate(value)
        if proposal.sql is not None:
            raise ValueError("proposal can only contain the structured intent proposal")
        return proposal.model_dump(mode="json")

    @model_validator(mode="after")
    def bounded_json(self):
        # This also rejects NaN/Infinity and invalid Unicode, so a validated
        # state has a strict JSON representation rather than arbitrary objects.
        encoded = json.dumps(
            self.model_dump(mode="json"),
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(encoded) > 1024 * 1024:
            raise ValueError("graph state exceeds the one MiB serialization limit")
        return self


@dataclass(frozen=True)
class ExecutionContext:
    """Trusted, nonserialized dependencies owned by this one graph invocation."""

    runtime: Any
