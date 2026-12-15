"""Proposal generation only. Execution remains an explicit controlled tool call."""

from datetime import date
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

from datapilot.governance.middleware import governed_scope
from datapilot.model.budget import BudgetLedger
from datapilot.model.errors import ModelError
from datapilot.model.provider import ModelService
from datapilot.semantic.models import PeriodSpec, TrustedScope

router = APIRouter(prefix="/api/v1/model", tags=["model"])
Scope = Annotated[TrustedScope, Depends(governed_scope)]


class ProposalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)
    question: str = Field(min_length=1, max_length=2000)
    reference_date: date
    mode: Literal["intent", "sql"] = "intent"

    @field_validator("reference_date", mode="before")
    @classmethod
    def explicit_calendar_date(cls, value):
        return PeriodSpec.calendar_dates_only(value)


@router.post("/proposals")
def proposal(body: ProposalRequest, request: Request, scope: Scope):
    settings = request.app.state.settings
    if not settings.model_enabled or request.app.state.db_engine is None:
        raise ModelError("model_not_enabled", "模型调用尚未启用", status=503)
    if body.mode == "sql":
        from datapilot.semantic.catalog import load_catalog

        if scope.metric_ids != frozenset(metric.id for metric in load_catalog().metrics):
            raise ModelError("sql_access_not_granted", "当前身份应使用结构化指标模式", status=403)
    return ModelService(settings, request.app.state.db_engine).propose(
        body.question, scope, body.reference_date, body.mode
    )


@router.get("/budget")
def budget(request: Request, scope: Scope):
    if request.app.state.db_engine is None:
        raise ModelError("platform_database_unavailable", "平台数据库未启用", status=503)
    # Global aggregate only: never exposes other identities' call records or prompts.
    return BudgetLedger(request.app.state.db_engine).snapshot()
