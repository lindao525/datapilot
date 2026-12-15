"""Tool contracts contain business input only; never credentials or scope claims."""

from typing import Any, Literal

from mcp_types import Tool, ToolAnnotations
from pydantic import BaseModel, ConfigDict, Field

from datapilot.semantic.models import QueryRequest

CONTRACT_VERSION = "datapilot-tools-v1"
MAX_ARGUMENT_BYTES = 16384
MAX_RESPONSE_BYTES = 524288


class Arguments(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class CatalogArguments(Arguments):
    catalog_version: str = Field(min_length=1, max_length=64)


class MetricArguments(CatalogArguments):
    term: str = Field(min_length=1, max_length=100)


class MetricsArguments(Arguments):
    request: QueryRequest


class SQLArguments(CatalogArguments):
    sql: str = Field(min_length=1, max_length=8192)


class ToolFailure(Arguments):
    code: str
    message: str
    retryable: bool = False
    details: dict[str, Any] = Field(default_factory=dict)


class ToolEnvelope(Arguments):
    contract_version: Literal["datapilot-tools-v1"] = CONTRACT_VERSION
    call_id: str
    ok: bool
    data: dict[str, Any] | None = None
    error: ToolFailure | None = None


DEFINITIONS = {
    "get_catalog": (
        CatalogArguments,
        "获取当前身份授权的指标、维度、列及SQL策略，不返回凭据。",
        ["version", "sha256", "scope", "dataset", "metrics", "sql_policy"],
    ),
    "resolve_metric": (
        MetricArguments,
        "解析指标名；销售额等歧义名称返回授权候选，需要澄清。",
        ["metric"],
    ),
    "plan_metrics": (
        MetricsArguments,
        "检查指标、时间与维度并生成计划，不执行数据库查询。",
        ["plan_id", "catalog_version", "selection", "execution_status"],
    ),
    "query_metrics": (
        MetricsArguments,
        "重新规划并只读执行授权指标，返回单位和空值原因。",
        ["plan_id", "catalog_version", "totals", "rows", "execution_source"],
    ),
    "validate_sql": (
        SQLArguments,
        "校验候选SQL及可信数据范围，不连接数据库，不保证成本通过。",
        ["fingerprint", "policy_version", "source_count", "cost_checked"],
    ),
    "query_sql": (
        SQLArguments,
        "通过SQL安全网关只读查询；仅完整指标身份可用，超限整次拒绝。",
        ["fingerprint", "policy_version", "columns", "rows", "execution_source"],
    ),
}


def output_schema(required):
    schema = ToolEnvelope.model_json_schema()
    schema["required"] = ["contract_version", "call_id", "ok", "data", "error"]
    schema["properties"]["data"] = {
        "anyOf": [{"type": "object", "required": required}, {"type": "null"}]
    }
    schema["allOf"] = [
        {
            "if": {"properties": {"ok": {"const": True}}},
            "then": {"properties": {"data": {"type": "object"}, "error": {"type": "null"}}},
            "else": {"properties": {"data": {"type": "null"}, "error": {"type": "object"}}},
        }
    ]
    return schema


def tool_definitions():
    return [
        Tool(
            name=name,
            description=description,
            input_schema=model.model_json_schema(),
            output_schema=output_schema(required),
            annotations=ToolAnnotations(
                read_only_hint=True, destructive_hint=False, open_world_hint=False
            ),
        )
        for name, (model, description, required) in DEFINITIONS.items()
    ]
