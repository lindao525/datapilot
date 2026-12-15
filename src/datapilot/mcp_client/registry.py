"""A local allowlist is authoritative; discovery cannot register arbitrary tools or schemas."""

import json
import re
from uuid import UUID

from jsonschema import Draft202012Validator

from datapilot.mcp_server.contracts import MAX_ARGUMENT_BYTES, MAX_RESPONSE_BYTES, tool_definitions
from datapilot.query.execute import json_bytes
from datapilot.query.policy import DEFAULT_LIMITS, POLICY_VERSION, check_query
from datapilot.semantic.catalog import (
    digest,
    load_catalog,
    public_catalog,
    public_metric,
    resolve_metric,
)
from datapilot.semantic.planner import plan_query, public_plan


class ContractFailure(ValueError):
    pass


class IdentityFailure(ContractFailure):
    pass


class ToolRegistry:
    def __init__(self):
        self.tools = {
            tool.name: tool.model_dump(mode="json", by_alias=True) for tool in tool_definitions()
        }
        self.input_validators = {
            name: Draft202012Validator(tool["inputSchema"]) for name, tool in self.tools.items()
        }
        self.output_validators = {
            name: Draft202012Validator(tool["outputSchema"]) for name, tool in self.tools.items()
        }
        self.sha256 = digest(self.tools)

    def public(self):
        return {
            "registry_sha256": self.sha256,
            "tools": json.loads(json_bytes(list(self.tools.values()))),
        }

    def verify_discovery(self, tools):
        discovered = {tool.name: tool.model_dump(mode="json", by_alias=True) for tool in tools}
        if len(discovered) != len(tools) or digest(discovered) != self.sha256:
            raise ContractFailure("registry mismatch")

    def validate_arguments(self, name, arguments):
        return len(json_bytes(arguments)) <= MAX_ARGUMENT_BYTES and self.input_validators[
            name
        ].is_valid(arguments)

    def validate_reply(self, name, arguments, result, scope):
        try:
            if len(json_bytes(result.model_dump(mode="json", by_alias=True))) > MAX_RESPONSE_BYTES:
                raise ContractFailure("response too large")
            if result.result_type != "complete":
                raise ContractFailure("unsupported result type")
            payload = result.structured_content
            self.output_validators[name].validate(payload)
            if len(result.content) != 1 or result.content[0].type != "text":
                raise ContractFailure("unexpected content")
            if json.loads(result.content[0].text) != payload or result.is_error != (
                not payload["ok"]
            ):
                raise ContractFailure("inconsistent response")
            UUID(payload["call_id"])
            if payload["ok"]:
                self.check_identity(name, arguments, payload["data"], scope)
            return payload
        except IdentityFailure:
            raise
        except Exception:
            raise ContractFailure("tool response did not satisfy the pinned contract") from None

    def check_identity(self, name, arguments, data, scope):
        version = arguments.get("catalog_version") or arguments["request"]["catalog_version"]
        catalog = load_catalog(version)
        summary = {"principal_id": scope.principal_id, "label": scope.label, "org_id": scope.org_id}
        if (
            name in ("get_catalog", "plan_metrics", "query_metrics")
            and data.get("scope") != summary
        ):
            raise IdentityFailure("bound business identity mismatch")
        if name == "get_catalog":
            expected = public_catalog(catalog, scope)
            expected["sql_policy"] = {
                "version": POLICY_VERSION,
                "limits": vars(DEFAULT_LIMITS),
                "raw_sql_available": scope.metric_ids == frozenset(m.id for m in catalog.metrics),
                "allowed_source": catalog.dataset.source,
            }
            if data != expected:
                raise ContractFailure("catalog identity mismatch")
        elif name == "resolve_metric":
            if set(data) != {"metric"}:
                raise ContractFailure("unexpected metric response fields")
            if data["metric"] != public_metric(
                resolve_metric(arguments["term"], scope, catalog), scope
            ):
                raise ContractFailure("metric mismatch")
        elif name in ("plan_metrics", "query_metrics"):
            from datapilot.semantic.models import QueryRequest

            plan = plan_query(QueryRequest.model_validate(arguments["request"]), scope, catalog)
            if (
                data.get("scope") != summary
                or data.get("plan_id") != plan.plan_id
                or data.get("selection") != plan.request.model_dump(mode="json")
                or data.get("catalog_sha256") != plan.catalog_sha256
                or data.get("catalog_version") != catalog.version
            ):
                raise ContractFailure("plan or identity mismatch")
            if name == "plan_metrics" and data != public_plan(plan, scope, catalog):
                raise ContractFailure("plan mismatch")
            if name == "query_metrics":
                if set(data) != {
                    "plan_id",
                    "catalog_version",
                    "catalog_sha256",
                    "scope",
                    "selection",
                    "totals",
                    "rows",
                    "row_count",
                    "truncated",
                    "warnings",
                    "execution_source",
                }:
                    raise ContractFailure("unexpected query response fields")
                self.check_metrics(data, plan, catalog)
        else:
            checked = check_query(arguments["sql"], scope, catalog=catalog)
            if data.get("fingerprint") != checked.fingerprint:
                raise ContractFailure("SQL identity mismatch")
            if data.get("policy_version") != POLICY_VERSION:
                raise ContractFailure("SQL policy mismatch")
            if name == "query_sql" and data.get("scope_sha256") != digest(scope):
                raise IdentityFailure("SQL scope mismatch")
            if name == "query_sql":
                if set(data) != {
                    "fingerprint",
                    "policy_version",
                    "scope_sha256",
                    "columns",
                    "rows",
                    "row_count",
                    "truncated",
                    "estimates",
                    "execution_source",
                }:
                    raise ContractFailure("unexpected SQL response fields")
                columns, rows = data["columns"], data["rows"]
                if (
                    not isinstance(columns, list)
                    or not 1 <= len(columns) <= 32
                    or any(not isinstance(column, str) for column in columns)
                    or len(set(columns)) != len(columns)
                    or not isinstance(rows, list)
                    or len(rows) > DEFAULT_LIMITS.max_rows
                    or any(not isinstance(row, list) or len(row) != len(columns) for row in rows)
                    or data.get("row_count") != len(rows)
                    or data.get("truncated") is not False
                    or data.get("execution_source") != "postgresql_sql_gateway"
                ):
                    raise ContractFailure("SQL result shape mismatch")
            elif (
                set(data) != {"fingerprint", "policy_version", "source_count", "cost_checked"}
                or data.get("cost_checked") is not False
                or data.get("source_count") != checked.source_count
            ):
                raise ContractFailure("static validation scope mismatch")

    def check_metrics(self, data, plan, catalog):
        definitions = {metric.id: metric for metric in catalog.metrics}

        def values(items):
            if not isinstance(items, dict) or set(items) != set(plan.request.metrics):
                raise ContractFailure("metric selection mismatch")
            for name, item in items.items():
                if (
                    not isinstance(item, dict)
                    or set(item) != {"value", "unit", "unavailable_reason"}
                    or item.get("unit") != definitions[name].unit
                ):
                    raise ContractFailure("metric unit mismatch")
                value = item.get("value")
                if value is None:
                    if item.get("unavailable_reason") not in {
                        "no_paid_orders",
                        "non_positive_baseline",
                        "defined_for_groups_only",
                        "zero_total_change",
                    }:
                        raise ContractFailure("missing unavailable reason")
                elif definitions[name].unit in ("CNY_cent", "orders"):
                    if type(value) is not int:
                        raise ContractFailure("integer metric required")
                elif not isinstance(value, str) or not re.fullmatch(
                    r"-?\d{1,40}(?:\.\d{1,12})?", value
                ):
                    raise ContractFailure("exact decimal metric required")

        values(data["totals"])
        rows = data["rows"]
        if (
            not isinstance(rows, list)
            or len(rows) > 50
            or data.get("row_count") != len(rows)
            or data.get("truncated") is not False
            or data.get("execution_source") != "postgresql_compiled_semantics"
        ):
            raise ContractFailure("metric result shape mismatch")
        for row in rows:
            if set(row["dimensions"]) != set(plan.request.group_by):
                raise ContractFailure("unexpected result dimensions")
            values(row["values"])
