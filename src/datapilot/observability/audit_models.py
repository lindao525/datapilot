"""Fixed, payload-free projections and numeric semantics for observability reads."""

from uuid import UUID

LIMITS = {
    "events": 200,
    "spans": 512,
    "model_calls": 100,
    "tool_calls": 100,
    "attempts": 100,
    "dispatches": 100,
    "reports": 50,
    "operations": 200,
}
BUCKETS_MS = (100, 500, 1000, 5000, 30000)
MODEL_FIELDS = (
    "call_id",
    "state",
    "code",
    "estimated_micro",
    "actual_micro",
    "input_tokens",
    "output_tokens",
    "overrun",
    "created_at",
    "settled_at",
)
SPAN_FIELDS = (
    "span_id",
    "parent_span_id",
    "kind",
    "name",
    "status",
    "code",
    "started_at",
    "ended_at",
    "duration_ms",
    "attempt_id",
    "dispatch_id",
    "report_id",
    "model_call_id",
    "client_call_id",
    "server_call_id",
    "fence",
    "claim_version",
)
EVENT_FIELDS = (
    "sequence",
    "stage",
    "code",
    "created_at",
    "model_call_id",
    "client_call_id",
    "server_call_id",
)
ATTEMPT_FIELDS = ("attempt_id", "fence", "status", "started_at", "finished_at")
DISPATCH_FIELDS = (
    "dispatch_id",
    "generation",
    "status",
    "publish_count",
    "delivery_count",
    "last_code",
    "created_at",
    "updated_at",
    "finished_at",
)
REPORT_FIELDS = ("report_id", "status", "code", "attempt_count", "created_at", "finished_at")
MCP_FIELDS = (
    "client_call_id",
    "phase",
    "server_call_id",
    "tool",
    "category",
    "code",
    "dispatched",
    "uncertain",
    "elapsed_ms",
    "recorded_at",
)


def public(value):
    if isinstance(value, UUID):
        return str(value)
    return value.isoformat() if hasattr(value, "isoformat") else value


def project(row, fields):
    return {key: public(row[key]) for key in fields}


def financial_summary(rows):
    """Never infer zero cost/token usage from a missing provider settlement."""
    return {
        "currency": "CNY",
        "unit": "micro_CNY",
        "calls": len(rows),
        "known_actual_micro": sum(row["actual_micro"] or 0 for row in rows),
        "reserved_micro": sum(row["estimated_micro"] for row in rows if row["state"] == "reserved"),
        "uncertain_reserved_micro": sum(
            row["estimated_micro"] for row in rows if row["state"] == "uncertain"
        ),
        "unknown_actual_calls": sum(row["actual_micro"] is None for row in rows),
        "input_tokens_known": sum(row["input_tokens"] or 0 for row in rows),
        "output_tokens_known": sum(row["output_tokens"] or 0 for row in rows),
        "unknown_input_token_calls": sum(row["input_tokens"] is None for row in rows),
        "unknown_output_token_calls": sum(row["output_tokens"] is None for row in rows),
    }


def tool_projection(rows):
    """A start without a finish is open, even when its operation has an error."""
    calls = {}
    for row in rows:
        calls.setdefault(row["client_call_id"], {})[row["phase"]] = row
    result = []
    for identifier, phases in calls.items():
        start, finish = phases.get("started"), phases.get("finished")
        fact = finish or start
        uncertain = bool(fact["uncertain"]) or finish is None
        status = (
            "open"
            if finish is None
            else (
                "uncertain"
                if uncertain
                else "succeeded"
                if finish["category"] == "success"
                else "failed"
            )
        )
        result.append(
            {
                "client_call_id": str(identifier),
                "server_call_id": public(fact["server_call_id"]),
                "tool": fact["tool"],
                "status": status,
                "category": fact["category"],
                "code": fact["code"],
                "dispatched": fact["dispatched"],
                "uncertain": uncertain,
                "elapsed_ms": float(finish["elapsed_ms"]) if finish is not None else None,
                "started_at": public(start["recorded_at"]) if start else None,
                "finished_at": public(finish["recorded_at"]) if finish else None,
                "duration_basis": "mcp_client_including_validation_and_audit",
            }
        )
    return result
