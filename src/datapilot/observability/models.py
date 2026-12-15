"""Payload-free, finite execution telemetry vocabulary; no business state is changed."""

import re
from uuid import UUID

MAX_SPANS = 512
KINDS = frozenset({"attempt", "node", "model", "tool", "report", "delivery", "reuse"})
NAMES = frozenset(
    {
        "analysis_attempt",
        "dispatch_delivery",
        "model_request",
        "mcp_call",
        "report_publish",
        "model_receipt_reused",
        "tool_receipt_reused",
        "model_intent",
        "normalize",
        "tools",
        "completed",
        "clarification",
        "unsupported",
        "failed",
        "semantic_plan",
        "model_sql",
        "query_sql",
        "query_metrics",
        "answer",
        "plan_initial",
        "select",
        "execute",
        "review",
        "compose",
    }
)
STATUSES = frozenset({"success", "failed", "cancelled", "suspended", "blocked", "unknown"})
CODES = frozenset(
    {
        "span_failed",
        "span_cancelled",
        "completed",
        "failed",
        "cancelled",
        "suspended",
        "blocked",
        "unknown",
        "reused",
        "succeeded",
        "delivery_finished_ack",
        "delivery_deferred_ack",
        "delivery_rejected_ack",
    }
)
UUID_REFS = frozenset(
    {
        "request_id",
        "attempt_id",
        "dispatch_id",
        "report_id",
        "model_call_id",
        "client_call_id",
        "server_call_id",
    }
)
INTEGER_REFS = frozenset({"fence", "claim_version"})
HASH_REFS = frozenset({"op_key_sha256"})
REFS = UUID_REFS | INTEGER_REFS | HASH_REFS
HASH = re.compile(r"[0-9a-f]{64}\Z")


def uuid_value(value):
    if not isinstance(value, (str, UUID)):
        raise ValueError("invalid telemetry identifier")
    return value if isinstance(value, UUID) else UUID(value)


def trace_identifier(query_id):
    """A correlation identifier, never evidence of historical span coverage."""
    return uuid_value(query_id).hex


def checked_refs(refs):
    if not refs.keys() <= REFS:
        raise ValueError("unapproved telemetry field")
    result = {}
    for key, value in refs.items():
        if value is None:
            continue
        if key in UUID_REFS:
            value = uuid_value(value)
        elif key in INTEGER_REFS:
            if type(value) is not int or not 0 < value < 2**63:
                raise ValueError("invalid telemetry counter")
        elif not isinstance(value, str) or HASH.fullmatch(value) is None:
            raise ValueError("invalid telemetry digest")
        result[key] = value
    return result
