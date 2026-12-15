"""Stage-24 observation contract; legacy stage-21 evidence remains unchanged.

Authentication happens at collection time with the recovery Vault. File replay
checks the frozen observer's finite facts, not ciphertext or a diagnostic export.
"""

from datapilot.model.contracts import cost_micro
from datapilot.semantic.catalog import digest

ADAPTER = "stage24.authenticated-operation-ledger.v1"
LOCAL_REFUSAL = {"code": "model_input_limit", "status": 422}


def _require(value, code):
    if not value:
        raise ValueError(code)


def verify_operation_ledger(value, *, result=None, audit=None, owner=None):
    """Fail closed unless every durable model attempt has one proved outcome."""
    _require(value.get("adapter") == ADAPTER, "stage24_ledger_adapter_required")
    job, operations = value["job"], value["operations"]
    calls, receipts = value["model_calls"], value["receipts"]
    _require(
        job["status"] in {"completed", "failed", "cancelled"} and bool(job["result_sha256"]),
        "job_not_finalized",
    )
    _require(job["reserved_micro"] == 0, "job_reservation_pending")
    _require(
        len({op["op_key"] for op in operations}) == len(operations)
        and all(
            op["kind"] in {"model", "tool"}
            and op["status"] in {"succeeded", "failed"}
            and op["finished_at"] is not None
            and op["created_at"] <= op["finished_at"]
            and op["encrypted_result_present"] is True
            and type(op["cost_micro"]) is int
            and op["cost_micro"] >= 0
            for op in operations
        ),
        "operation_not_finalized",
    )
    models = [op for op in operations if op["kind"] == "model"]
    _require(job["model_count"] == len(models), "model_attempt_count_mismatch")
    ids = [row["call_id"] for row in calls]
    bound = [op["model_call_id"] for op in models if op["model_call_id"]]
    _require(len(ids) == len(set(ids)), "duplicate_model_charge")
    _require(
        len(bound) == len(set(bound)) and set(bound) == set(ids),
        "operation_model_reference_mismatch",
    )
    _require(
        len(receipts) == len(ids) and {r["model_call_id"] for r in receipts} == set(ids),
        "receipt_binding_missing",
    )
    local = [op for op in models if op["model_call_id"] is None]
    for op in local:
        _require(
            op["status"] == "failed"
            and op["cost_micro"] == 0
            and op["client_call_id"] is None
            and op["server_call_id"] is None
            and op.get("authenticated_local_failure") == LOCAL_REFUSAL,
            "local_model_refusal_unproven",
        )
    for row in calls:
        op = next(op for op in models if op["model_call_id"] == row["call_id"])
        receipt = next(r for r in receipts if r["model_call_id"] == row["call_id"])
        _require(
            row["state"] == "settled"
            and not row["overrun"]
            and row["code"] != "usage_overrun"
            and row["provider_request_id"]
            and row["settled_at"] is not None
            and row["actual_micro"] is not None,
            "unsettled_model_no_retry",
        )
        _require(
            row["actual_micro"] == cost_micro(row["input_tokens"], row["output_tokens"]),
            "model_usage_cost_mismatch",
        )
        _require(
            receipt["op_key"] == op["op_key"]
            and receipt["status"] == op["status"]
            and receipt["encrypted_result_present"] is True
            and receipt["actual_micro"] == row["actual_micro"] == op["cost_micro"],
            "receipt_operation_mismatch",
        )
        _require(
            row["estimated_micro"] == op["reservation_micro"], "operation_reservation_mismatch"
        )
        _require(
            all(row[key] == job[key] for key in ("principal_id", "org_id", "scope_sha256")),
            "model_owner_mismatch",
        )
    actual = sum(row["actual_micro"] for row in calls)
    _require(
        job["cost_micro"] == value["actual_micro"] == actual
        and sum(op["cost_micro"] for op in operations) == actual,
        "job_cost_mismatch",
    )
    expected_counts = {
        "durable_model_attempts": len(models),
        "bound_provider_calls": len(ids),
        "authenticated_local_refusals": len(local),
    }
    _require(value.get("attempt_counts") == expected_counts, "ledger_attempt_summary_mismatch")
    if owner is not None:
        _require(
            all(job[key] == owner[key] for key in ("principal_id", "org_id", "scope_sha256")),
            "job_owner_mismatch",
        )
    if result is not None:
        status = result["status"]
        _require(
            status in {"completed", "failed", "cancelled", "clarification_required", "unsupported"},
            "job_result_binding_mismatch",
        )
        job_status = status if status in {"completed", "failed", "cancelled"} else "completed"
        _require(
            result["query_id"] == job["query_id"]
            and job_status == job["status"]
            and digest(result) == job["result_sha256"],
            "job_result_binding_mismatch",
        )
        refs = result.get("evidence", {}).get("model_call_refs", [])
        _require(set(refs) == set(ids), "result_model_reference_mismatch")
    if audit is not None:
        _require(
            audit["query_id"] == job["query_id"]
            and len(audit["model_calls"]) == len(ids)
            and {row["call_id"] for row in audit["model_calls"]} == set(ids),
            "audit_ledger_mismatch",
        )
        summary = audit["summary"]["model_cost"]
        _require(
            summary["calls"] == len(ids)
            and summary["unknown_actual_calls"] == 0
            and summary["known_actual_micro"] == actual,
            "audit_cost_summary_mismatch",
        )
    return expected_counts
