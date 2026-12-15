"""Public outcome codes from validated, scoped business-result snapshots."""

from datapilot.analysis.journal import CODE


def terminal_code(status, result, current_code="ok"):
    """Call only after snapshot validation (write) or ownership/hash checks (read).

    Scheduling diagnostics belong to nonterminal jobs. Never copy arbitrary error
    messages or details into the public code, and never report a failure as ``ok``.
    This function does not mutate either the job or its frozen business result.
    """
    if status == "completed":
        return "ok"
    if status == "cancelled":
        return "task_cancelled"
    if status != "failed":
        return current_code
    error = result.get("error") if type(result) is dict and result.get("status") == status else None
    code = error.get("code") if type(error) is dict else None
    if isinstance(code, str) and code != "ok" and CODE.fullmatch(code) is not None:
        return code
    return "analysis_failed"
