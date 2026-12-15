"""Fixed real-model evaluation. Admission is once-only; disk replay is free.

--live creates an exclusive journal; --continue resolves interrupted admissions
without reposting them. --collect only reads known tasks, never starts a Worker.
--resume reads saved files only, before importing settings or service helpers.
"""

import argparse
import hashlib
import json
import os
import re
import socket
import sys
import time
from collections import Counter
from contextlib import ExitStack
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
TERMINAL = {"completed", "failed", "cancelled", "blocked", "suspended"}


def require(value, code):
    if not value:
        raise RuntimeError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".pending.json")
    with pending.open("w", encoding="utf-8", newline="\n") as target:
        target.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        target.flush()
        os.fsync(target.fileno())
    pending.replace(path)


def proof(path):
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


def grading_sources():
    directory = ROOT / "src/datapilot/evaluation"
    paths = sorted(directory.rglob("*.py")) + [ROOT / "uv.lock"]
    return {
        str(path.relative_to(ROOT)).replace("\\", "/"): sha(path.read_bytes()) for path in paths
    }


def cny_amount(micro):
    return f"{micro // 1_000_000}.{micro % 1_000_000:06d}" if type(micro) is int else "未知"


def run_lock_path(folder):
    return folder.parent / (folder.name + ".active.lock")


def acquire_run(folder):
    """Concurrent continuations fail closed; a crash leaves a marker for inspection."""
    path = run_lock_path(folder)
    with path.open("x", encoding="utf-8") as target:
        json.dump({"pid": os.getpid(), "nonce": uuid4().hex}, target)
        target.flush()
        os.fsync(target.fileno())
    return proof(path)


def release_run(item):
    path = Path(item["path"])
    require(proof(path) == item, "run_lock_identity_changed")
    path.unlink()


def preflight(active, known, *, unsettled, actual, daily, remaining):
    require(all(str(row["query_id"]) in known for row in active), "unrelated_eligible_work")
    require(unsettled == 0, "global_budget_unsettled_or_overrun")
    require(
        actual + remaining <= 100_000_000 and daily + remaining <= 10_000_000,
        "suite_budget_not_available",
    )


def prior_processes_stopped(processes):
    for run in processes:
        for entry in run.values():
            if not isinstance(entry, dict):
                continue
            if entry.get("intent") == "start" or entry.get("component") in {"api", "worker"}:
                require(
                    "launcher_pid" in entry, "previous_owned_process_cleanup_requires_inspection"
                )
            if "launcher_pid" not in entry:
                continue
            require(
                entry.get("gracefully_stopped") is True and entry.get("exit_code") == 0,
                "previous_owned_process_cleanup_requires_inspection",
            )
        require(not run.get("cleanup_errors"), "previous_owned_process_cleanup_requires_inspection")


def validate_bindings(task, audit, query_id, batch):
    from datapilot.semantic.catalog import digest

    require(
        task.get("query_id") == query_id and audit.get("query_id") == query_id,
        "task_audit_query_binding_mismatch",
    )
    require(audit.get("trace_id") == UUID(query_id).hex, "audit_trace_binding_mismatch")
    require(audit["integrity"]["ok"] and not audit["integrity"]["codes"], "audit_integrity_failure")
    truncated = audit["coverage"]["truncated"]
    require(
        not any(truncated.values()) if isinstance(truncated, dict) else not truncated,
        "audit_truncated",
    )
    result = task.get("result")
    if result is not None:
        require(
            result.get("query_id") == query_id and digest(result) == task["result_sha256"],
            "result_query_or_digest_mismatch",
        )
        if result.get("status") == "completed":
            require(
                result.get("evidence", {}).get("data_batch") == batch,
                "result_import_batch_mismatch",
            )


def valid_open_report_span(span, audit, case):
    return (
        audit.get("query_id") == case.get("query_id")
        and audit.get("trace_id") == UUID(case["query_id"]).hex
        and span.get("kind") == "report"
        and span.get("name") == "report_publish"
        and span.get("status") == "open"
        and span.get("report_id") == case.get("report_id")
        and case.get("report_id") is not None
        and "ended_at" in span
        and "duration_ms" in span
        and span.get("ended_at") is None
        and span.get("duration_ms") is None
    )


def record_report_gaps(journal, span_ids, proof_path):
    """An operator may acknowledge only exact report gaps in a SHA-frozen failure."""
    require(bool(span_ids) == bool(proof_path), "report_gap_flag_requires_frozen_proof")
    if not span_ids:
        return
    path = Path(proof_path).resolve()
    require(
        path.is_relative_to(journal.folder.parent.parent / "verification"),
        "report_gap_proof_outside_verification",
    )
    frozen = json.loads(path.read_text("utf-8"))
    require(
        frozen.get("status") == "preserved_collection_guard_failure"
        and frozen.get("safe_error_code") == "collected_audit_still_open",
        "report_gap_proof_not_collection_failure",
    )
    candidates = [item for item in frozen["files"] if Path(item["path"]).name == "run.json"]
    require(len(candidates) == 1, "report_gap_frozen_run_not_unique")
    archived = candidates[0]
    archive_path = Path(archived["path"]).resolve()
    require(archive_path.is_relative_to(path.parent), "report_gap_archive_path_escaped")
    require(
        proof(archive_path) == {key: archived[key] for key in ("path", "bytes", "sha256")},
        "report_gap_frozen_run_changed",
    )
    previous = json.loads(archive_path.read_text("utf-8"))
    fields = ("case_id", "owner", "request_sha256", "idempotency_key", "report_key")
    require(
        [{key: case[key] for key in fields} for case in previous["cases"]]
        == [{key: case[key] for key in fields} for case in journal.value["cases"]],
        "report_gap_batch_intent_changed",
    )
    require(
        previous["grading_source_sha256"] == journal.value["grading_source_sha256"],
        "report_gap_grading_source_changed",
    )
    decisions = journal.value.setdefault("telemetry_gap_decisions", [])
    for identifier in span_ids:
        require(str(UUID(identifier)) == identifier, "report_gap_uuid_invalid")
        matches = [
            (case, span)
            for case in previous["cases"]
            for span in case.get("audit", {}).get("spans", [])
            if span["span_id"] == identifier
        ]
        require(len(matches) == 1, "report_gap_not_in_frozen_failure")
        old_case, span = matches[0]
        current = next(
            case for case in journal.value["cases"] if case["case_id"] == old_case["case_id"]
        )
        require(
            old_case.get("query_id") == current.get("query_id")
            and old_case.get("report_id") == current.get("report_id")
            and old_case.get("task", {}).get("status") == "completed"
            and valid_open_report_span(span, old_case["audit"], old_case),
            "report_gap_not_exact_completed_report",
        )
        existing = [item for item in decisions if item["span_id"] == identifier]
        if existing:
            require(
                existing[0]["frozen_proof"]["sha256"] == sha(path.read_bytes()),
                "report_gap_decision_source_changed",
            )
            continue
        decisions.append(
            {
                "span_id": identifier,
                "case_id": old_case["case_id"],
                "query_id": old_case["query_id"],
                "report_id": old_case["report_id"],
                "trace_id": old_case["audit"]["trace_id"],
                "frozen_proof": proof(path),
                "frozen_run": {key: archived[key] for key in ("path", "bytes", "sha256")},
                "reason": "reviewed_best_effort_report_finish_missing",
                "operator_acknowledged_at": datetime.now(UTC).isoformat(),
                "original_span_status": "open",
                "timing_complete": False,
            }
        )
    journal.save()


def classify_open_spans(audit, case, decisions, ready_report_ids):
    allowed = {item["span_id"]: item for item in decisions if item["case_id"] == case["case_id"]}
    unknown, gaps = [], []
    for span in audit["spans"]:
        if span["status"] != "open":
            continue
        decision = allowed.get(span["span_id"])
        if decision is None:
            unknown.append(span["span_id"])
            continue
        require(
            valid_open_report_span(span, audit, case)
            and span["report_id"] in ready_report_ids
            and all(
                decision[key] == value
                for key, value in (
                    ("query_id", case["query_id"]),
                    ("report_id", case["report_id"]),
                    ("trace_id", audit["trace_id"]),
                )
            ),
            "recorded_report_gap_binding_invalid",
        )
        gaps.append(dict(decision))
    return unknown, gaps


class Journal:
    """Durable once-only admission state; an unknown POST is never a planned case."""

    def __init__(self, folder, value):
        self.folder, self.value = Path(folder), value
        self.sensitive = []

    @classmethod
    def create(cls, folder, cases, suite_sha):
        folder = Path(folder)
        folder.mkdir(parents=True, exist_ok=False)
        value = {
            "lesson": 21,
            "run_id": folder.name,
            "started_at": datetime.now(UTC).isoformat(),
            "suite_sha256": suite_sha,
            "status": "running",
            "files": [],
            "processes": [],
            "operations": [],
            "sessions": [],
            "cases": [
                {
                    "case_id": item["case_id"],
                    "owner": item["owner"],
                    "body": item["body"],
                    "request_sha256": item["request_sha256"],
                    "idempotency_key": str(uuid4()),
                    "report_key": str(uuid4()),
                    "state": "planned",
                }
                for item in cases
            ],
        }
        # Exclusive intent survives even a failure before the first run.json save.
        with (folder / "intent.json").open("x", encoding="utf-8") as target:
            json.dump(value, target, ensure_ascii=False, indent=2)
            target.flush()
            os.fsync(target.fileno())
        journal = cls(folder, value)
        journal.save()
        return journal

    @classmethod
    def read(cls, folder):
        value = json.loads((Path(folder) / "run.json").read_text("utf-8"))
        require(value.get("lesson") == 21, "wrong_lesson")
        intent = json.loads((Path(folder) / "intent.json").read_text("utf-8"))
        require(intent["suite_sha256"] == value["suite_sha256"], "original_intent_changed")
        fields = ("case_id", "owner", "body", "request_sha256", "idempotency_key", "report_key")
        require(
            [{k: row[k] for k in fields} for row in intent["cases"]]
            == [{k: row[k] for k in fields} for row in value["cases"]],
            "original_admission_intent_changed",
        )
        return cls(folder, value)

    def save(self):
        raw = canonical(self.value)
        require(not any(secret in raw for secret in self.sensitive), "secret_in_public_evidence")
        atomic(self.folder / "run.json", self.value)

    def begin(self, case):
        require(case["state"] == "planned" and "query_id" not in case, "duplicate_admission")
        case["state"] = "post_intent"
        case["admission_intent_at"] = datetime.now(UTC).isoformat()
        self.save()

    def accepted(self, case, query_id):
        require(case["state"] == "post_intent", "admission_state_invalid")
        case["query_id"] = str(UUID(query_id))
        case["state"] = "accepted"
        self.save()

    def put(self, name, value):
        path = self.folder / name
        require(path.resolve().is_relative_to(self.folder.resolve()), "output_path_escaped")
        require(
            not any(secret in canonical(value) for secret in self.sensitive),
            "secret_in_public_evidence",
        )
        atomic(path, value)
        item = proof(path)
        self.value["files"] = [x for x in self.value["files"] if x["path"] != str(path)]
        self.value["files"].append(item)
        self.save()
        return value


def artifact_snapshot(settings):
    from verify_stage20 import safe_artifact_path

    result = []
    for name in ("reports", "charts"):
        for path in sorted((settings.data_dir / name).glob("**/*")):
            if path.is_file():
                safe_artifact_path(settings, path)
                result.append(proof(path))
    return result


def resolve_admission(engine, case, owner):
    """Read-only recognition of a lost response; absence never authorizes repost."""
    import sqlalchemy as sa
    from verify_stage20 import readonly

    from datapilot.semantic.catalog import digest

    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT query_id,request_sha256,scope_sha256,status "
                    "FROM platform.analysis_jobs "
                    "WHERE principal_id=:p AND org_id=:o AND idem_sha256=:i"
                ),
                {
                    "p": owner["principal_id"],
                    "o": owner["org_id"],
                    "i": digest(case["idempotency_key"]),
                },
            ).mappings()
        )
    require(len(rows) == 1, "uncertain_admission_requires_inspection_no_repost")
    row = rows[0]
    require(
        row["scope_sha256"] == owner["scope_sha256"]
        and row["request_sha256"] == case["request_sha256"],
        "admission_binding_mismatch",
    )
    return str(row["query_id"])


def ledger_facts(engine, query_id, owner, result, audit):
    """Persist only finite financial facts, never encrypted operation payloads."""
    import sqlalchemy as sa
    from verify_stage20 import readonly

    from datapilot.model.contracts import cost_micro

    with readonly(engine) as connection:
        operations = list(
            connection.execute(
                sa.text(
                    "SELECT op_key,kind,status,model_call_id,client_call_id,"
                    "server_call_id,cost_micro "
                    "FROM platform.analysis_operations WHERE query_id=:q ORDER BY op_key"
                ),
                {"q": UUID(query_id)},
            ).mappings()
        )
        receipts = list(
            connection.execute(
                sa.text(
                    "SELECT model_call_id,op_key,status,actual_micro "
                    "FROM platform.analysis_model_receipts "
                    "WHERE query_id=:q ORDER BY op_key"
                ),
                {"q": UUID(query_id)},
            ).mappings()
        )
        calls = list(
            connection.execute(
                sa.text(
                    "SELECT m.call_id,m.principal_id,m.org_id,m.scope_sha256,"
                    "m.state,m.code,m.overrun,"
                    "m.estimated_micro,m.actual_micro,m.input_tokens,"
                    "m.output_tokens,m.profile_sha256 "
                    "FROM platform.model_calls m JOIN platform.analysis_operations o "
                    "ON o.model_call_id=m.call_id WHERE o.query_id=:q ORDER BY m.call_id"
                ),
                {"q": UUID(query_id)},
            ).mappings()
        )
        job = (
            connection.execute(
                sa.text(
                    "SELECT cost_micro,reserved_micro,model_count "
                    "FROM platform.analysis_jobs WHERE query_id=:q"
                ),
                {"q": UUID(query_id)},
            )
            .mappings()
            .one()
        )
    value = json.loads(
        canonical(
            {
                "operations": [dict(x) for x in operations],
                "receipts": [dict(x) for x in receipts],
                "model_calls": [dict(x) for x in calls],
                "job": dict(job),
            }
        )
    )
    ids = [x["call_id"] for x in value["model_calls"]]
    require(len(ids) == len(set(ids)), "duplicate_model_charge")
    require(set(ids) == {x["model_call_id"] for x in value["receipts"]}, "receipt_binding_missing")
    require(set(ids) == {x["call_id"] for x in audit["model_calls"]}, "audit_ledger_mismatch")
    refs = result.get("evidence", {}).get("model_call_refs", []) if result else []
    require(not result or set(refs) == set(ids), "result_model_reference_mismatch")
    op_ids = {x["model_call_id"] for x in value["operations"] if x["model_call_id"]}
    require(op_ids == set(ids), "operation_model_reference_mismatch")
    for row in value["model_calls"]:
        require(
            all(row[k] == owner[k] for k in ("principal_id", "org_id", "scope_sha256")),
            "model_owner_mismatch",
        )
        require(
            row["state"] == "settled" and row["actual_micro"] is not None,
            "unsettled_model_no_retry",
        )
        require(
            row["actual_micro"] == cost_micro(row["input_tokens"], row["output_tokens"]),
            "model_usage_cost_mismatch",
        )
        receipt = next(x for x in value["receipts"] if x["model_call_id"] == row["call_id"])
        require(receipt["actual_micro"] == row["actual_micro"], "receipt_cost_mismatch")
    require(
        job["reserved_micro"] == 0 and job["model_count"] == len(ids), "job_reservation_pending"
    )
    require(job["cost_micro"] == sum(x["actual_micro"] for x in calls), "job_cost_mismatch")
    summary = audit["summary"]["model_cost"]
    require(
        summary["calls"] == len(ids)
        and summary["unknown_actual_calls"] == 0
        and summary["known_actual_micro"] == job["cost_micro"],
        "audit_cost_summary_mismatch",
    )
    value["actual_micro"] = job["cost_micro"]
    return value


def database_delta(before, after, raw, journal):
    """Protect every original row; allow only this run's exact new identities."""
    record = journal.value
    owners = {
        x["query_id"]: record["users"][x["owner"]] for x in record["cases"] if x.get("query_id")
    }
    model_owner, tool_owner = {}, {}
    for case in record["cases"]:
        if "ledger" not in case:
            continue
        for row in case["ledger"]["model_calls"]:
            require(row["call_id"] not in model_owner, "cross_task_duplicate_model")
            model_owner[row["call_id"]] = owners[case["query_id"]]
        for row in case.get("audit", {}).get("tool_calls", []):
            tool_owner[row["client_call_id"]] = owners[case["query_id"]]
    accounts = {sha(name.encode()) for name in record["users"]}
    user_ids = {x["user_id"] for x in record["users"].values()}
    require(before["tables"].keys() == after["tables"].keys(), "table_set_changed")
    delta = {}
    for table, old in before["tables"].items():
        new = after["tables"][table]
        missing = Counter(old["row_sha256"]) - Counter(new["row_sha256"])
        if table == "platform.identity_login_attempts":
            require(
                old["protected_login_row_sha256"] == new["protected_login_row_sha256"],
                "old_other_login_changed",
            )
            require(
                all(
                    new.get("expected_login_throttles", {}).get(k) == v
                    for k, v in old.get("expected_login_throttles", {}).items()
                ),
                "old_login_policy_changed",
            )
            require(sum(missing.values()) <= len(accounts), "old_login_changed")
        else:
            require(not missing, "old_row_changed_" + table.replace(".", "_"))
        remaining = Counter(old["row_sha256"])
        additions = []
        for row in raw[table]:
            fingerprint = sha(canonical(row).encode())
            if remaining[fingerprint]:
                remaining[fingerprint] -= 1
                continue
            owner = owners.get(row.get("query_id"))
            if table == "platform.model_calls":
                owner = model_owner.get(row["call_id"])
            elif table == "platform.mcp_call_events":
                owner = tool_owner.get(row["client_call_id"])
            if table == "platform.identity_sessions":
                valid = (
                    row["user_id"] in user_ids
                    and row["revoked_at"] is not None
                    and sha(row["token_sha256"].encode()) in record["sessions"]
                )
            elif table == "platform.identity_delegations":
                valid = row["user_id"] in user_ids and any(
                    row["user_id"] == x["user_id"] and row["org_id"] == x["org_id"]
                    for x in record["users"].values()
                )
            elif table == "platform.identity_login_attempts":
                valid = (
                    row["account_sha256"] in accounts
                    and row["failures"] == 0
                    and row["blocked_until"] is None
                )
            elif table == "platform.runtime_events":
                valid = row["kind"] in {"api_started", "api_stopped"}
            else:
                valid = bool(owner) and table.startswith("platform.")
                if valid and "principal_id" in row:
                    valid = all(
                        row[k] == owner[k] for k in ("principal_id", "org_id", "scope_sha256")
                    )
            require(valid, "unrelated_new_row_" + table.replace(".", "_"))
            additions.append(fingerprint)
        delta[table] = {"new_rows": len(additions), "new_row_sha256": sorted(additions)}
    require(
        after["model_calls"] - before["model_calls"] == len(model_owner), "unlinked_model_charge"
    )
    expected_cost = sum(x.get("ledger", {}).get("actual_micro", 0) for x in record["cases"])
    require(after["actual_micro"] - before["actual_micro"] == expected_cost, "batch_cost_mismatch")
    api_runs = sum(bool(run.get("api", {}).get("identity")) for run in record["processes"])
    require(
        delta["platform.runtime_events"]["new_rows"] == 2 * api_runs, "api_lifecycle_count_mismatch"
    )
    return {"tables": delta, "new_calls": len(model_owner), "actual_micro": expected_cost}


def verify_mcp(settings, journal, raw):
    from verify_stage20 import capture_log_files

    old = {item["path"]: item for item in journal.value["mcp_logs_before"]}
    after = capture_log_files(settings, "mcp-tools-*.jsonl")
    require(set(old) <= {x["path"] for x in after}, "old_mcp_log_removed")
    events = []
    for item in after:
        content = Path(item["path"]).read_bytes()
        previous = old.get(item["path"])
        offset = previous["bytes"] if previous else 0
        require(not previous or sha(content[:offset]) == previous["sha256"], "old_mcp_log_changed")
        events.extend(json.loads(line) for line in content[offset:].splitlines() if line)
    clients = {
        call["client_call_id"]: call
        for case in journal.value["cases"]
        for call in case.get("audit", {}).get("tool_calls", [])
    }
    require(
        {x.get("client_call_id") for x in events} <= clients.keys(), "unrelated_mcp_server_event"
    )
    for identifier, call in clients.items():
        rows = [
            row for row in raw["platform.mcp_call_events"] if row["client_call_id"] == identifier
        ]
        require(
            len(rows) == 2 and {x["phase"] for x in rows} == {"started", "finished"},
            "mcp_client_pair_missing",
        )
        final = next(x for x in rows if x["phase"] == "finished")
        require(final["server_call_id"] == call["server_call_id"], "mcp_server_id_mismatch")
        paired = [x for x in events if x.get("client_call_id") == identifier]
        require(
            len(paired) == 2 and {x["event"] for x in paired} == {"started", "finished"},
            "mcp_server_pair_missing",
        )
        for event in paired:
            require(
                event["principal_id"] == final["principal_id"]
                and event["scope_sha256"] == final["scope_sha256"]
                and event["tool"] == final["tool"],
                "mcp_server_owner_mismatch",
            )
            if event["event"] == "finished":
                require(event["call_id"] == final["server_call_id"], "mcp_server_receipt_mismatch")
    journal.put(
        "mcp-receipts.json",
        {"client_calls": len(clients), "server_events": events, "log_files": after},
    )


def artifact_bytes(journal, case, client, token, dto):
    headers = {"Authorization": "Bearer " + token}
    files, proofs = {}, []
    for item in dto["files"]:
        route = item["download_url"]
        require(
            route.startswith(f"/api/v1/tasks/{case['query_id']}/reports/{dto['report_id']}/files/"),
            "download_route_invalid",
        )
        response = client.get(route, headers=headers)
        require(response.status_code == 200, "download_failed")
        raw = response.content
        require(
            not any(secret.encode() in raw for secret in journal.sensitive), "secret_in_download"
        )
        require(len(raw) == item["size"] and sha(raw) == item["sha256"], "download_sha_mismatch")
        require(re.fullmatch(r"[a-z0-9-]+", item["file_id"]), "download_id_invalid")
        target = journal.folder / case["case_id"] / "downloads" / item["file_id"]
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            require(target.read_bytes() == raw, "saved_download_changed")
        else:
            with target.open("xb") as stream:
                stream.write(raw)
        proofs.append(proof(target))
        files[item["file_id"]] = raw.decode("utf-8")
    journal.value["files"] = [
        x for x in journal.value["files"] if x["path"] not in {p["path"] for p in proofs}
    ] + proofs
    return {
        "manifest": json.loads(files["manifest"]),
        "evidence": json.loads(files["evidence"]),
        "html": files["html"],
        "files": {key: value for key, value in files.items() if key != "manifest"},
    }


def disk_score(journal, *, verify=True, persist=False):
    """No settings, DB, sockets or subprocess imports on this path."""
    from datapilot.evaluation import load_suite, score_suite, suite_sha256

    value = journal.value
    suite = load_suite(journal.folder / "suite.json")
    require(suite_sha256(suite) == value["suite_sha256"], "suite_digest_changed")
    if value.get("grading_source_sha256"):
        require(grading_sources() == value["grading_source_sha256"], "grading_source_changed")
    if verify:
        for decision in value.get("telemetry_gap_decisions", []):
            for key in ("frozen_proof", "frozen_run"):
                item = decision[key]
                path = Path(item["path"])
                require(proof(path) == item, "recorded_report_gap_proof_changed")
        for item in value["files"]:
            path = Path(item["path"])
            require(path.resolve().is_relative_to(journal.folder.resolve()), "saved_path_escaped")
            require(proof(path) == item, "saved_file_sha_mismatch")
        for case in value["cases"]:
            if "envelope" in case:
                saved = json.loads(
                    (journal.folder / case["case_id"] / "envelope.json").read_text("utf-8")
                )
                require(saved == case["envelope"], "saved_envelope_changed")
    envelope = {
        "suite_sha256": value["suite_sha256"],
        "data_signature": value["data_signature"]
        if "data_signature" in value
        else suite.dataset.signature,
        "cases": [case["envelope"] for case in value["cases"] if "envelope" in case],
    }
    score = score_suite(suite, envelope)
    if persist:
        billing = value.get("database_delta", {})
        report_value = score | {
            "assessment_scope": "business_quality",
            "telemetry_complete": value.get("telemetry_complete", False),
            "telemetry_gaps": value.get("telemetry_gaps", []),
            "billing": {
                "new_calls": billing.get("new_calls"),
                "actual_micro": billing.get("actual_micro"),
                "cumulative_actual_micro": value.get("after", {}).get("actual_micro"),
            },
            "grading_source_sha256": value.get("grading_source_sha256"),
        }
        journal.put("evaluation.json", report_value)
        lines = [
            "# 第21课固定真实评估",
            "",
            "仅表示本机模拟数据、固定样本的实际结果。",
            "",
            f"业务与安全题目：{score['passed']}/{score['total']} 通过；"
            "以下业务分数不代替观测完整性。",
            f"观测完整性：{'完整' if value.get('telemetry_complete') else '不完整'}。",
            f"本批模型请求：{billing.get('new_calls')} 次；本批费用估算："
            f"{cny_amount(billing.get('actual_micro'))} 元"
            f"（{billing.get('actual_micro')} micro CNY）；"
            f"项目累计费用估算：{cny_amount(value.get('after', {}).get('actual_micro'))} 元"
            f"（{value.get('after', {}).get('actual_micro')} micro CNY）。",
            "",
            "已记录的观测缺口保留 open 状态，结束时间与耗时仍为 NULL；没有补造时序。",
            *[
                f"- case `{gap['case_id']}`，query `{gap['query_id']}`，"
                f"report `{gap['report_id']}`，span `{gap['span_id']}`；"
                f"冻结来源 SHA256 `{gap['frozen_run']['sha256']}`。"
                for gap in value.get("telemetry_gaps", [])
            ],
            "",
            "```json",
            json.dumps(report_value, ensure_ascii=False, indent=2),
            "```",
            "",
        ]
        report = journal.folder / "evaluation.md"
        report.write_text("\n".join(lines), "utf-8")
        journal.value["quality"] = score
        journal.save()
    elif value.get("quality") is not None:
        require(value["quality"] == score, "saved_quality_score_changed")
    return score


def resolve_report(engine, case, owner):
    import sqlalchemy as sa
    from verify_stage20 import readonly

    from datapilot.semantic.catalog import digest

    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT report_id FROM platform.report_artifacts "
                    "WHERE principal_id=:p AND org_id=:o "
                    "AND scope_sha256=:s AND query_id=:q AND idem_sha256=:i"
                ),
                {
                    "p": owner["principal_id"],
                    "o": owner["org_id"],
                    "s": owner["scope_sha256"],
                    "q": UUID(case["query_id"]),
                    "i": digest(case["report_key"]),
                },
            ).scalars()
        )
    require(len(rows) == 1, "uncertain_report_no_repost")
    return str(rows[0])


def collect_case(journal, case, client, tokens, users, engine, *, publish):
    owner = users[case["owner"]]
    token = tokens[case["owner"]]
    other = next(value for name, value in tokens.items() if name != case["owner"])
    route = f"/api/v1/tasks/{case['query_id']}"

    def get(suffix="", foreign=False, expected=200):
        response = client.get(
            route + suffix, headers={"Authorization": "Bearer " + (other if foreign else token)}
        )
        require(response.status_code == expected, "scoped_get_failed")
        if foreign:
            require(case["query_id"] not in response.text, "foreign_query_leak")
        return response

    task = get().json()
    require(task["status"] in TERMINAL, "task_not_terminal_no_worker_in_collect")
    case["state"] = "terminal"
    case["task"] = journal.put(case["case_id"] + "/task.json", task)
    audit = get("/audit").json()
    decisions = journal.value.get("telemetry_gap_decisions", [])
    ready_reports = set()
    if any(item["case_id"] == case["case_id"] for item in decisions):
        dto = get("/reports/" + case["report_id"]).json()
        require(
            dto["status"] == "ready"
            and dto["query_id"] == case["query_id"]
            and dto["report_id"] == case["report_id"],
            "recorded_report_gap_report_not_ready",
        )
        ready_reports.add(dto["report_id"])
    until = time.monotonic() + 10
    while classify_open_spans(audit, case, decisions, ready_reports)[0]:
        require(time.monotonic() < until, "terminal_task_audit_still_open")
        time.sleep(0.1)
        audit = get("/audit").json()
    validate_bindings(task, audit, case["query_id"], journal.value["data_batch"])
    case["audit"] = journal.put(case["case_id"] + "/audit.json", audit)
    case["ledger"] = journal.put(
        case["case_id"] + "/ledger.json",
        ledger_facts(engine, case["query_id"], owner, task.get("result"), audit),
    )
    require(
        not any(
            row["overrun"] or row["code"] == "usage_overrun"
            for row in case["ledger"]["model_calls"]
        ),
        "new_model_overrun_requires_inspection",
    )
    require(
        case["ledger"]["actual_micro"] <= case["body"]["limits"]["max_cost_micro_cny"],
        "task_cost_overrun_requires_inspection",
    )
    for suffix in ("", "/audit", "/charts", "/reports"):
        get(suffix, foreign=True, expected=404)
    case["isolation"] = {"task": True, "audit": True, "chart": True, "report": True}
    result = task.get("result")
    envelope = {
        "case_id": case["case_id"],
        "result": result,
        "scope": owner["scope"],
        "audit": audit,
        "dataset_batch_id": journal.value["dataset_batch_id"],
    }
    if task["status"] == "completed" and result and result.get("status") == "completed":
        charts = get("/charts").json()
        journal.put(case["case_id"] + "/charts.json", charts)
        if publish and not case.get("report_intent"):
            case["report_intent"] = True
            journal.save()
            response = client.post(
                route + "/reports",
                headers={"Authorization": "Bearer " + token, "Idempotency-Key": case["report_key"]},
            )
            require(response.status_code in (200, 202), "report_publish_failed_no_repost")
            case["report_id"] = response.json()["report_id"]
            journal.save()
        if case.get("report_intent") and not case.get("report_id"):
            case["report_id"] = resolve_report(engine, case, owner)
            journal.save()
        if case.get("report_id"):
            dto = get("/reports/" + case["report_id"]).json()
            require(dto["status"] == "ready", "report_not_ready_no_repost")
            ready_reports.add(dto["report_id"])
            case["report_status"] = journal.put(case["case_id"] + "/report-status.json", dto)
            get("/reports/" + case["report_id"], foreign=True, expected=404)
            report = artifact_bytes(journal, case, client, token, dto)
            envelope["report"] = report
            journal.put(case["case_id"] + "/report.json", report)
            for item in dto["files"]:
                response = client.get(
                    item["download_url"], headers={"Authorization": "Bearer " + other}
                )
                require(response.status_code == 404, "foreign_report_file_access")
    case["envelope"] = envelope
    case["audit"] = get("/audit").json()
    unknown, gaps = classify_open_spans(case["audit"], case, decisions, ready_reports)
    require(not unknown, "collected_audit_still_open")
    validate_bindings(task, case["audit"], case["query_id"], journal.value["data_batch"])
    case["telemetry_gaps"] = gaps
    case["telemetry_complete"] = not gaps and case["audit"]["coverage"]["kind"] == "new_spans"
    journal.value["telemetry_gaps"] = [
        gap for item in journal.value["cases"] for gap in item.get("telemetry_gaps", [])
    ]
    journal.value["telemetry_complete"] = all(
        item.get("telemetry_complete", False) for item in journal.value["cases"]
    )
    envelope["audit"] = journal.put(case["case_id"] + "/audit.json", case["audit"])
    journal.put(case["case_id"] + "/envelope.json", envelope)
    case["state"] = "collected"
    journal.save()


def online(args):
    from datapilot.config import Settings

    settings = Settings()
    root = settings.data_dir / "evaluations"
    root.mkdir(exist_ok=True)
    require(root.resolve().is_relative_to(settings.data_dir.resolve()), "evaluation_root_escaped")
    folder = args.run.resolve() if args.run else root / ("21-" + uuid4().hex)
    require(folder.parent == root.resolve() and folder.name.startswith("21-"), "run_path_invalid")
    args.run = folder
    lock = acquire_run(folder)
    try:
        return _online(args)
    finally:
        release_run(lock)


def _online(args):
    import httpx2
    import sqlalchemy as sa
    from verify_stage20 import (
        capture_log_files,
        no_eligible_old_work,
        process,
        readonly,
        select_users,
        snapshot,
    )

    from datapilot.analysis.plans import TaskInput
    from datapilot.config import Settings
    from datapilot.datasets.bundle import load_bundle
    from datapilot.evaluation import load_suite, suite_sha256
    from datapilot.evaluation.suite import data_signature, verify_dataset
    from datapilot.model.settings import load_credential
    from datapilot.persistence.importer import verify_rows
    from datapilot.persistence.local import engine_for, local_url
    from datapilot.semantic.catalog import digest
    from datapilot.semantic.models import TrustedScope

    settings = Settings()
    require(
        settings.auth_mode == "database"
        and settings.database_enabled
        and settings.model_enabled
        and settings.queue_enabled,
        "formal_runtime_required",
    )
    root = settings.data_dir / "evaluations"
    root.mkdir(exist_ok=True)
    require(root.resolve().is_relative_to(settings.data_dir.resolve()), "evaluation_root_escaped")
    output = args.output or settings.data_dir / "verification/21-evaluation.json"
    require(
        output.resolve().is_relative_to(settings.data_dir / "verification"), "summary_path_invalid"
    )
    folder = args.run.resolve() if args.run else root / ("21-" + uuid4().hex)
    require(folder.parent == root.resolve() and folder.name.startswith("21-"), "run_path_invalid")
    private = args.password_file.resolve()
    require(
        private.is_relative_to(settings.data_dir / "secrets/identity") and private.is_file(),
        "private_password_file_required",
    )
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    suite = load_suite() if args.live else load_suite(folder / "suite.json")
    suite_hash = suite_sha256(suite)
    bodies = []
    for case in suite.cases:
        count = max(1, len(case.expected_requests))
        body = TaskInput(
            question=case.question,
            reference_date=suite.reference_date,
            limits={
                "max_steps": count,
                "max_replans": 0,
                "max_model_calls": min(8, count + 2),
                "max_tool_calls": min(12, 2 * count),
                "max_cost_micro_cny": 500_000,
                "admission_seconds": 240,
            },
        )
        bodies.append(
            {
                "case_id": case.id,
                "owner": case.principal_id,
                "body": body.model_dump(mode="json"),
                "request_sha256": digest(body),
            }
        )
    journal = Journal.create(folder, bodies, suite_hash) if args.live else Journal.read(folder)
    require(journal.value["suite_sha256"] == suite_hash, "suite_changed")
    require(
        [
            {k: x[k] for k in ("case_id", "owner", "body", "request_sha256")}
            for x in journal.value["cases"]
        ]
        == bodies,
        "case_body_changed",
    )
    journal.sensitive = [value for value in passwords.values() if len(value) >= 8]
    journal.sensitive.append(load_credential(settings.data_dir).api_key.get_secret_value())
    current_grading = grading_sources()
    require(
        not journal.value.get("grading_source_sha256")
        or journal.value["grading_source_sha256"] == current_grading,
        "grading_source_changed_requires_review",
    )
    journal.value.setdefault("grading_source_sha256", current_grading)
    record_report_gaps(journal, args.record_open_report_span, args.open_report_proof)
    journal.put("suite.json", suite.model_dump(mode="json"))
    engine = engine_for(local_url(settings, "admin"))
    sessions, tokens = [], {}
    accounts = {sha(name.encode()) for name in ("local-reference", "local-east")}
    control = settings.data_dir / "verification" / ("21-control-" + uuid4().hex)
    control.mkdir()
    owned = {}
    try:
        prior_processes_stopped(journal.value["processes"])
        journal.value["processes"].append(owned)
        users = select_users(engine, passwords, "local-reference", "local-east")
        for spec in suite.cases:
            user = users[spec.principal_id]
            require(user["org_id"] == spec.org_id, "case_owner_organization_changed")
            scope = TrustedScope.model_validate(user["scope"])
            require(digest(scope) == user["scope_sha256"], "owner_scope_digest_changed")
            require(
                scope.mandatory_filters == spec.mandatory_filters, "case_mandatory_scope_changed"
            )
        public = {
            name: {k: v for k, v in user.items() if k != "scope"} for name, user in users.items()
        }
        require(
            not journal.value.get("users") or journal.value["users"] == public,
            "owner_grant_changed",
        )
        journal.value["users"] = public
        if "before" not in journal.value:
            journal.value["before"], _ = snapshot(engine, accounts)
            journal.value["old_artifacts"] = artifact_snapshot(settings)
            journal.value["mcp_logs_before"] = capture_log_files(settings, "mcp-tools-*.jsonl")
        dataset, manifest = load_bundle(settings.data_dir / "datasets" / suite.dataset.dataset_id)
        verify_dataset(suite, dataset)
        require(data_signature(manifest) == suite.dataset.signature, "dataset_signature_changed")
        with readonly(engine) as connection:
            data_proof = verify_rows(connection, dataset)
            batches = list(
                connection.execute(
                    sa.text(
                        "SELECT dataset_id,manifest_sha256,imported_at FROM platform.import_batches"
                    )
                ).mappings()
            )
        require(
            len(batches) == 1 and batches[0]["dataset_id"] == suite.dataset.dataset_id,
            "unique_pinned_batch_required",
        )
        batch = dict(batches[0])
        batch["imported_at"] = batch["imported_at"].isoformat()
        require(
            batch["manifest_sha256"]
            == sha(
                (
                    settings.data_dir / "datasets" / suite.dataset.dataset_id / "manifest.json"
                ).read_bytes()
            ),
            "import_manifest_mismatch",
        )
        journal.value["data_signature"] = suite.dataset.signature
        journal.value["dataset_batch_id"] = batch["dataset_id"]
        journal.value["data_batch"] = json.loads(canonical(batch))
        journal.value["data_before"] = data_proof
        journal.save()
        for case in journal.value["cases"]:
            if case["state"] == "post_intent":
                journal.accepted(case, resolve_admission(engine, case, public[case["owner"]]))
        active = no_eligible_old_work(engine)
        known = {x["query_id"] for x in journal.value["cases"] if x.get("query_id")}
        with readonly(engine) as connection:
            unsettled = connection.scalar(
                sa.text(
                    "SELECT count(*) FROM platform.model_calls WHERE state<>'settled' OR overrun"
                )
            )
            actual = connection.scalar(
                sa.text("SELECT coalesce(sum(actual_micro),0) FROM platform.model_calls")
            )
            daily = connection.scalar(
                sa.text(
                    "SELECT coalesce(sum(actual_micro),0) FROM platform.model_calls "
                    "WHERE settled_day=(clock_timestamp() AT TIME ZONE 'Asia/Shanghai')::date"
                )
            )
        remaining = sum(
            x["body"]["limits"]["max_cost_micro_cny"]
            for x in journal.value["cases"]
            if x["state"] == "planned"
        )
        preflight(
            active, known, unsettled=unsettled, actual=actual, daily=daily, remaining=remaining
        )
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with process(settings, "api", control, owned, journal.save, port):
            with httpx2.Client(
                base_url=f"http://127.0.0.1:{port}",
                timeout=90,
                trust_env=False,
                follow_redirects=False,
            ) as client:
                until = time.monotonic() + 45
                while time.monotonic() < until:
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("api_ready_timeout")
                try:
                    for name, user in users.items():
                        response = client.post(
                            "/api/v1/auth/login",
                            json={
                                "username": name,
                                "password": passwords[name],
                                "org_id": user["org_id"],
                            },
                        )
                        require(response.status_code == 200, "formal_login_failed")
                        token = response.json()["access_token"]
                        tokens[name] = token
                        journal.sensitive.append(token)
                        sessions.append(token)
                        journal.value["sessions"].append(sha(sha(token.encode()).encode()))
                        journal.save()
                    with ExitStack() as stack:
                        worker = None
                        for case in journal.value["cases"]:
                            # Completed cases are immutable observations, never replacement runs.
                            if case["state"] == "collected":
                                response = client.get(
                                    f"/api/v1/tasks/{case['query_id']}",
                                    headers={"Authorization": "Bearer " + tokens[case["owner"]]},
                                )
                                require(response.status_code == 200, "completed_task_get_failed")
                                current = response.json()
                                require(
                                    all(
                                        current.get(key) == case["task"].get(key)
                                        for key in ("status", "result_sha256", "result")
                                    ),
                                    "completed_task_changed",
                                )
                                continue
                            if case["state"] == "planned":
                                if args.collect:
                                    continue
                                journal.begin(case)
                                response = client.post(
                                    "/api/v1/tasks",
                                    json=case["body"],
                                    headers={
                                        "Authorization": "Bearer " + tokens[case["owner"]],
                                        "Idempotency-Key": case["idempotency_key"],
                                    },
                                )
                                require(
                                    response.status_code in (200, 202),
                                    "admission_response_failed_no_repost",
                                )
                                journal.accepted(case, response.json()["query_id"])
                            current = client.get(
                                f"/api/v1/tasks/{case['query_id']}",
                                headers={"Authorization": "Bearer " + tokens[case["owner"]]},
                            )
                            require(current.status_code == 200, "known_task_get_failed")
                            if not args.collect and current.json()["status"] not in TERMINAL:
                                require(
                                    not no_eligible_old_work(engine, case["query_id"]),
                                    "unrelated_work_before_worker",
                                )
                                if worker is None:
                                    worker = stack.enter_context(
                                        process(settings, "worker", control, owned, journal.save)
                                    )
                                until = time.monotonic() + 300
                                while time.monotonic() < until:
                                    require(worker.poll() is None, "worker_exited")
                                    response = client.get(
                                        f"/api/v1/tasks/{case['query_id']}",
                                        headers={
                                            "Authorization": "Bearer " + tokens[case["owner"]]
                                        },
                                    )
                                    require(response.status_code == 200, "task_poll_failed")
                                    if response.json()["status"] in TERMINAL:
                                        break
                                    time.sleep(0.5)
                                else:
                                    raise RuntimeError("task_timeout_no_automatic_resume")
                            collect_case(
                                journal,
                                case,
                                client,
                                tokens,
                                users,
                                engine,
                                publish=not args.collect,
                            )
                            require(
                                case["task"]["status"] not in {"blocked", "suspended"},
                                "task_uncertain_or_suspended_no_more_admissions",
                            )
                finally:
                    logout_errors = []
                    for token in sessions:
                        try:
                            response = client.post(
                                "/api/v1/auth/logout", headers={"Authorization": "Bearer " + token}
                            )
                            if response.status_code != 204:
                                logout_errors.append("session_logout_failed")
                        except Exception:
                            logout_errors.append("session_logout_unavailable")
                    sessions.clear()
                    if logout_errors:
                        journal.value["logout_errors"] = logout_errors
                        journal.save()
                        if sys.exception() is None:
                            raise RuntimeError("session_cleanup_incomplete")
        journal.value["after"], raw = snapshot(engine, accounts)
        prior_processes_stopped([owned])
        verify_mcp(settings, journal, raw)
        journal.value["database_delta"] = database_delta(
            journal.value["before"], journal.value["after"], raw, journal
        )
        for item in journal.value["old_artifacts"]:
            require(proof(Path(item["path"])) == item, "old_artifact_changed")
        with readonly(engine) as connection:
            require(verify_rows(connection, dataset) == data_proof, "dataset_changed")
        journal.value["infrastructure_passed"] = True
        journal.value["infrastructure_binding_checks_passed"] = True
        journal.value["telemetry_gaps"] = [
            gap for case in journal.value["cases"] for gap in case.get("telemetry_gaps", [])
        ]
        journal.value["telemetry_complete"] = all(
            case.get("telemetry_complete", False) for case in journal.value["cases"]
        )
        journal.value["status"] = "collected"
        if journal.value.get("safe_error_code"):
            journal.value.setdefault("recovered_errors", []).append({
                "code": journal.value.pop("safe_error_code"),
                "previous_updated_at": journal.value.get("updated_at"),
            })
        disk_score(journal, persist=True)
    except Exception as error:
        journal.value["status"] = "interrupted"
        code = str(error)
        journal.value["safe_error_code"] = (
            code if re.fullmatch(r"[a-z0-9_]+", code) else "evaluation_interrupted"
        )
        raise RuntimeError(journal.value["safe_error_code"]) from None
    finally:
        journal.value["updated_at"] = datetime.now(UTC).isoformat()
        try:
            journal.save()
            atomic(
                output,
                {
                    "lesson": 21,
                    "run": str(folder),
                    "status": journal.value["status"],
                    "journal": proof(folder / "run.json"),
                    "infrastructure_passed": journal.value.get("infrastructure_passed", False),
                    "quality": journal.value.get("quality"),
                    "billing": journal.value.get("database_delta"),
                    "safe_error_code": journal.value.get("safe_error_code"),
                    "grading_source_sha256": journal.value["grading_source_sha256"],
                    "infrastructure_binding_checks_passed": journal.value.get(
                        "infrastructure_binding_checks_passed", False
                    ),
                    "telemetry_complete": journal.value.get("telemetry_complete", False),
                    "telemetry_gaps": journal.value.get("telemetry_gaps", []),
                },
            )
        finally:
            engine.dispose()
    print(json.dumps({"status": journal.value["status"], "run": str(folder)}, ensure_ascii=False))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    for name in ("live", "continue", "collect", "resume"):
        mode.add_argument(
            "--" + name, dest="continue_run" if name == "continue" else name, action="store_true"
        )
    parser.add_argument("--run", type=Path)
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument(
        "--record-open-report-span",
        action="append",
        default=[],
        help="explicitly acknowledge an exact SHA-frozen report telemetry gap",
    )
    parser.add_argument(
        "--open-report-proof",
        type=Path,
        help="preserved collection-failure proof containing the exact open span",
    )
    args = parser.parse_args(argv)
    if args.resume:
        require(
            not args.record_open_report_span and not args.open_report_proof,
            "disk_replay_does_not_record_decisions",
        )
        require(args.run is not None, "run_required")
        folder = args.run.resolve()
        require(not run_lock_path(folder).exists(), "active_run_cannot_be_replayed")
        before = proof(folder / "run.json")
        journal = Journal.read(folder)
        disk_score(journal)
        require(
            proof(folder / "run.json") == before and not run_lock_path(folder).exists(),
            "run_changed_during_disk_replay",
        )
        print(json.dumps({"status": "disk_only_scored", "run": str(journal.folder)}))
    else:
        require(args.password_file is not None, "password_file_required")
        require(args.live or args.run is not None, "run_required")
        online(args)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        code = str(error)
        print(
            json.dumps(
                {
                    "status": "failed",
                    "code": code if re.fullmatch(r"[a-z0-9_]+", code) else "evaluation_failed",
                }
            )
        )
        raise SystemExit(1) from None
