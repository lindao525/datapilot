"""Lesson 22: two free MCP cache receipts and exactly one paid official task.

--live records intent before its only task POST. --collect reads the already
known task through an owned API, and never starts a Worker or posts tools/tasks.
--resume verifies persisted SHA evidence only and imports no runtime services.
--retry-preflight explicitly reuses a preserved zero-side-effect failed intent.
An interrupted/unknown admission is never retried, including after a timeout.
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
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
BASELINE_CALLS = 150
BASELINE_MICRO = 385455
MIGRATION_HEAD = "0017_refund_time_index"
OWNER, OTHER = "local-reference", "local-east"
TERMINAL = {"completed", "failed", "cancelled", "blocked", "suspended"}
REQUEST = {
    "catalog_version": "retail-metrics-1.0.0",
    "metrics": ["net_sales"],
    "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
    "comparison": None,
    "group_by": [],
    "filters": [],
}
BODY = {
    "question": "只查询2026年9月整体净销售额，不分组、不比较，仅执行一个查询步骤。",
    "reference_date": "2026-10-29",
    "mode": "intent",
    "limits": {
        "max_steps": 1,
        "max_replans": 0,
        "max_model_calls": 3,
        "max_tool_calls": 6,
        "max_cost_micro_cny": 500000,
        "admission_seconds": 240,
    },
}


def require(value, code):
    if not value:
        raise RuntimeError(code)


def require_migration_head(value):
    require(value == MIGRATION_HEAD, "main_migration_head_0017_required")


def read_migration_head(connection):
    import sqlalchemy as sa

    version = sa.table("alembic_version", sa.column("version_num"), schema="platform")
    return connection.scalar(sa.select(version.c.version_num))


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def proof(path):
    path = Path(path)
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


def atomic(path, value):
    pending = path.with_suffix(".pending.json")
    with pending.open("w", encoding="utf-8", newline="\n") as target:
        target.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        target.flush()
        os.fsync(target.fileno())
    pending.replace(path)


def source_hashes():
    paths = [
        ROOT / "scripts/verify_stage22.py",
        ROOT / "scripts/verify_stage15.py",
        ROOT / "scripts/verify_stage20.py",
        ROOT / "scripts/verify_stage21.py",
        ROOT / "tests/test_performance_verifier22.py",
        ROOT / "uv.lock",
    ]
    paths += sorted((ROOT / "src/datapilot").rglob("*.py"))
    paths += sorted((ROOT / "migrations").rglob("*.py"))
    return {str(p.relative_to(ROOT)).replace("\\", "/"): sha(p.read_bytes()) for p in paths}


class Journal:
    def __init__(self, folder, value):
        self.folder, self.value, self.sensitive = Path(folder), value, []

    @classmethod
    def create(cls, folder):
        folder.mkdir(parents=True, exist_ok=False)
        value = {
            "lesson": 22,
            "run_id": uuid4().hex,
            "started_at": datetime.now(UTC).isoformat(),
            "status": "running",
            "body": BODY,
            "request_sha256": sha(canonical(BODY).encode()),
            "idempotency_key": str(uuid4()),
            "state": "planned",
            "files": [],
            "sessions": [],
            "processes": [],
            "free_calls": [],
            "source_sha256": source_hashes(),
        }
        with (folder / "intent.json").open("x", encoding="utf-8") as target:
            json.dump(value, target, ensure_ascii=False, indent=2)
            target.flush()
            os.fsync(target.fileno())
        item = cls(folder, value)
        item.value["intent_proof"] = proof(folder / "intent.json")
        item.save()
        return item

    @classmethod
    def read(cls, folder):
        value = json.loads((folder / "run.json").read_text("utf-8"))
        require(value.get("lesson") == 22, "wrong_lesson")
        require(proof(folder / "intent.json") == value["intent_proof"], "intent_sha_changed")
        original = json.loads((folder / "intent.json").read_text("utf-8"))
        for key in ("run_id", "body", "request_sha256", "idempotency_key"):
            require(value[key] == original[key], "original_intent_changed")
        chain = original["source_sha256"]
        for adoption in value.get("source_adoptions", []):
            require(
                adoption["reason"] == "observer_migration_schema_fix_no_admission"
                and adoption["previous_sha256"] == chain,
                "source_adoption_chain_invalid",
            )
            require(
                proof(Path(adoption["archive_proof"]["path"])) == adoption["archive_proof"],
                "source_adoption_archive_changed",
            )
            chain = adoption["adopted_sha256"]
        require(chain == value["source_sha256"], "original_source_closure_changed")
        return cls(folder, value)

    def save(self):
        require(not any(x in canonical(self.value) for x in self.sensitive), "secret_in_evidence")
        atomic(self.folder / "run.json", self.value)

    def put(self, name, value):
        path = (self.folder / name).resolve()
        require(path.is_relative_to(self.folder.resolve()), "output_path_escaped")
        require(not any(x in canonical(value) for x in self.sensitive), "secret_in_evidence")
        atomic(path, value)
        self.value["files"] = [x for x in self.value["files"] if x["path"] != str(path)]
        self.value["files"].append(proof(path))
        self.save()
        return value

    def begin(self):
        require(
            self.value["state"] == "planned" and "query_id" not in self.value,
            "duplicate_admission_forbidden",
        )
        self.value["state"] = "post_intent"
        self.value["post_intent_at"] = datetime.now(UTC).isoformat()
        self.save()

    def accepted(self, query_id):
        require(self.value["state"] == "post_intent", "invalid_admission_state")
        self.value.update(state="accepted", query_id=str(UUID(query_id)))
        self.save()


def validate_zero_preflight(value):
    require(
        value.get("status") == "interrupted"
        and value.get("state") == "planned"
        and value.get("safe_error_code") == "verification_failed",
        "retry_wrong_failure",
    )
    require(
        not any(
            value.get(k)
            for k in (
                "query_id",
                "processes",
                "sessions",
                "free_calls",
                "free_post_intent",
                "post_intent_at",
                "contract_request_sha256",
                "files",
                "source_adoptions",
            )
        ),
        "retry_forbidden_after_any_side_effect",
    )


def adopt_preflight_fix(journal, current):
    """Only the archived zero-admission schema observer fix can reopen planned work."""
    value = journal.value
    validate_zero_preflight(value)
    archive_path = journal.folder / "preflight-original/proof.json"
    archived = json.loads(archive_path.read_text("utf-8"))
    require(
        archived["status"] == "preserved_zero_side_effect_schema_preflight_failure"
        and archived["reason"] == "observer_query_used_public_instead_of_platform_alembic_version",
        "retry_original_schema_failure_required",
    )
    files = {}
    for entry in archived["files"]:
        path = Path(entry["archived"]["path"]).resolve()
        require(
            path.parent == archive_path.parent.resolve() and proof(path) == entry["archived"],
            "retry_archived_evidence_changed",
        )
        files[path.name] = entry
    original = json.loads(Path(files["run.json"]["archived"]["path"]).read_text("utf-8"))
    require(
        original == value and archived["before"] == value["before"], "retry_original_run_changed"
    )
    require(
        files["intent.json"]["original"] == value["intent_proof"], "retry_original_intent_changed"
    )
    summary = json.loads(
        Path(files["22-live-verifier-proof.json"]["archived"]["path"]).read_text("utf-8")
    )
    require(summary["journal"] == files["run.json"]["original"], "retry_summary_binding_changed")
    require(current == value["before"], "retry_full_database_snapshot_changed")
    old, new = value["source_sha256"], source_hashes()
    for relative in ("scripts/verify_stage22.py", "tests/test_performance_verifier22.py"):
        entry = files[Path(relative).name]
        require(
            entry["original"]["sha256"] == entry["archived"]["sha256"] == old[relative],
            "retry_original_observer_source_changed",
        )
    changed = {k for k in set(old) | set(new) if old.get(k) != new.get(k)}
    require(
        changed
        and changed <= {"scripts/verify_stage22.py", "tests/test_performance_verifier22.py"},
        "retry_non_observer_source_changed",
    )
    value["source_adoptions"] = [
        {
            "reason": "observer_migration_schema_fix_no_admission",
            "previous_sha256": old,
            "adopted_sha256": new,
            "changed_paths": sorted(changed),
            "archive_proof": proof(archive_path),
            "current_snapshot_matched_original": True,
            "adopted_at": datetime.now(UTC).isoformat(),
        }
    ]
    value["source_sha256"] = new
    value["status"] = "running"
    value["phase"] = "retry_preflight_snapshot_matched"
    journal.save()


def verify_cache_receipts(calls, server_events, owner):
    require(len(calls) == 2, "exactly_two_free_calls_required")
    require(len({x["client_call_id"] for x in calls}) == 2, "free_client_id_reused")
    require(len({x["server_call_id"] for x in calls}) == 2, "free_server_id_reused")
    require(calls[0]["data"] == calls[1]["data"], "cache_business_result_changed")
    finished = []
    for call in calls:
        require(
            call["category"] == "success"
            and call["code"] == "ok"
            and call["tool"] == "query_metrics"
            and not call["uncertain"],
            "free_call_not_successful",
        )
        paired = [x for x in server_events if x.get("client_call_id") == call["client_call_id"]]
        require(
            len(paired) == 2 and {x["event"] for x in paired} == {"started", "finished"},
            "free_server_event_pair_missing",
        )
        final = next(x for x in paired if x["event"] == "finished")
        require(
            final["call_id"] == call["server_call_id"] and final["code"] == "ok",
            "free_server_receipt_mismatch",
        )
        require(
            all(final[key] == owner[key] for key in ("principal_id", "scope_sha256"))
            and all(call["data"]["scope"][key] == owner[key] for key in ("principal_id", "org_id")),
            "free_server_scope_mismatch",
        )
        finished.append(final)
    require(finished[0].get("cache_outcome") == "miss_absent", "cold_cache_miss_not_proven")
    require(finished[0].get("cache_fill_outcome") == "filled", "cache_fill_not_proven")
    require(finished[1].get("cache_outcome") == "hit", "warm_cache_hit_not_proven")
    require(
        finished[0].get("cached_source_epoch") == finished[1].get("cached_source_epoch")
        and finished[0].get("cached_source_epoch") is not None,
        "cache_source_epoch_changed",
    )
    return {
        "outcomes": [x["cache_outcome"] for x in finished],
        "business_data_sha256": sha(canonical(calls[0]["data"]).encode()),
        "distinct_client_ids": 2,
        "distinct_server_ids": 2,
        "model_calls_delta": 0,
        "actual_micro_delta": 0,
        "aggregate_computation_count_inferred": 1,
        "inference_basis": "cache miss computes once; cache hit returns the verified entry",
        "finished_events": finished,
    }


def read_mcp_events(settings, before):
    from verify_stage20 import capture_log_files

    old = {x["path"]: x for x in before}
    files = capture_log_files(settings, "mcp-tools-*.jsonl")
    require(old.keys() <= {x["path"] for x in files}, "old_mcp_log_removed")
    events = []
    for item in files:
        content = Path(item["path"]).read_bytes()
        previous = old.get(item["path"])
        offset = previous["bytes"] if previous else 0
        require(not previous or sha(content[:offset]) == previous["sha256"], "old_mcp_log_changed")
        events.extend(json.loads(line) for line in content[offset:].splitlines() if line)
    return events, files


def free_bootstrap_calls(raw, calls, owner):
    """The official client journals get_catalog while opening each connection."""
    result = []
    for call in calls:
        rows = [
            x
            for x in raw["platform.mcp_call_events"]
            if x["connection_id"] == call["connection_id"] and x["tool"] == "get_catalog"
        ]
        require(
            len(rows) == 2 and {x["phase"] for x in rows} == {"started", "finished"},
            "free_bootstrap_pair_missing",
        )
        require(
            all(
                all(x[k] == owner[k] for k in ("principal_id", "org_id", "scope_sha256"))
                for x in rows
            ),
            "free_bootstrap_scope_mismatch",
        )
        final = next(x for x in rows if x["phase"] == "finished")
        require(
            final["category"] == "success"
            and final["code"] == "ok"
            and not final["uncertain"]
            and final["server_call_id"],
            "free_bootstrap_not_successful",
        )
        result.append(
            {
                k: final[k]
                for k in (
                    "client_call_id",
                    "connection_id",
                    "server_call_id",
                    "tool",
                    "category",
                    "code",
                )
            }
        )
    require(len({x["client_call_id"] for x in result}) == 2, "free_bootstrap_id_reused")
    return result


def database_delta(before, after, raw, record):
    """Protect every old hash and bind every permitted new row to this run."""
    require(before["tables"].keys() == after["tables"].keys(), "table_set_changed")
    owners = record["users"]
    owner = owners[OWNER]
    calls = {x["call_id"] for x in record["ledger"]["model_calls"]}
    tools = {x["client_call_id"] for x in record["free_calls"]}
    tools.update(x["client_call_id"] for x in record.get("free_bootstrap_calls", []))
    tools.update(x["client_call_id"] for x in record["audit"].get("tool_calls", []))
    accounts = {sha(name.encode()) for name in owners}
    delta = {}
    for table, previous in before["tables"].items():
        current = after["tables"][table]
        missing = Counter(previous["row_sha256"]) - Counter(current["row_sha256"])
        if table == "platform.identity_login_attempts":
            require(
                previous["protected_login_row_sha256"] == current["protected_login_row_sha256"],
                "old_other_login_changed",
            )
            require(
                all(
                    current.get("expected_login_throttles", {}).get(k) == v
                    for k, v in previous.get("expected_login_throttles", {}).items()
                ),
                "old_login_policy_changed",
            )
            require(sum(missing.values()) <= len(accounts), "old_login_changed")
        else:
            require(not missing, "old_row_changed_" + table.replace(".", "_"))
        remaining, additions = Counter(previous["row_sha256"]), []
        for row in raw[table]:
            fingerprint = sha(canonical(row).encode())
            if remaining[fingerprint]:
                remaining[fingerprint] -= 1
                continue
            same_owner = all(
                row.get(k) == owner[k] for k in ("principal_id", "org_id", "scope_sha256")
            )
            if table == "platform.identity_sessions":
                valid = (
                    row["revoked_at"] is not None
                    and any(row["user_id"] == u["user_id"] for u in owners.values())
                    and (sha(row["token_sha256"].encode()) in record["sessions"])
                )
            elif table == "platform.identity_login_attempts":
                valid = (
                    row["account_sha256"] in accounts
                    and row["failures"] == 0
                    and (row["blocked_until"] is None)
                )
            elif table == "platform.identity_delegations":
                valid = any(
                    all(row.get(k) == u[k] for k in ("user_id", "org_id", "scope_sha256"))
                    for u in owners.values()
                )
            elif table == "platform.runtime_events":
                valid = row["kind"] in {"api_started", "api_stopped"}
            elif table == "platform.model_calls":
                valid = same_owner and row["call_id"] in calls
            elif table == "platform.mcp_call_events":
                valid = same_owner and row["client_call_id"] in tools
            else:
                valid = table.startswith("platform.") and row.get("query_id") == record["query_id"]
                if "principal_id" in row:
                    valid = valid and same_owner
            require(valid, "unrelated_new_row_" + table.replace(".", "_"))
            additions.append(fingerprint)
        delta[table] = {"new_rows": len(additions), "new_row_sha256": sorted(additions)}
    require(after["retail_rows"] == before["retail_rows"] == 10256, "retail_row_count_changed")
    require(after["model_calls"] - before["model_calls"] == len(calls), "unlinked_model_charge")
    actual = record["ledger"]["actual_micro"]
    require(after["actual_micro"] - before["actual_micro"] == actual, "unlinked_cost")
    require(
        delta["platform.runtime_events"]["new_rows"] == 2 * len(record["processes"]),
        "api_lifecycle_count_mismatch",
    )
    return {
        "tables": delta,
        "new_calls": len(calls),
        "actual_micro": actual,
        "old_rows_preserved": True,
        "retail_rows": after["retail_rows"],
    }


def verify_mcp_pairs(record, events, raw):
    calls = (
        record["free_calls"]
        + record.get("free_bootstrap_calls", [])
        + record["audit"].get("tool_calls", [])
    )
    ids = {x["client_call_id"] for x in calls}
    require({x.get("client_call_id") for x in events} <= ids, "unrelated_mcp_server_event")
    for call in calls:
        rows = [
            x
            for x in raw["platform.mcp_call_events"]
            if x["client_call_id"] == call["client_call_id"]
        ]
        require(
            len(rows) == 2 and {x["phase"] for x in rows} == {"started", "finished"},
            "mcp_client_pair_missing",
        )
        final = next(x for x in rows if x["phase"] == "finished")
        require(final["server_call_id"] == call["server_call_id"], "mcp_client_server_id_mismatch")
        paired = [x for x in events if x.get("client_call_id") == call["client_call_id"]]
        require(
            len(paired) == 2 and {x["event"] for x in paired} == {"started", "finished"},
            "mcp_server_pair_missing",
        )
        require(
            next(x for x in paired if x["event"] == "finished")["call_id"]
            == call["server_call_id"],
            "mcp_server_id_mismatch",
        )


def disk_verify(journal):
    value = journal.value
    require(value["status"] == "verified", "run_not_verified")
    for item in value["files"]:
        path = Path(item["path"]).resolve()
        require(path.is_relative_to(journal.folder.resolve()), "saved_evidence_outside_run")
        require(proof(path) == item, "saved_evidence_sha_changed")
    bindings = {
        "task.json": value["task"],
        "audit.json": value["audit"],
        "ledger.json": value["ledger"],
        "reference.json": value["reference"],
        "mcp-events.json": value["mcp_events"],
    }
    bindings.update({f"free-call-{i + 1}.json": x for i, x in enumerate(value["free_calls"])})
    manifested = {Path(x["path"]).resolve() for x in value["files"]}
    for name, payload in bindings.items():
        path = (journal.folder / name).resolve()
        require(
            path in manifested and json.loads(path.read_text("utf-8")) == payload,
            "saved_inline_evidence_mismatch",
        )
    require(value["source_sha256"] == source_hashes(), "verifier_source_changed")
    require(
        value["request_sha256"] == sha(canonical(value["body"]).encode()), "request_sha_changed"
    )
    require(
        value["cache_proof"]
        == verify_cache_receipts(value["free_calls"], value["mcp_events"], value["users"][OWNER]),
        "cache_proof_changed",
    )
    ids = {x["call_id"] for x in value["ledger"]["model_calls"]}
    require(
        ids and ids == {x["call_id"] for x in value["audit"]["model_calls"]},
        "saved_model_refs_changed",
    )
    require(
        all(
            x["state"] == "settled" and x["actual_micro"] is not None
            for x in value["ledger"]["model_calls"]
        ),
        "saved_model_unsettled",
    )
    require(
        value["ledger"]["actual_micro"]
        == sum(x["actual_micro"] for x in value["ledger"]["model_calls"]),
        "saved_cost_mismatch",
    )
    require(
        value["database_delta"]["old_rows_preserved"] and not value.get("logout_errors"),
        "saved_infrastructure_failed",
    )
    require(
        all(
            x.get("gracefully_stopped") and x.get("exit_code") == 0
            for run in value["processes"]
            for x in run.values()
            if isinstance(x, dict) and x.get("component") in {"api", "worker"}
        ),
        "saved_owned_process_not_stopped",
    )
    return {
        "status": "disk_only_verified",
        "query_id": value["query_id"],
        "actual_micro": value["ledger"]["actual_micro"],
    }


def collect_task(journal, client, token, foreign, engine):
    from verify_stage21 import ledger_facts, validate_bindings

    value = journal.value
    route = "/api/v1/tasks/" + value["query_id"]
    headers = {"Authorization": "Bearer " + token}
    response = client.get(route, headers=headers)
    require(response.status_code == 200, "task_read_failed")
    task = response.json()
    require(task["status"] in TERMINAL, "task_not_terminal_no_retry")
    journal.put("task.json", task)
    value["task"] = task
    response = client.get(route + "/audit", headers=headers)
    require(response.status_code == 200, "audit_read_failed")
    audit = response.json()
    validate_bindings(task, audit, value["query_id"], value["data_batch"])
    value["audit"] = journal.put("audit.json", audit)
    value["telemetry_gaps"] = [
        {"span_id": x["span_id"], "kind": x["kind"], "name": x["name"], "status": x["status"]}
        for x in audit["spans"]
        if x["status"] == "open"
    ]
    value["telemetry_complete"] = not value["telemetry_gaps"]
    value["ledger"] = journal.put(
        "ledger.json",
        ledger_facts(engine, value["query_id"], value["users"][OWNER], task.get("result"), audit),
    )
    require(
        task["status"] == "completed" and task.get("result", {}).get("status") == "completed",
        "business_task_not_completed_no_retry",
    )
    require(
        0 < value["ledger"]["actual_micro"] <= BODY["limits"]["max_cost_micro_cny"],
        "model_cost_unknown_or_overrun_no_retry",
    )
    require(not any(x["overrun"] for x in value["ledger"]["model_calls"]), "model_overrun")
    for suffix in ("", "/audit", "/charts", "/reports"):
        denied = client.get(route + suffix, headers={"Authorization": "Bearer " + foreign})
        require(
            denied.status_code == 404 and value["query_id"] not in denied.text,
            "foreign_task_information_leak",
        )
    require(client.get(route).status_code == 401, "anonymous_task_not_denied")
    value["isolation"] = {"anonymous_status": 401, "foreign_statuses": [404] * 4}
    result = task["result"]
    outputs = result.get("answer", {}).get("sections", [])
    require(len(outputs) == 1, "expected_single_graph_section")
    expected = value["reference"]
    section = outputs[0]["answer"]
    selected = {
        key: {name: cell[name] for name in ("value", "unit", "unavailable_reason")}
        for key, cell in section["totals"].items()
    }
    require(
        selected == expected["totals"] and section["table"]["rows"] == expected["rows"],
        "graph_business_data_reference_mismatch",
    )
    statistics = {k: section["analysis"][k] for k in expected["statistics"]}
    statistics["checks"] = sorted(statistics["checks"])
    require(statistics == expected["statistics"], "graph_statistics_reference_mismatch")
    free = value["free_calls"][0]["data"]
    free_totals = {
        key: {name: cell[name] for name in ("value", "unit", "unavailable_reason")}
        for key, cell in free["totals"].items()
    }
    require(
        free_totals == expected["totals"] and free["rows"] == expected["rows"],
        "free_business_data_reference_mismatch",
    )
    require(result["plan"][0]["request"] == REQUEST, "graph_canonical_query_mismatch")
    value["business_result"] = {
        "result_sha256": task["result_sha256"],
        "result_status": result["status"],
        "cached_data_sha256": sha(canonical(value["free_calls"][0]["data"]).encode()),
        "output_count": len(outputs),
        "independent_reference_matched": True,
        "graph_statistics_sha256": sha(canonical(section["analysis"]).encode()),
    }
    value["state"] = "collected"
    journal.save()


def online(args):
    # Runtime imports deliberately occur only after main has handled --resume.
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
    from verify_stage21 import (
        acquire_run,
        artifact_snapshot,
        preflight,
        prior_processes_stopped,
        release_run,
    )

    from datapilot.analysis.plans import TaskInput
    from datapilot.config import Settings
    from datapilot.datasets.bundle import load_bundle
    from datapilot.evaluation.reference import build_reference
    from datapilot.evaluation.suite import load_suite
    from datapilot.model.settings import load_credential
    from datapilot.persistence.local import engine_for, local_url
    from datapilot.semantic.catalog import digest

    settings = Settings()
    require(
        settings.auth_mode == "database"
        and settings.database_enabled
        and settings.model_enabled
        and settings.queue_enabled
        and settings.query_cache_enabled
        and settings.governance_enabled,
        "formal_cached_governed_runtime_required",
    )
    root = (settings.data_dir / "verification").resolve()
    root.mkdir(exist_ok=True)
    output = (args.output or root / "22-live-verifier-proof.json").resolve()
    require(output.is_relative_to(root), "output_path_outside_verification")
    output.parent.mkdir(parents=True, exist_ok=True)
    folder = args.run.resolve() if args.run else root / ("22-live-" + uuid4().hex)
    require(folder.parent == root and folder.name.startswith("22-live-"), "run_path_invalid")
    private = args.password_file.resolve()
    require(
        private.is_relative_to((settings.data_dir / "secrets/identity").resolve())
        and private.is_file(),
        "private_identity_password_file_required",
    )
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    journal = Journal.create(folder) if args.live else Journal.read(folder)
    if not args.retry_preflight:
        require(journal.value["source_sha256"] == source_hashes(), "source_changed_requires_review")
    journal.sensitive = [x for x in passwords.values() if len(x) >= 8]
    journal.sensitive.append(load_credential(settings.data_dir).api_key.get_secret_value())
    require(
        TaskInput.model_validate(BODY).model_dump(mode="json") == BODY,
        "task_contract_defaults_changed",
    )
    lock = acquire_run(folder)
    engine = engine_for(local_url(settings, "admin"))
    value, owned, tokens = journal.value, {}, {}
    accounts = {sha(name.encode()) for name in (OWNER, OTHER)}
    control = folder / ("control-" + uuid4().hex)
    control.mkdir()
    try:
        prior_processes_stopped(value["processes"])
        users = select_users(engine, passwords, OWNER, OTHER)
        require(not value.get("users") or value["users"] == users, "formal_membership_changed")
        value["users"] = users
        if args.live or args.retry_preflight:
            current, raw = snapshot(engine, accounts)
            if args.retry_preflight:
                adopt_preflight_fix(journal, current)
            else:
                value["before"] = current
            require(
                value["before"]["model_calls"] == BASELINE_CALLS
                and value["before"]["actual_micro"] == BASELINE_MICRO,
                "main_baseline_changed_no_paid_request",
            )
            require(value["before"]["retail_rows"] == 10256, "fixed_dataset_row_count_changed")
            value["phase"] = "migration_preflight"
            journal.save()
            with readonly(engine) as connection:
                require_migration_head(read_migration_head(connection))
                batch = (
                    connection.execute(
                        sa.text(
                            "SELECT dataset_id,manifest_sha256,imported_at "
                            "FROM platform.import_batches"
                        )
                    )
                    .mappings()
                    .one()
                )
            batch = dict(batch)
            batch["imported_at"] = batch["imported_at"].isoformat()
            value["data_batch"] = batch
            value["phase"] = "dataset_preflight"
            suite = load_suite()
            dataset, _ = load_bundle(settings.data_dir / "datasets" / suite.dataset.dataset_id)
            value["reference"] = journal.put(
                "reference.json", build_reference(suite, dataset)["sep_total"][0]
            )
            value["old_artifacts"] = artifact_snapshot(settings)
            value["mcp_logs_before"] = capture_log_files(settings, "mcp-tools-*.jsonl")
        else:
            require(
                value.get("query_id") and value["state"] != "planned",
                "collect_requires_known_admitted_task_no_repost",
            )
        known = {value["query_id"]} if value.get("query_id") else set()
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
        if args.live or args.retry_preflight:
            preflight(
                no_eligible_old_work(engine),
                known,
                unsettled=unsettled,
                actual=actual,
                daily=daily,
                remaining=500000,
            )
        value["processes"].append(owned)
        value["phase"] = "api_startup"
        journal.save()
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
                    value["phase"] = "authentication"
                    journal.save()
                    for name in (OWNER, OTHER):
                        response = client.post(
                            "/api/v1/auth/login",
                            json={
                                "username": name,
                                "password": passwords[name],
                                "org_id": users[name]["org_id"],
                            },
                        )
                        require(response.status_code == 200, "formal_login_failed")
                        token = response.json()["access_token"]
                        tokens[name] = token
                        journal.sensitive.append(token)
                        value["sessions"].append(sha(sha(token.encode()).encode()))
                        journal.save()
                    headers = {"Authorization": "Bearer " + tokens[OWNER]}
                    if args.live or args.retry_preflight:
                        value["phase"] = "free_tool_calls"
                        for index in range(2):
                            value["free_post_intent"] = index + 1
                            journal.save()
                            response = client.post(
                                "/api/v1/tool-calls",
                                headers=headers,
                                json={"tool": "query_metrics", "arguments": {"request": REQUEST}},
                            )
                            require(response.status_code == 200, "free_query_failed_no_retry")
                            call = response.json()
                            value["free_calls"].append(call)
                            journal.put(f"free-call-{index + 1}.json", call)
                        free_after, free_raw = snapshot(engine, accounts)
                        require(
                            free_after["model_calls"] == value["before"]["model_calls"]
                            and free_after["actual_micro"] == value["before"]["actual_micro"],
                            "free_mcp_caused_model_charge",
                        )
                        events, _ = read_mcp_events(settings, value["mcp_logs_before"])
                        value["free_bootstrap_calls"] = free_bootstrap_calls(
                            free_raw, value["free_calls"], users[OWNER]
                        )
                        value["cache_proof"] = verify_cache_receipts(
                            value["free_calls"], events, users[OWNER]
                        )
                        value["free_billing_snapshot"] = {
                            "model_calls": free_after["model_calls"],
                            "actual_micro": free_after["actual_micro"],
                        }
                        journal.save()
                        value["phase"] = "paid_task_admission"
                        journal.begin()
                        # Persist the official contract digest too; no request is ever retried.
                        value["contract_request_sha256"] = digest(TaskInput.model_validate(BODY))
                        journal.save()
                        response = client.post(
                            "/api/v1/tasks",
                            json=BODY,
                            headers=headers | {"Idempotency-Key": value["idempotency_key"]},
                        )
                        require(response.status_code in (200, 202), "task_post_failed_no_repost")
                        journal.accepted(response.json()["query_id"])
                        require(
                            not no_eligible_old_work(engine, value["query_id"]),
                            "unrelated_work_before_worker",
                        )
                        value["phase"] = "official_worker"
                        with process(settings, "worker", control, owned, journal.save) as worker:
                            until = time.monotonic() + 300
                            while time.monotonic() < until:
                                require(worker.poll() is None, "official_worker_exited")
                                response = client.get(
                                    "/api/v1/tasks/" + value["query_id"], headers=headers
                                )
                                require(response.status_code == 200, "known_task_poll_failed")
                                if response.json()["status"] in TERMINAL:
                                    break
                                time.sleep(0.5)
                            else:
                                raise RuntimeError("paid_task_timeout_no_automatic_retry")
                    value["phase"] = "paid_collection"
                    journal.save()
                    collect_task(journal, client, tokens[OWNER], tokens[OTHER], engine)
                finally:
                    failures = []
                    for token in tokens.values():
                        try:
                            response = client.post(
                                "/api/v1/auth/logout", headers={"Authorization": "Bearer " + token}
                            )
                            if response.status_code != 204:
                                failures.append("logout_failed")
                        except Exception:
                            failures.append("logout_unavailable")
                    if failures:
                        value["logout_errors"] = failures
                        journal.save()
                        if sys.exception() is None:
                            raise RuntimeError("session_cleanup_failed")
        prior_processes_stopped(value["processes"])
        value["phase"] = "final_ledger_validation"
        value["after"], raw = snapshot(engine, accounts)
        events, logs = read_mcp_events(settings, value["mcp_logs_before"])
        verify_mcp_pairs(value, events, raw)
        value["mcp_events"] = journal.put("mcp-events.json", events)
        value["mcp_logs_after"] = logs
        value["cache_proof"] = verify_cache_receipts(value["free_calls"], events, users[OWNER])
        value["database_delta"] = database_delta(value["before"], value["after"], raw, value)
        for item in value["old_artifacts"]:
            require(proof(Path(item["path"])) == item, "old_report_or_chart_changed")
        value["old_artifacts_unchanged"] = True
        value["status"] = "verified"
        value["phase"] = "verified"
        value.pop("safe_error_code", None)
        journal.save()
        disk_verify(journal)
    except Exception as error:
        value["status"] = "interrupted"
        value["error_type"] = type(error).__name__[:64]
        code = str(error)
        value["safe_error_code"] = (
            code if re.fullmatch(r"[a-z0-9_]+", code) else "verification_failed"
        )
        raise RuntimeError(value["safe_error_code"]) from None
    finally:
        value["updated_at"] = datetime.now(UTC).isoformat()
        try:
            journal.save()
            atomic(
                output,
                {
                    "lesson": 22,
                    "status": value["status"],
                    "run": str(folder),
                    "journal": proof(folder / "run.json"),
                    "cache_proof": value.get("cache_proof"),
                    "billing": value.get("database_delta"),
                    "telemetry_complete": value.get("telemetry_complete", False),
                    "telemetry_gaps": value.get("telemetry_gaps", []),
                    "safe_error_code": value.get("safe_error_code"),
                    "phase": value.get("phase"),
                    "error_type": value.get("error_type"),
                    "source_sha256": value["source_sha256"],
                },
            )
        finally:
            engine.dispose()
            release_run(lock)
    print(json.dumps({"status": value["status"], "run": str(folder)}, ensure_ascii=False))


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    mode = result.add_mutually_exclusive_group(required=True)
    for name in ("live", "collect", "resume", "retry-preflight"):
        mode.add_argument("--" + name, action="store_true")
    result.add_argument("--run", type=Path)
    result.add_argument("--password-file", type=Path)
    result.add_argument("--output", type=Path)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    if args.resume:
        require(
            args.run is not None and args.password_file is None and args.output is None,
            "disk_resume_requires_only_run",
        )
        folder = args.run.resolve()
        require(not (folder.parent / (folder.name + ".active.lock")).exists(), "active_run")
        before = proof(folder / "run.json")
        result = disk_verify(Journal.read(folder))
        require(proof(folder / "run.json") == before, "disk_resume_modified_run")
        print(json.dumps(result, ensure_ascii=False))
    else:
        require(args.password_file is not None, "password_file_required")
        require(args.live or args.run is not None, "existing_run_required")
        online(args)


if __name__ == "__main__":
    main()
