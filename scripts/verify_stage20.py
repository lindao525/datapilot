"""Lesson 20: one paid HTTP -> Redis -> official Worker -> graph audit run.

--live is exclusive and never retries task admission. --revalidate accepts only
the fixed completed paid receipt, starts one private API and performs no task
admission or Worker execution. --resume verifies saved
JSON and SHA files only, with no Settings, database, network or process access.
The private --serve-api helper mirrors datapilot.cli's server/log configuration
and adds an owned D-drive stop marker, without a public shutdown endpoint.
"""

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
LEGACY = "68c28f73-043e-4a16-ac47-e724a81297b2"
PAID_QUERY = "cc961397-4277-4252-b127-a1e6a9e6a8dc"
PAID_CALLS = {"c7bfa8ca-d5b6-4fed-b864-18f320fa3ae9", "df697961-d08a-4b84-8744-aa033ceb86ab"}
SECRETS = []
QUESTION = "只查询2026年9月整体净销售额，不分组、不比较，仅执行一个查询步骤。"
BODY = {
    "question": QUESTION,
    "reference_date": "2026-10-26",
    "mode": "intent",
    "limits": {
        "max_steps": 1,
        "max_replans": 0,
        "max_model_calls": 3,
        "max_tool_calls": 6,
        # One provider reservation is 106496 micro; retain the normal job
        # ceiling so initial planning and review can both be admitted.
        "max_cost_micro_cny": 500_000,
        "admission_seconds": 240,
    },
}


def require(value, code):
    if not value:
        raise RuntimeError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".pending.json")
    pending.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", "utf-8")
    pending.replace(path)


def proof(path):
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


def evidence_path(settings, path):
    value = path.resolve()
    require(value.is_relative_to(settings.data_dir / "verification"), "evidence_outside_data")
    return value


def safe_artifact_path(settings, path):
    """Read-only validation for existing reports/charts; never an output scope."""
    data = settings.data_dir.resolve()
    value = path.resolve(strict=True)
    secrets = (data / "secrets").resolve()
    roots = [(data / name).resolve() for name in ("reports", "charts")]
    require(
        not value.is_relative_to(secrets)
        and any(
            root.is_relative_to(data)
            and not root.is_relative_to(secrets)
            and value.is_relative_to(root)
            for root in roots
        )
        and value.is_file(),
        "old_artifact_outside_reports_or_charts",
    )
    return value


def safe_log_path(settings, path):
    """Read-only log scope, separate from verification outputs and artifacts."""
    data = settings.data_dir.resolve()
    root = (data / "logs").resolve()
    secrets = (data / "secrets").resolve()
    value = path.resolve(strict=True)
    require(
        root.is_relative_to(data)
        and not root.is_relative_to(secrets)
        and value.is_relative_to(root)
        and not value.is_relative_to(secrets)
        and value.is_file(),
        "log_read_outside_data_logs",
    )
    return value


def capture_log_files(settings, pattern):
    files = sorted((settings.data_dir / "logs").glob(pattern))
    result = []
    for path in files:
        if path.is_file():
            safe_log_path(settings, path)
            result.append(proof(path))
    return result


@contextmanager
def readonly(engine):
    with engine.connect() as connection:
        connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout='15000ms'")
        yield connection


def snapshot(engine, accounts):
    """Hash every old row, including encrypted payloads, without saving payloads.

    The two expected successful-login throttle rows have an additional digest
    excluding window_start; the exact pre-run SHA remains saved as evidence.
    """
    import sqlalchemy as sa

    result, raw = {"tables": {}, "model_calls": 0, "actual_micro": 0}, {}
    with readonly(engine) as connection:
        tables = connection.execute(
            sa.text(
                "SELECT schemaname,tablename FROM pg_tables "
                "WHERE schemaname IN ('retail','platform') ORDER BY schemaname,tablename"
            )
        ).all()
        for schema, table in tables:
            require(re.fullmatch(r"[a-z_][a-z_0-9]*", schema + table), "invalid_table")
            name = schema + "." + table
            rows = list(
                connection.execute(
                    sa.text(f'SELECT to_jsonb(t) FROM "{schema}"."{table}" t')
                ).scalars()
            )
            raw[name] = rows
            hashes = sorted(sha(canonical(row).encode()) for row in rows)
            throttle = {}
            protected_throttles = []
            if table == "identity_login_attempts":
                for row in rows:
                    if row["account_sha256"] in accounts:
                        throttle[row["account_sha256"]] = sha(
                            canonical(
                                {key: value for key, value in row.items() if key != "window_start"}
                            ).encode()
                        )
                    else:
                        protected_throttles.append(sha(canonical(row).encode()))
            result["tables"][name] = {
                "rows": len(rows),
                "row_sha256": hashes,
                "sha256": sha("\n".join(hashes).encode()),
                **({"expected_login_throttles": throttle} if throttle else {}),
                **(
                    {"protected_login_row_sha256": sorted(protected_throttles)}
                    if table == "identity_login_attempts"
                    else {}
                ),
            }
        models = raw["platform.model_calls"]
        result["model_calls"] = len(models)
        result["actual_micro"] = sum(row["actual_micro"] or 0 for row in models)
        result["retail_rows"] = sum(
            len(rows) for table, rows in raw.items() if table.startswith("retail.")
        )
    return result, raw


def no_eligible_old_work(engine, allowed=None):
    """Conservatively block any nonterminal dispatch, even future availability.

    A worker also repairs its outbox, so inspecting only currently due rows is
    insufficient. No old dispatch/job is cancelled, reset, or modified here.
    """
    import sqlalchemy as sa

    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT d.query_id,d.dispatch_id,d.status,j.status job_status "
                    "FROM platform.task_dispatches d JOIN platform.analysis_jobs j USING(query_id) "
                    "WHERE d.status IN ('pending','published','processing') "
                    "AND j.status IN ('ready','running','suspended')"
                )
            ).mappings()
        )
    blocked = [dict(row) for row in rows if str(row["query_id"]) != allowed]
    return json.loads(canonical(blocked))


def select_users(engine, passwords, owner, other):
    import sqlalchemy as sa

    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT u.username,u.user_id,m.principal_id,m.org_id,m.scope,m.scope_sha256 "
                    "FROM platform.identity_users u JOIN platform.identity_memberships m "
                    "ON u.user_id=m.user_id WHERE u.active AND m.active AND u.username IN (:a,:b)"
                ),
                {"a": owner, "b": other},
            ).mappings()
        )
    selected = {}
    for username in (owner, other):
        candidates = [dict(row) for row in rows if row["username"] == username]
        require(len(candidates) == 1 and username in passwords, "single_existing_user_required")
        selected[username] = json.loads(canonical(candidates[0]))
    require(not selected[owner]["scope"]["mandatory_filters"], "reference_scope_required")
    require(
        selected[owner]["scope_sha256"] != selected[other]["scope_sha256"], "scope_not_distinct"
    )
    return selected


def capture_files(folder, pattern):
    return [proof(path) for path in sorted(folder.glob(pattern)) if path.is_file()]


def file_delta(before, after):
    old = {row["path"]: row for row in before}
    require(set(old) <= {row["path"] for row in after}, "old_log_file_removed_or_rotated")
    added = []
    for item in after:
        raw = Path(item["path"]).read_bytes()
        previous = old.get(item["path"])
        offset = previous["bytes"] if previous else 0
        require(not previous or sha(raw[:offset]) == previous["sha256"], "old_log_bytes_changed")
        delta = raw[offset:]
        require(not any(secret.encode() in delta for secret in SECRETS), "secret_in_new_log")
        for line in delta.splitlines():
            if line:
                value = json.loads(line)
                require(isinstance(value, dict), "new_log_not_json_object")
                added.append(value)
    return added


def serve_api(args):
    import uvicorn

    from datapilot.app import create_app
    from datapilot.config import Settings
    from datapilot.logging_config import build_log_config
    from datapilot.storage import initialize_storage

    settings = Settings()
    stop = evidence_path(settings, args.stop_file)
    identity = evidence_path(settings, args.identity_file)
    paths = initialize_storage(settings.data_dir)
    server = uvicorn.Server(
        uvicorn.Config(
            create_app(settings),
            host="127.0.0.1",
            port=args.port,
            log_level=settings.log_level.lower(),
            log_config=build_log_config(paths["logs"], settings.log_level),
            access_log=False,
            timeout_graceful_shutdown=10,
        )
    )
    with identity.open("x", encoding="utf-8") as target:
        json.dump({"pid": os.getpid(), "parent_pid": os.getppid(), "component": "api"}, target)

    diagnostic_lock = threading.Lock()

    def diagnostic(phase):
        with diagnostic_lock:
            write_json(
                identity.with_name("api.server-state.json"),
                {
                    "phase": phase,
                    "pid": os.getpid(),
                    "at": datetime.now(UTC).isoformat(),
                    "started": server.started,
                    "should_exit": server.should_exit,
                    "force_exit": server.force_exit,
                    "connections": len(server.server_state.connections),
                    "tasks": len(server.server_state.tasks),
                    "tasks_done": sum(task.done() for task in server.server_state.tasks),
                },
            )

    def watch():
        while not server.should_exit:
            if stop.exists():
                diagnostic("stop_requested")
                server.should_exit = True
                for _ in range(15):
                    time.sleep(1)
                    diagnostic("draining")
                return
            time.sleep(0.1)

    threading.Thread(target=watch, daemon=True).start()
    try:
        server.run()
    finally:
        diagnostic("server_run_returned")


def process_inventory(pids):
    """Read bounded Windows process identity without recording command lines."""
    require(all(type(pid) is int and pid > 0 for pid in pids), "invalid_process_id")
    if os.name != "nt":
        return None
    predicate = " OR ".join(f"ProcessId={pid}" for pid in sorted(set(pids)))
    command = (
        f"Get-CimInstance Win32_Process -Filter '{predicate}' | "
        "Select-Object ProcessId,ParentProcessId,ExecutablePath | ConvertTo-Json -Compress"
    )
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
        capture_output=True,
        text=True,
        timeout=20,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    require(result.returncode == 0, "process_inventory_unavailable")
    value = json.loads(result.stdout) if result.stdout.strip() else []
    return value if isinstance(value, list) else [value]


def validate_process_identity(component, identity, launcher_pid, folder):
    actual_pid = identity.get("pid")
    require(type(actual_pid) is int and actual_pid > 0, "child_identity_pid_invalid")
    require(
        actual_pid == launcher_pid or identity.get("parent_pid") == launcher_pid,
        "child_identity_mismatch",
    )
    require(
        identity.get("component") == "api"
        if component == "api"
        else str(UUID(identity["worker_id"])) == identity["worker_id"],
        "child_component_identity_mismatch",
    )
    rows = process_inventory([launcher_pid, actual_pid])
    chain = {
        "actual_pid": actual_pid,
        "launcher_pid": launcher_pid,
        "control_directory": str(folder.resolve()),
        "validation": "same_pid" if actual_pid == launcher_pid else "direct_launcher_child",
    }
    if rows is not None:
        by_pid = {row["ProcessId"]: row for row in rows}
        require(launcher_pid in by_pid and actual_pid in by_pid, "owned_process_not_running")
        require(
            actual_pid == launcher_pid or by_pid[actual_pid]["ParentProcessId"] == launcher_pid,
            "cim_child_parent_mismatch",
        )
        approved = {
            os.path.normcase(str(Path(value).resolve()))
            for value in (sys.executable, getattr(sys, "_base_executable", sys.executable))
        }
        require(
            all(
                row.get("ExecutablePath")
                and os.path.normcase(str(Path(row["ExecutablePath"]).resolve())) in approved
                for row in rows
            ),
            "owned_python_executable_mismatch",
        )
        chain["windows_cim"] = rows
    return chain


@contextmanager
def process(settings, component, folder, record, save, port=0):
    from verify_stage15 import child_environment

    stop, identity = folder / f"{component}.stop", folder / f"{component}.identity.json"
    env = child_environment(settings)
    env.update(DATAPILOT_AUTH_MODE="database", DATAPILOT_HOST="127.0.0.1")
    command = (
        [sys.executable, str(Path(__file__).resolve()), "--serve-api", "--port", str(port)]
        if component == "api"
        else [sys.executable, "-m", "datapilot.tasks.cli"]
    ) + ["--stop-file", str(stop), "--identity-file", str(identity)]
    entry = {
        "intent": "start",
        "component": component,
        "stop_file": str(stop),
        "identity_file": str(identity),
        "console_log": str(folder / f"{component}.console.log"),
    }
    record[component] = entry
    save()
    with Path(entry["console_log"]).open("x", encoding="utf-8") as stream:
        child = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=stream,
            stderr=stream,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        entry["launcher_pid"] = child.pid
        save()
        body_error = None
        try:
            until = time.monotonic() + 45
            while not identity.exists():
                require(child.poll() is None, f"{component}_startup_exited")
                require(time.monotonic() < until, f"{component}_identity_timeout")
                time.sleep(0.1)
            entry["identity"] = json.loads(identity.read_text("utf-8"))
            entry["process_chain"] = validate_process_identity(
                component, entry["identity"], child.pid, folder
            )
            entry["actual_pid"] = entry["identity"]["pid"]
            save()
            yield child
        except BaseException as error:
            body_error = error
            code = str(error)
            record.setdefault(
                "body_error_code",
                code if re.fullmatch(r"[a-z0-9_]+", code) else "verification_body_failed",
            )
            raise
        finally:
            stop.write_text("stop\n", "ascii")
            try:
                child.wait(timeout=55)
                entry["gracefully_stopped"] = True
            except subprocess.TimeoutExpired:
                # Do not kill graph execution and then silently repeat paid work.
                entry["gracefully_stopped"] = False
                cleanup_code = f"{component}_stop_timeout_manual_inspection_required"
                record.setdefault("cleanup_errors", []).append(cleanup_code)
                save()
                if body_error is None:
                    raise RuntimeError(cleanup_code) from None
            entry["exit_code"] = child.returncode
            save()


def validate_audit(value, legacy=False):
    require(value["version"] == "audit.v1", "audit_version")
    require(value["trace_id"] == UUID(value["query_id"]).hex, "trace_not_query_derived")
    if legacy:
        require(value["query_id"] == LEGACY, "legacy_task_mismatch")
        require(
            value["coverage"]["kind"] == "legacy_facts_only" and not value["spans"],
            "legacy_timing_fabricated",
        )
        return
    spans = {row["span_id"]: row for row in value["spans"]}
    require(
        {"delivery", "attempt", "node", "model", "tool"} <= {row["kind"] for row in spans.values()},
        "real_span_kind_missing",
    )
    require(value["coverage"]["kind"] in {"new_spans", "partial"}, "new_coverage_missing")
    for row in spans.values():
        require(
            row["status"] != "open"
            and row["ended_at"] is not None
            and row["duration_ms"] is not None
            and row["duration_ms"] >= 0,
            "unclosed_new_span",
        )
        seen = {row["span_id"]}
        parent = row["parent_span_id"]
        while parent:
            require(parent in spans and parent not in seen, "span_parent_missing_or_cycle")
            seen.add(parent)
            parent = spans[parent]["parent_span_id"]
    calls = value["model_calls"]
    require(1 <= len(calls) <= BODY["limits"]["max_model_calls"], "model_bounds")
    require(len({row["call_id"] for row in calls}) == len(calls), "duplicate_model_charge")
    cost = value["summary"]["model_cost"]
    require(
        cost["calls"] == len(calls)
        and cost["known_actual_micro"] == sum(row["actual_micro"] or 0 for row in calls)
        and cost["unknown_actual_calls"] == sum(row["actual_micro"] is None for row in calls)
        and cost["input_tokens_known"] == sum(row["input_tokens"] or 0 for row in calls)
        and cost["output_tokens_known"] == sum(row["output_tokens"] or 0 for row in calls),
        "financial_or_token_deduplication_failed",
    )
    require(
        {row["model_call_id"] for row in spans.values() if row["kind"] == "model"}
        == {row["call_id"] for row in calls},
        "model_span_ledger_link_missing",
    )
    for call in value["tool_calls"]:
        require(
            call["status"] == "succeeded" and call["server_call_id"] is not None,
            "mcp_not_exactly_correlated",
        )
        require(
            any(
                row["client_call_id"] == call["client_call_id"]
                and row["server_call_id"] == call["server_call_id"]
                for row in spans.values()
                if row["kind"] == "tool"
            ),
            "tool_span_link_missing",
        )


def compare_snapshots(before, after, raw, record):
    qid = record["query_id"]
    audit = record["audit"]
    model_ids = {row["call_id"] for row in audit["model_calls"]}
    tool_ids = {row["client_call_id"] for row in audit["tool_calls"]}
    user_ids = {row["user_id"] for row in record["users"].values()}
    accounts = {sha(name.encode()) for name in record["users"]}
    owner = record["users"][record["owner"]]
    require(before["retail_rows"] == after["retail_rows"] == 10256, "business_row_count_changed")
    require(before["tables"].keys() == after["tables"].keys(), "database_table_set_changed")
    allowed = {}
    for table, old in before["tables"].items():
        new = after["tables"][table]
        missing = Counter(old["row_sha256"]) - Counter(new["row_sha256"])
        if table == "platform.identity_login_attempts":
            # Login necessarily updates window_start for only these two accounts.
            require(
                old.get("expected_login_throttles", {})
                == {
                    key: new.get("expected_login_throttles", {}).get(key)
                    for key in old.get("expected_login_throttles", {})
                },
                "old_login_policy_changed",
            )
            require(
                old["protected_login_row_sha256"] == new["protected_login_row_sha256"],
                "unselected_login_throttle_changed",
            )
            require(sum(missing.values()) <= len(accounts), "unexpected_login_rows_changed")
        else:
            require(not missing, "old_row_changed_" + table.replace(".", "_"))
        old_counts = Counter(old["row_sha256"])
        additions = []
        for row in raw[table]:
            fingerprint = sha(canonical(row).encode())
            if old_counts[fingerprint]:
                old_counts[fingerprint] -= 1
                continue
            if table == "platform.model_calls":
                valid = row["call_id"] in model_ids and all(
                    row[key] == owner[key] for key in ("principal_id", "org_id", "scope_sha256")
                )
            elif table == "platform.mcp_call_events":
                valid = row["client_call_id"] in tool_ids and all(
                    row[key] == owner[key] for key in ("principal_id", "org_id", "scope_sha256")
                )
            elif table in {"platform.identity_sessions", "platform.identity_delegations"}:
                valid = row["user_id"] in user_ids and any(
                    row["user_id"] == user["user_id"] and row["org_id"] == user["org_id"]
                    for user in record["users"].values()
                )
                if table == "platform.identity_sessions":
                    valid = (
                        valid
                        and (
                            row["revoked_at"] is not None
                            or sha(row["token_sha256"].encode())
                            in record.get("active_session_claims", [])
                        )
                        and sha(row["token_sha256"].encode())
                        in record["issued_session_key_fingerprints"]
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
                valid = row.get("query_id") == qid and table.startswith("platform.")
            require(valid, "unrelated_new_row_" + table.replace(".", "_"))
            additions.append(fingerprint)
        allowed[table] = {"new_rows": len(additions), "new_row_sha256": sorted(additions)}
    require(after["model_calls"] - before["model_calls"] == len(model_ids), "new_call_count")
    require(
        after["actual_micro"] - before["actual_micro"]
        == audit["summary"]["model_cost"]["known_actual_micro"],
        "new_model_cost",
    )
    require(allowed["platform.query_runs"]["new_rows"] == 1, "not_exactly_one_new_task")
    require(
        allowed["platform.runtime_events"]["new_rows"]
        == record.get("expected_runtime_new_rows", 2),
        "api_lifecycle_count_mismatch",
    )
    require(
        allowed["platform.identity_sessions"]["new_rows"]
        == len(record["issued_session_key_fingerprints"]),
        "session_issuance_source_mismatch",
    )
    return allowed


def verify_metrics(engine, value, scope):
    import sqlalchemy as sa

    require(value["version"] == "metrics.v1", "metrics_version")
    require(value["coverage"]["scope"] == "current_principal_org_full_scope", "metrics_scope")
    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT actual_micro,input_tokens,output_tokens FROM platform.model_calls "
                    "WHERE principal_id=:principal AND org_id=:org AND scope_sha256=:scope "
                    "AND created_at>=:start AND created_at<=:end"
                ),
                {
                    "principal": scope["principal_id"],
                    "org": scope["org_id"],
                    "scope": scope["scope_sha256"],
                    "start": value["window_start"],
                    "end": value["as_of"],
                },
            ).mappings()
        )
    cost = value["model_cost"]["scope_window"]
    require(
        cost["calls"] == len(rows)
        and cost["known_actual_micro"] == sum(row["actual_micro"] or 0 for row in rows),
        "metrics_not_exact_scoped_ledger_including_standalone",
    )
    return {
        "scope_calls": len(rows),
        "known_actual_micro": cost["known_actual_micro"],
        "standalone_inclusion_checked_against_full_scoped_ledger": True,
    }


def run_browser(settings, record, save, passwords, folder):
    from verify_stage15 import child_environment

    server_proof = folder / "browser-server.json"
    write_json(
        server_proof,
        {
            "base_url": record["base_url"],
            "api_identity": record["api"]["identity"],
            "query_id": record["query_id"],
            "legacy_query_id": LEGACY,
            "owner": record["owner"],
            "other": record["other"],
            "expected_audit": record["audit"],
        },
    )
    env = child_environment(settings)
    env.update(
        DATAPILOT_IDENTITY_PASSWORD_FILE=str(passwords),
        DATAPILOT_AUDIT20_SERVER_PROOF=str(server_proof),
    )
    target = (
        folder / "20-browser.json"
        if record.get("revalidation")
        else settings.data_dir / "verification/20-browser.json"
    )
    record["browser_intent"] = {"saved_before_dispatch": True, "output": str(target)}
    save()
    binary = os.environ.get(
        "DATAPILOT_NODE_BINARY",
        "C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe",
    )
    completed = subprocess.run(
        [
            binary,
            str(ROOT / "scripts/verify_audit20.mjs"),
            "--base-url",
            record["base_url"],
            "--output",
            str(target),
            "--artifact-prefix",
            record.get("artifact_prefix", "20"),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        timeout=300,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    result = json.loads(target.read_text("utf-8"))
    record["browser_process"] = {
        "exit_code": completed.returncode,
        "stdout_bytes": len(completed.stdout),
        "stdout_sha256": sha(completed.stdout),
        "stderr_bytes": len(completed.stderr),
        "stderr_sha256": sha(completed.stderr),
    }
    record["browser_result"] = {
        "path": str(target),
        "status": result["status"],
        "safe_error_code": result.get("safe_error_code"),
        "cleanup_errors": result.get("cleanup_errors", []),
    }
    save()
    record["issued_session_key_fingerprints"].extend(result["issued_session_key_fingerprints"])
    save()
    require(completed.returncode == 0, "browser_failed_inspect_sanitized_evidence")
    require(result["status"] == "passed", "browser_not_passed")
    record["files"].extend([proof(target), *result["files"]])
    record["browser"] = {"status": result["status"], "checks": result["checks"]}
    save()


def retry_preflight(settings, args, path):
    """Explicitly recover only the zero-admission Windows PID-check failure.

    No HTTP request, Redis write, auth operation or model call happens here.
    Preserve the failed evidence before a fresh run can replace the entry file.
    """
    from datapilot.persistence.local import engine_for, local_url

    intent_path = path.with_suffix(".intent.json")
    require(path.is_file() and intent_path.is_file(), "retry_original_evidence_required")
    previous = json.loads(path.read_text("utf-8"))
    intent = json.loads(intent_path.read_text("utf-8"))
    require(
        previous.get("lesson") == 20
        and previous.get("status") == "failed"
        and previous.get("safe_error_code") == "child_identity_mismatch",
        "retry_only_original_pid_preflight_failure",
    )
    require(
        previous.get("live_task_posts") == 0
        and previous.get("operations") == []
        and previous.get("issued_session_key_fingerprints") == []
        and "query_id" not in previous
        and "worker" not in previous
        and "http" not in previous,
        "retry_forbidden_after_any_dispatch_or_session",
    )
    require(
        previous["owner"] == args.owner
        and previous["other"] == args.other
        and previous["body"] == BODY
        and intent["idempotency_key"] == previous["idempotency_key"]
        and intent["body_sha256"] == sha(canonical(BODY).encode()),
        "retry_original_paid_intent_mismatch",
    )
    api = previous["api"]
    require(
        api.get("gracefully_stopped") is True and api.get("exit_code") == 0,
        "retry_original_api_not_cleanly_stopped",
    )
    old_folder = evidence_path(settings, Path(previous["folder"]))
    require(
        Path(api["identity_file"]).resolve() == old_folder / "api.identity.json"
        and Path(api["stop_file"]).resolve() == old_folder / "api.stop"
        and Path(api["console_log"]).resolve() == old_folder / "api.console.log",
        "retry_control_directory_mismatch",
    )
    identity = json.loads(Path(api["identity_file"]).read_text("utf-8"))
    require(
        identity == api["identity"]
        and identity.get("component") == "api"
        and (
            identity["pid"] == api["launcher_pid"]
            or identity.get("parent_pid") == api["launcher_pid"]
        )
        and Path(api["stop_file"]).read_text("ascii") == "stop\n",
        "retry_original_process_chain_mismatch",
    )
    pids = [api["launcher_pid"], identity["pid"]]
    inventory = process_inventory(pids)
    if inventory is None:
        for pid in set(pids):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                continue
            raise RuntimeError("retry_original_process_still_exists")
    else:
        require(not inventory, "retry_original_process_still_exists")
    engine = engine_for(local_url(settings, "admin"))
    try:
        accounts = {sha(name.encode()) for name in previous["users"]}
        current, rows = snapshot(engine, accounts)
        before = previous["before"]
        require(
            current["model_calls"] == before["model_calls"] == 133
            and current["actual_micro"] == before["actual_micro"] == 339699
            and all(row["state"] == "settled" for row in rows["platform.model_calls"]),
            "retry_model_ledger_changed_or_unsettled",
        )
        require(
            current["retail_rows"] == before["retail_rows"] == 10256, "retry_business_rows_changed"
        )
        require(current["tables"].keys() == before["tables"].keys(), "retry_table_set_changed")
        for table, original in before["tables"].items():
            if table != "platform.runtime_events":
                require(
                    current["tables"][table] == original,
                    "retry_old_rows_changed_" + table.replace(".", "_"),
                )
        original_runtime = Counter(before["tables"]["platform.runtime_events"]["row_sha256"])
        current_runtime = Counter(current["tables"]["platform.runtime_events"]["row_sha256"])
        require(not original_runtime - current_runtime, "retry_old_runtime_changed")
        additions = current_runtime - original_runtime
        new_runtime = [
            row
            for row in rows["platform.runtime_events"]
            if sha(canonical(row).encode()) in additions
        ]
        require(
            len(new_runtime) == 2
            and Counter(row["kind"] for row in new_runtime)
            == Counter({"api_started": 1, "api_stopped": 1}),
            "retry_unexpected_runtime_side_effect",
        )
        start, finish = previous["started_at"], previous["finished_at"]
        require(
            all(
                datetime.fromisoformat(start)
                <= datetime.fromisoformat(row["created_at"])
                <= datetime.fromisoformat(finish)
                for row in new_runtime
            ),
            "retry_runtime_outside_original_attempt",
        )
        require(not no_eligible_old_work(engine), "retry_old_eligible_work_requires_decision")
    finally:
        engine.dispose()
    for item in previous["old_reports"]:
        require(proof(Path(item["path"])) == item, "retry_old_report_changed")
    current_logs = capture_log_files(settings, "api.log")
    current_logs += capture_log_files(settings, "worker.log")
    events = file_delta(previous["logs_before"], current_logs)
    require(
        events and all(event.get("process_id") == identity["pid"] for event in events),
        "retry_unrelated_process_log_delta",
    )
    require(
        any(event.get("event") == "application_started" for event in events)
        and any(event.get("event") == "application_stopped" for event in events),
        "retry_api_lifecycle_log_pair_missing",
    )
    current_mcp = capture_log_files(settings, "mcp-tools-*.jsonl")
    require(
        not file_delta(previous["mcp_logs_before"], current_mcp), "retry_mcp_side_effect_detected"
    )
    archive = settings.data_dir / "verification" / ("20-preflight-archive-" + uuid4().hex)
    archive.mkdir()
    files = []
    for source, name in (
        (path, "original-proof.json"),
        (intent_path, "original-intent.json"),
        (Path(api["identity_file"]), "api.identity.json"),
        (Path(api["stop_file"]), "api.stop"),
        (Path(api["console_log"]), "api.console.log"),
    ):
        target = archive / name
        with target.open("xb") as destination:
            destination.write(source.read_bytes())
        files.append(proof(target))
    delta_path = archive / "readonly-retry-preflight.json"
    write_json(
        delta_path,
        {
            "checked_at": datetime.now(UTC).isoformat(),
            "after_failed_attempt": current,
            "runtime_events_added": new_runtime,
            "logs_before": previous["logs_before"],
            "logs_after": current_logs,
            "new_json_events": events,
            "original_processes_absent": True,
            "paid_task_posts": 0,
            "model_calls": 133,
            "settled_actual_micro": 339699,
            "all_other_old_rows_unchanged": True,
        },
    )
    files.append(proof(delta_path))
    return {
        "explicit_mode": "retry_preflight",
        "archive_directory": str(archive),
        "files": files,
        "idempotency_key": previous["idempotency_key"],
        "original_intent_preserved": True,
        "original_proof": proof(archive / "original-proof.json"),
        "original_intent": proof(archive / "original-intent.json"),
        "zero_dispatch_failure_verified": True,
    }


def live(args, path):
    import httpx2

    from datapilot.config import Settings
    from datapilot.persistence.local import engine_for, local_url

    settings = Settings()
    require(
        settings.auth_mode == "database" and settings.model_enabled and settings.queue_enabled,
        "production_identity_model_queue_required",
    )
    path = evidence_path(settings, path)
    retry = None
    if args.retry_preflight:
        retry = retry_preflight(settings, args, path)
    else:
        require(
            not path.exists() and not path.with_suffix(".intent.json").exists(),
            "existing_evidence_requires_disk_resume_no_live_replay",
        )
    private = args.password_file.resolve()
    require(private.is_relative_to(settings.data_dir / "secrets/identity"), "private_file_required")
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    SECRETS.extend(passwords.values())
    # Scan actual credential values in RAM only; never put this collection in evidence.
    for secret_file in (settings.data_dir / "secrets").rglob("*.json"):
        value = json.loads(secret_file.read_text("utf-8-sig"))

        def collect(item, key="", sensitive=False):
            sensitive = sensitive or any(
                name in key.lower() for name in ("password", "token", "api_key", "secret")
            )
            if isinstance(item, dict):
                for name, child in item.items():
                    collect(child, name, sensitive)
            elif isinstance(item, list):
                for child in item:
                    collect(child, key, sensitive)
            elif isinstance(item, str) and len(item) >= 20 and sensitive:
                SECRETS.append(item)

        collect(value)
    folder = settings.data_dir / "verification" / ("20-run-" + uuid4().hex)
    folder.mkdir(parents=True)
    record = {
        "lesson": 20,
        "status": "running",
        "started_at": datetime.now(UTC).isoformat(),
        "owner": args.owner,
        "other": args.other,
        "body": BODY,
        "idempotency_key": retry["idempotency_key"] if retry else str(uuid4()),
        "files": retry["files"] if retry else [],
        "operations": [],
        "issued_session_key_fingerprints": [],
        "live_task_posts": 0,
        "folder": str(folder),
        **({"preflight_retry": retry} if retry else {}),
    }

    def save():
        write_json(path, record)

    write_json(
        path.with_suffix(".intent.json"),
        {
            "operation": "one_new_paid_task",
            "idempotency_key": record["idempotency_key"],
            "body_sha256": sha(canonical(BODY).encode()),
            "before_dispatch": True,
            "never_automatically_repost_or_resume": True,
            **(
                {
                    "explicit_preflight_retry": {
                        "original_proof": retry["original_proof"],
                        "original_intent": retry["original_intent"],
                        "idempotency_key_preserved": True,
                    }
                }
                if retry
                else {}
            ),
        },
    )
    save()
    engine = engine_for(local_url(settings, "admin"))
    sessions = []
    try:
        users = select_users(engine, passwords, args.owner, args.other)
        # Full grants stay in RAM. Evidence keeps only selected public identity
        # IDs and a grant digest, never the serialized authorization scope.
        record["users"] = {
            name: {key: value for key, value in row.items() if key != "scope"}
            for name, row in users.items()
        }
        accounts = {sha(name.encode()) for name in record["users"]}
        record["preflight_old_eligible"] = no_eligible_old_work(engine)
        save()
        require(not record["preflight_old_eligible"], "old_eligible_work_requires_manual_decision")
        record["before"], _ = snapshot(engine, accounts)
        record["old_reports"] = capture_files(settings.data_dir / "reports", "**/*")
        logs_before = capture_log_files(settings, "api.log")
        logs_before += capture_log_files(settings, "worker.log")
        mcp_before = capture_log_files(settings, "mcp-tools-*.jsonl")
        record["logs_before"], record["mcp_logs_before"] = logs_before, mcp_before
        save()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        record["base_url"] = f"http://127.0.0.1:{port}"
        with process(settings, "api", folder, record, save, port) as api_child:
            with httpx2.Client(base_url=record["base_url"], timeout=90, trust_env=False) as client:
                until = time.monotonic() + 45
                while time.monotonic() < until:
                    require(api_child.poll() is None, "api_exited")
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("api_ready_timeout")

                def call(name, method, route, token=None, body=None, expected=200, extra=None):
                    if method == "POST":
                        record["operations"].append(
                            {
                                "name": name,
                                "method": method,
                                "route": route,
                                "before_dispatch": True,
                            }
                        )
                        save()
                    headers = {"Authorization": "Bearer " + token} if token else {}
                    response = client.request(
                        method, route, headers=headers | (extra or {}), json=body
                    )
                    require(
                        response.status_code
                        in ((expected,) if isinstance(expected, int) else expected),
                        name + "_http_failed",
                    )
                    request_id = response.headers.get("x-request-id")
                    require(
                        request_id and str(UUID(request_id)) == request_id, "server_request_uuid"
                    )
                    record.setdefault("http", []).append(
                        {
                            "name": name,
                            "status": response.status_code,
                            "request_id": request_id,
                            "task_trace_id": response.headers.get("x-task-trace-id"),
                        }
                    )
                    return response

                def login(name):
                    response = call(
                        "login_" + name,
                        "POST",
                        "/api/v1/auth/login",
                        body={
                            "username": name,
                            "password": passwords[name],
                            "org_id": record["users"][name]["org_id"],
                        },
                    )
                    token = response.json()["access_token"]
                    SECRETS.append(token)
                    sessions.append(token)
                    record["issued_session_key_fingerprints"].append(
                        sha(sha(token.encode()).encode())
                    )
                    return token

                owner, other = login(args.owner), login(args.other)
                legacy = call("legacy_audit", "GET", f"/api/v1/tasks/{LEGACY}/audit", owner).json()
                validate_audit(legacy, legacy=True)
                record["legacy_audit"] = legacy
                sentinel = "audit20-secret-" + uuid4().hex
                SECRETS.append(sentinel)
                injected = call(
                    "untrusted_ids",
                    "GET",
                    f"/api/v1/tasks/{LEGACY}/audit?x={sentinel}",
                    owner,
                    extra={
                        "X-Request-ID": sentinel,
                        "traceparent": "00-" + "a" * 32 + "-" + "b" * 16 + "-01",
                    },
                )
                require(
                    injected.headers.get("x-request-id") != sentinel
                    and injected.headers.get("x-task-trace-id") == UUID(LEGACY).hex,
                    "untrusted_trace_header_used",
                )
                call("unmatched_secret_path", "GET", "/" + sentinel, owner, expected=404)
                before_metrics = call(
                    "metrics_before", "GET", "/api/v1/observability/metrics", owner
                ).json()
                record["metrics_before"] = before_metrics
                record["metrics_before_check"] = verify_metrics(
                    engine, before_metrics, record["users"][args.owner]
                )
                record["admission_intent"] = {
                    "before_dispatch": True,
                    "idempotency_key": record["idempotency_key"],
                }
                record["live_task_posts"] += 1
                save()
                admitted = call(
                    "new_paid_task",
                    "POST",
                    "/api/v1/tasks",
                    owner,
                    body=BODY,
                    expected=(200, 202),
                    extra={"Idempotency-Key": record["idempotency_key"]},
                )
                record["accepted"] = admitted.json()
                qid = record["query_id"] = record["accepted"]["query_id"]
                require(
                    admitted.headers.get("x-task-trace-id") == UUID(qid).hex,
                    "admission_trace_header_missing",
                )
                save()
                record["pre_worker_old_eligible"] = no_eligible_old_work(engine, qid)
                save()
                require(not record["pre_worker_old_eligible"], "old_eligible_work_before_worker")
                with process(settings, "worker", folder, record, save) as worker:
                    until = time.monotonic() + 300
                    while time.monotonic() < until:
                        require(worker.poll() is None, "worker_exited_before_task_terminal")
                        wrapper = call("task_poll", "GET", f"/api/v1/tasks/{qid}", owner).json()
                        if wrapper["status"] not in {"ready", "running"}:
                            record["completed"] = wrapper
                            save()
                            break
                        time.sleep(0.5)
                    else:
                        raise RuntimeError("task_timeout_no_automatic_resume")
                require(record["completed"]["status"] == "completed", "task_not_completed_no_retry")
                sections = record["completed"]["result"]["answer"]["sections"]
                require(
                    len(sections) == 1
                    and sections[0]["answer"]["totals"]["net_sales"]["value"] == 25000,
                    "reference_net_sales_mismatch",
                )
                audit_response = call("new_audit", "GET", f"/api/v1/tasks/{qid}/audit", owner)
                record["audit"] = audit_response.json()
                validate_audit(record["audit"])
                audit_path = folder / "new-audit.json"
                write_json(audit_path, record["audit"])
                record["files"].append(proof(audit_path))
                alias = call("audit_alias", "GET", f"/api/v1/queries/{qid}/audit", owner).json()
                require(
                    {k: v for k, v in alias.items() if k != "as_of"}
                    == {k: v for k, v in record["audit"].items() if k != "as_of"},
                    "audit_alias_mismatch",
                )
                for query in (qid, LEGACY):
                    denied = call(
                        "other_user_audit",
                        "GET",
                        f"/api/v1/tasks/{query}/audit",
                        other,
                        expected=404,
                        extra={"X-Task-Trace-Id": UUID(query).hex},
                    )
                    require(
                        denied.headers.get("x-task-trace-id") is None,
                        "denied_route_exposed_foreign_trace",
                    )
                    require(query not in denied.text, "denied_route_exposed_foreign_query")
                metrics = call(
                    "metrics_after", "GET", "/api/v1/observability/metrics", owner
                ).json()
                record["metrics"] = metrics
                record["metrics_check"] = verify_metrics(
                    engine, metrics, record["users"][args.owner]
                )
                other_metrics = call(
                    "other_metrics", "GET", "/api/v1/observability/metrics", other
                ).json()
                record["other_metrics_check"] = verify_metrics(
                    engine, other_metrics, record["users"][args.other]
                )
                require(
                    qid not in canonical(other_metrics)
                    and all(
                        row["call_id"] not in canonical(other_metrics)
                        for row in record["audit"]["model_calls"]
                    ),
                    "metrics_reference_leak",
                )
                save()
                if not args.no_browser:
                    run_browser(settings, record, save, private, folder)
                else:
                    record["browser"] = {"status": "not_run", "reason": "explicit_no_browser"}
                for token in sessions:
                    call("logout", "POST", "/api/v1/auth/logout", token, expected=204)
                sessions.clear()
        record["after"], raw = snapshot(engine, accounts)
        record["database_delta"] = compare_snapshots(record["before"], record["after"], raw, record)
        for item in record["old_reports"]:
            require(proof(Path(item["path"])) == item, "old_report_file_changed")
        logs_after = capture_log_files(settings, "api.log")
        logs_after += capture_log_files(settings, "worker.log")
        new_logs = file_delta(logs_before, logs_after)
        qid = record["query_id"]
        http_ids = {row["request_id"] for row in record["http"]}
        logged_ids = {
            row.get("request_id") for row in new_logs if row.get("event") == "http_request_finished"
        }
        require(http_ids <= logged_ids, "http_request_log_correlation_missing")
        span_ids = {row["span_id"] for row in record["audit"]["spans"]}
        logged_spans = {
            row.get("span_id")
            for row in new_logs
            if row.get("query_id") == qid and row.get("trace_id") == UUID(qid).hex
        }
        require(span_ids <= logged_spans, "span_log_correlation_missing")
        require(
            any(
                row.get("query_id") == qid
                and row.get("process_id") == record["worker"]["identity"]["pid"]
                for row in new_logs
            ),
            "separate_worker_log_missing",
        )
        mcp_after = capture_log_files(settings, "mcp-tools-*.jsonl")
        server_calls = file_delta(mcp_before, mcp_after)
        for call in record["audit"]["tool_calls"]:
            phases = [
                row for row in server_calls if row.get("client_call_id") == call["client_call_id"]
            ]
            require(
                Counter(row["event"] for row in phases) == Counter({"started": 1, "finished": 1}),
                "mcp_server_event_pair_missing",
            )
            require(
                next(row for row in phases if row["event"] == "finished")["call_id"]
                == call["server_call_id"],
                "mcp_server_uuid_mismatch",
            )
        require(
            len(server_calls) == len(record["audit"]["tool_calls"]) * 2, "unrelated_server_mcp_call"
        )
        record["logs"] = {
            "before": logs_before,
            "after": logs_after,
            "new_json_events": new_logs,
            "old_bytes_preserved": True,
            "secret_matches": 0,
            "injected_header_query_path_absent": True,
        }
        record["mcp_logs"] = {
            "before": mcp_before,
            "after": mcp_after,
            "new_events": server_calls,
            "client_server_exact_uuid_match": True,
        }
        record["files"].extend(proof(path) for path in folder.glob("*.console.log"))
        record["status"] = "passed" if not args.no_browser else "backend_passed_browser_pending"
        record["billing"] = {
            "new_calls": record["after"]["model_calls"] - record["before"]["model_calls"],
            "new_actual_micro": record["after"]["actual_micro"] - record["before"]["actual_micro"],
            "job_cost_not_added_again": True,
        }
    except Exception as error:
        record["status"] = "failed"
        code = str(error)
        record["safe_error_code"] = (
            code if re.fullmatch(r"[a-z0-9_]+", code) else "acceptance_failed"
        )
    finally:
        engine.dispose()
        record["finished_at"] = datetime.now(UTC).isoformat()
        save()
        raw_evidence = path.read_bytes()
        require(not any(value.encode() in raw_evidence for value in SECRETS), "secret_in_evidence")
        SECRETS.clear()
    require(
        record["status"] in {"passed", "backend_passed_browser_pending"},
        record.get("safe_error_code", "acceptance_failed"),
    )
    print(
        json.dumps(
            {
                "status": record["status"],
                "path": str(path),
                "query_id": record["query_id"],
                "billing": record["billing"],
            },
            ensure_ascii=False,
        )
    )


def claim_interrupted_sessions(previous, browser, rows):
    """Claim exactly two recorded API sessions and one uniquely timed UI session."""
    old = Counter(previous["before"]["tables"]["platform.identity_sessions"]["row_sha256"])
    current = Counter(sha(canonical(row).encode()) for row in rows)
    require(not old - current, "revalidate_old_session_changed")
    additions = current - old
    candidates = [row for row in rows if sha(canonical(row).encode()) in additions]
    require(len(candidates) == 3, "revalidate_requires_exactly_three_interrupted_sessions")
    fingerprints = previous["issued_session_key_fingerprints"]
    require(len(fingerprints) == len(set(fingerprints)) == 2, "original_api_session_proofs_missing")
    claimed, result = [], []
    start, finish = (datetime.fromisoformat(previous[key]) for key in ("started_at", "finished_at"))
    for fingerprint in fingerprints:
        matches = [row for row in candidates if sha(row["token_sha256"].encode()) == fingerprint]
        require(len(matches) == 1, "api_session_provenance_not_unique")
        row = matches[0]
        require(
            start <= datetime.fromisoformat(row["created_at"]) <= finish
            and any(
                row["user_id"] == user["user_id"] and row["org_id"] == user["org_id"]
                for user in previous["users"].values()
            ),
            "api_session_owner_or_time_mismatch",
        )
        claimed.append(row)
        result.append(
            {
                "fingerprint": fingerprint,
                "source": "original_api_reply_double_sha",
                "created_at": row["created_at"],
                "user_id": row["user_id"],
                "org_id": row["org_id"],
            }
        )
    require(
        browser["status"] == "failed"
        and browser["operations"]
        == [
            {
                "method": "POST",
                "path": "/api/v1/auth/login",
                "intent_saved_before_send": True,
            }
        ],
        "interrupted_browser_login_provenance_changed",
    )
    owner = previous["users"][previous["owner"]]
    remaining = [row for row in candidates if row not in claimed]
    require(len(remaining) == 1, "browser_session_provenance_not_unique")
    row = remaining[0]
    require(
        row["user_id"] == owner["user_id"]
        and row["org_id"] == owner["org_id"]
        and datetime.fromisoformat(browser["started_at"])
        <= datetime.fromisoformat(row["created_at"])
        <= datetime.fromisoformat(browser["finished_at"]),
        "browser_session_owner_or_time_mismatch",
    )
    claimed.append(row)
    result.append(
        {
            "fingerprint": sha(row["token_sha256"].encode()),
            "source": "unique_before_row_diff_and_failed_browser_login_window",
            "created_at": row["created_at"],
            "user_id": row["user_id"],
            "org_id": row["org_id"],
        }
    )
    return claimed, result


def revalidate(args, path):
    """Recover evidence for the fixed completed task. No Worker or paid task route."""
    import httpx2
    import sqlalchemy as sa

    from datapilot.config import Settings
    from datapilot.persistence.local import engine_for, local_url
    from datapilot.semantic.catalog import digest

    settings = Settings()
    path = evidence_path(settings, path)
    previous = json.loads(path.read_text("utf-8"))
    require(
        previous["status"] == "failed"
        and previous["query_id"] == PAID_QUERY
        and previous["live_task_posts"] == 1
        and previous["body"] == BODY
        and previous["completed"]["status"] == "completed"
        and previous["owner"] == args.owner
        and previous["other"] == args.other,
        "revalidate_only_fixed_completed_single_paid_task",
    )
    require(
        args.owner == "local-reference" and args.other == "local-east",
        "revalidation_original_accounts_required",
    )
    validate_audit(previous["audit"])
    validate_audit(previous["legacy_audit"], legacy=True)
    require(not previous.get("revalidation"), "revalidation_attempt_already_exists_no_auto_replay")
    require(
        {row["call_id"] for row in previous["audit"]["model_calls"]} == PAID_CALLS
        and previous["audit"]["summary"]["model_cost"]["known_actual_micro"] == 5187,
        "original_paid_receipt_mismatch",
    )
    require(
        previous["worker"].get("gracefully_stopped") and previous["worker"]["exit_code"] == 0,
        "original_worker_not_stopped",
    )
    require(
        not process_inventory(
            [previous["api"]["launcher_pid"], previous["api"]["identity"]["pid"]]
        ),
        "original_owned_api_still_alive_root_must_stop",
    )
    stop_proof = settings.data_dir / "verification/20-owned-api-stop.json"
    require(stop_proof.is_file(), "root_owned_api_stop_evidence_required")
    stopped = json.loads(stop_proof.read_text("utf-8"))
    require(
        stopped["actual_pid"] == previous["api"]["identity"]["pid"]
        and stopped["launcher_pid"] == previous["api"]["launcher_pid"]
        and stopped["processes_absent_after_stop"] is True
        and stopped["exit_code"] is None
        and stopped["task_query_id"] == PAID_QUERY
        and stopped["task_status"] == "completed"
        and stopped["runtime_shutdown_event_fabricated"] is False,
        "root_owned_api_stop_receipt_mismatch",
    )
    browser_path = settings.data_dir / "verification/20-browser.json"
    failed_browser = json.loads(browser_path.read_text("utf-8"))
    require(
        failed_browser["query_id"] == PAID_QUERY
        and failed_browser["api_identity"] == previous["api"]["identity"],
        "failed_browser_server_binding_mismatch",
    )
    intent_path = path.with_suffix(".intent.json")
    intent = json.loads(intent_path.read_text("utf-8"))
    require(intent["idempotency_key"] == previous["idempotency_key"], "original_intent_key_changed")
    private = args.password_file.resolve()
    require(private.is_relative_to(settings.data_dir / "secrets/identity"), "private_file_required")
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    SECRETS.extend(passwords.values())
    engine = engine_for(local_url(settings, "admin"))
    accounts = {sha(name.encode()) for name in previous["users"]}
    current, raw = snapshot(engine, accounts)
    require(
        current["model_calls"] == 135
        and current["actual_micro"] == 344886
        and all(row["state"] == "settled" for row in raw["platform.model_calls"]),
        "revalidation_model_ledger_must_be_frozen",
    )
    with readonly(engine) as connection:
        job = (
            connection.execute(
                sa.text(
                    "SELECT status,idem_sha256,reserved_micro,cost_micro "
                    "FROM platform.analysis_jobs "
                    "WHERE query_id=:query"
                ),
                {"query": UUID(PAID_QUERY)},
            )
            .mappings()
            .one()
        )
        require(
            job["status"] == "completed"
            and job["reserved_micro"] == 0
            and job["cost_micro"] == 5187
            and job["idem_sha256"] == digest(str(UUID(previous["idempotency_key"]))),
            "completed_paid_job_receipt_mismatch",
        )
    require(not no_eligible_old_work(engine), "revalidate_unexpected_executable_work")
    claimed, claims = claim_interrupted_sessions(
        previous, failed_browser, raw["platform.identity_sessions"]
    )
    # Prove the entire paid run delta before any recovery mutation. The only
    # relaxed field here is the three still-active newly issued sessions.
    precheck = json.loads(canonical(previous))
    precheck["issued_session_key_fingerprints"] = [row["fingerprint"] for row in claims]
    precheck["active_session_claims"] = precheck["issued_session_key_fingerprints"]
    precheck["expected_runtime_new_rows"] = 1
    for row in claimed:
        # Do not alter the snapshot's row hashes. This local projection is used
        # solely to validate issuance provenance; DB state remains untouched.
        require(row["revoked_at"] is None, "original_session_revocation_state_changed")
    precheck_delta = compare_snapshots(previous["before"], current, raw, precheck)
    lifecycle_rows = [
        row
        for row in raw["platform.runtime_events"]
        if sha(canonical(row).encode())
        in precheck_delta["platform.runtime_events"]["new_row_sha256"]
    ]
    require(
        len(lifecycle_rows) == 1
        and lifecycle_rows[0]["kind"] == "api_started"
        and datetime.fromisoformat(previous["started_at"])
        <= datetime.fromisoformat(lifecycle_rows[0]["created_at"])
        <= datetime.fromisoformat(previous["finished_at"]),
        "original_forced_stop_lifecycle_mismatch",
    )
    old_reports = previous["old_reports"]
    for item in old_reports:
        safe_artifact_path(settings, Path(item["path"]))
        require(proof(Path(item["path"])) == item, "old_report_file_changed")
    for item in [*previous["files"], *failed_browser["files"]]:
        evidence_path(settings, Path(item["path"]))
        require(proof(Path(item["path"])) == item, "old_report_file_changed")
    archive = settings.data_dir / "verification" / ("20-revalidate-" + uuid4().hex)
    archive.mkdir()
    archived = []
    sources = [
        (path, "original-proof.json"),
        (intent_path, "original-intent.json"),
        (browser_path, "original-browser-failed.json"),
        (stop_proof, "owned-api-stop.json"),
    ]
    sources += [(Path(item["path"]), Path(item["path"]).name) for item in failed_browser["files"]]
    sources += [(Path(previous["api"]["console_log"]), "original-api.console.log")]
    for source, filename in sources:
        target = archive / filename
        with target.open("xb") as destination:
            destination.write(source.read_bytes())
        archived.append(proof(target))
    record = json.loads(canonical(previous))
    record.update(
        status="running",
        files=[*previous["files"], *archived],
        revalidation={
            "started_at": datetime.now(UTC).isoformat(),
            "original_api": previous["api"],
            "original_failure": previous["safe_error_code"],
            "original_browser_failure": failed_browser["safe_error_code"],
            "original_lifecycle": "forced_stop_no_fabricated_api_stopped",
            "root_stop_proof": proof(stop_proof),
            "archive": str(archive),
            "paid_calls_unchanged": True,
            "new_paid_task_posts": 0,
            "worker_started": False,
            "history": [
                {
                    "event": "original_failed_attempt_archived",
                    "at": datetime.now(UTC).isoformat(),
                    "proof_chain": archived,
                }
            ],
            "readonly_precheck_delta": precheck_delta,
            "original_api_exit_code": None,
        },
        artifact_prefix="20-revalidate-" + uuid4().hex[:10],
        issued_session_key_fingerprints=[row["fingerprint"] for row in claims],
        interrupted_session_claims=claims,
        expected_runtime_new_rows=precheck["expected_runtime_new_rows"] + 2,
    )
    record.pop("safe_error_code", None)
    record.pop("body_error_code", None)
    record["cleanup_errors"] = []
    record["revalidation_before"] = current
    record["revalidation_operations"] = []

    def save():
        write_json(path, record)

    save()
    sessions = []
    try:
        # Exactly the three claimed new session keys; SQL cannot touch an old
        # session, user, grant, membership, password, or any business record.
        record["session_revocation_intent"] = {
            "before_dispatch": True,
            "fingerprints": [row["fingerprint"] for row in claims],
        }
        save()
        mutation_engine = engine_for(local_url(settings, "app"))
        try:
            with mutation_engine.begin() as connection:
                for row, claim in zip(claimed, claims, strict=True):
                    revoked = connection.execute(
                        sa.text(
                            "UPDATE platform.identity_sessions SET revoked_at=clock_timestamp() "
                            "WHERE token_sha256=:key AND user_id=:user AND org_id=:org "
                            "AND created_at=:created AND revoked_at IS NULL RETURNING revoked_at"
                        ),
                        {
                            "key": row["token_sha256"],
                            "user": UUID(row["user_id"]),
                            "org": row["org_id"],
                            "created": row["created_at"],
                        },
                    ).scalar_one_or_none()
                    require(revoked is not None, "claimed_session_revocation_raced")
                    claim["revoked_at"] = revoked.isoformat()
                    claim["revocation_method"] = "explicit_operator_targeted_revocation_not_logout"
        finally:
            mutation_engine.dispose()
        record["session_revocations_completed"] = True
        save()
        logs_fresh = capture_log_files(settings, "api.log")
        logs_fresh += capture_log_files(settings, "worker.log")
        record["revalidation_logs_before"] = logs_fresh
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        record["base_url"] = f"http://127.0.0.1:{port}"
        with process(settings, "api", archive, record, save, port) as api_child:
            with httpx2.Client(base_url=record["base_url"], timeout=90, trust_env=False) as client:
                until = time.monotonic() + 45
                while time.monotonic() < until:
                    require(api_child.poll() is None, "revalidation_api_exited")
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("revalidation_api_ready_timeout")

                def call(name, method, route, token=None, body=None, expected=200):
                    require(
                        method == "GET"
                        or (
                            method == "POST"
                            and route in {"/api/v1/auth/login", "/api/v1/auth/logout"}
                        ),
                        "revalidation_forbids_task_mutations",
                    )
                    record["revalidation_operations"].append(
                        {"name": name, "method": method, "route": route, "before_dispatch": True}
                    )
                    save()
                    response = client.request(
                        method,
                        route,
                        json=body,
                        headers={"Authorization": "Bearer " + token} if token else {},
                    )
                    require(response.status_code == expected, name + "_http_failed")
                    identifier = response.headers.get("x-request-id")
                    require(
                        identifier and str(UUID(identifier)) == identifier, "server_request_uuid"
                    )
                    record.setdefault("revalidation_http", []).append(
                        {
                            "name": name,
                            "request_id": identifier,
                            "status": response.status_code,
                            "task_trace_id": response.headers.get("x-task-trace-id"),
                        }
                    )
                    return response

                def login(name):
                    token = call(
                        "revalidation_login",
                        "POST",
                        "/api/v1/auth/login",
                        body={
                            "username": name,
                            "password": passwords[name],
                            "org_id": record["users"][name]["org_id"],
                        },
                    ).json()["access_token"]
                    SECRETS.append(token)
                    sessions.append(token)
                    record["issued_session_key_fingerprints"].append(
                        sha(sha(token.encode()).encode())
                    )
                    save()
                    return token

                try:
                    owner, other = login(args.owner), login(args.other)
                    for query in (LEGACY, PAID_QUERY):
                        response = call(
                            "revalidated_audit", "GET", f"/api/v1/tasks/{query}/audit", owner
                        )
                        value = response.json()
                        validate_audit(value, legacy=query == LEGACY)
                        require(
                            response.headers.get("x-task-trace-id") == UUID(query).hex,
                            "revalidated_audit_trace_missing",
                        )
                        if query == PAID_QUERY:
                            require(
                                {k: v for k, v in value.items() if k != "as_of"}
                                == {k: v for k, v in previous["audit"].items() if k != "as_of"},
                                "original_paid_audit_changed",
                            )
                            record["audit"] = value
                        else:
                            record["legacy_audit"] = value
                        denied = call(
                            "cross_scope_audit",
                            "GET",
                            f"/api/v1/tasks/{query}/audit",
                            other,
                            expected=404,
                        )
                        require(denied.headers.get("x-task-trace-id") is None, "foreign_trace_leak")
                    wrapper = call(
                        "completed_task_get_only", "GET", f"/api/v1/tasks/{PAID_QUERY}", owner
                    ).json()
                    require(
                        wrapper["result"] == previous["completed"]["result"],
                        "completed_result_changed",
                    )
                    for name, token in ((args.owner, owner), (args.other, other)):
                        metrics = call(
                            "scoped_metrics", "GET", "/api/v1/observability/metrics", token
                        ).json()
                        record.setdefault("revalidation_metrics", {})[name] = verify_metrics(
                            engine, metrics, record["users"][name]
                        )
                    run_browser(settings, record, save, private, archive)
                finally:
                    for token in list(sessions):
                        try:
                            call(
                                "revalidation_logout",
                                "POST",
                                "/api/v1/auth/logout",
                                token,
                                expected=204,
                            )
                            sessions.remove(token)
                        except Exception:
                            record["cleanup_errors"].append("revalidation_logout_cleanup_failed")
                            save()
        require(
            record["api"]["gracefully_stopped"] and record["api"]["exit_code"] == 0,
            "revalidation_api_not_cleanly_stopped",
        )
        require(
            not sessions and not record["cleanup_errors"], "revalidation_session_cleanup_failed"
        )
        record["after"], raw = snapshot(engine, accounts)
        record["database_delta"] = compare_snapshots(
            previous["before"], record["after"], raw, record
        )
        require(
            record["after"]["model_calls"] == current["model_calls"] == 135
            and record["after"]["actual_micro"] == current["actual_micro"] == 344886,
            "revalidation_model_calls_or_cost_changed",
        )
        for table in current["tables"]:
            if table not in {
                "platform.identity_sessions",
                "platform.identity_login_attempts",
                "platform.runtime_events",
            }:
                require(
                    current["tables"][table] == record["after"]["tables"][table],
                    "revalidation_must_not_modify_paid_or_business_facts",
                )
        for original, claim in zip(claimed, claims, strict=True):
            matches = [
                row
                for row in raw["platform.identity_sessions"]
                if row["token_sha256"] == original["token_sha256"]
            ]
            require(
                len(matches) == 1
                and matches[0]["revoked_at"] is not None
                and datetime.fromisoformat(matches[0]["revoked_at"])
                == datetime.fromisoformat(claim["revoked_at"])
                and {k: v for k, v in original.items() if k != "revoked_at"}
                == {k: v for k, v in matches[0].items() if k != "revoked_at"},
                "interrupted_session_fields_changed_outside_authorized_revocation",
            )
        current_events = Counter(current["tables"]["platform.runtime_events"]["row_sha256"])
        final_events = Counter(record["after"]["tables"]["platform.runtime_events"]["row_sha256"])
        require(not current_events - final_events, "original_runtime_event_changed")
        added_events = final_events - current_events
        lifecycle = [
            row
            for row in raw["platform.runtime_events"]
            if sha(canonical(row).encode()) in added_events
        ]
        require(
            Counter(row["kind"] for row in lifecycle)
            == Counter({"api_started": 1, "api_stopped": 1})
            and all(
                datetime.fromisoformat(row["created_at"])
                >= datetime.fromisoformat(record["revalidation"]["started_at"])
                for row in lifecycle
            ),
            "revalidation_lifecycle_mismatch",
        )
        logs_after = capture_log_files(settings, "api.log")
        logs_after += capture_log_files(settings, "worker.log")
        new_logs = file_delta(logs_fresh, logs_after)
        for template in (
            "/api/v1/auth/login",
            "/api/v1/tasks/{query_id}/audit",
            "/api/v1/tasks/{query_id}",
            "/api/v1/observability/metrics",
        ):
            require(
                any(row.get("route") == template for row in new_logs),
                "revalidation_registered_route_template_missing",
            )
        http_ids = {row["request_id"] for row in record["revalidation_http"]}
        require(
            http_ids <= {row.get("request_id") for row in new_logs}, "revalidated_http_logs_missing"
        )
        all_logs = file_delta(previous["logs_before"], logs_after)
        span_ids = {row["span_id"] for row in record["audit"]["spans"]}
        require(
            span_ids
            <= {row.get("span_id") for row in all_logs if row.get("query_id") == PAID_QUERY},
            "original_paid_span_logs_missing",
        )
        mcp_after = capture_log_files(settings, "mcp-tools-*.jsonl")
        server_calls = file_delta(previous["mcp_logs_before"], mcp_after)
        for call in record["audit"]["tool_calls"]:
            phases = [
                row for row in server_calls if row.get("client_call_id") == call["client_call_id"]
            ]
            require(
                Counter(row["event"] for row in phases) == Counter({"started": 1, "finished": 1})
                and next(row for row in phases if row["event"] == "finished")["call_id"]
                == call["server_call_id"],
                "original_paid_mcp_uuid_correlation_failed",
            )
        require(
            len(server_calls) == len(record["audit"]["tool_calls"]) * 2,
            "revalidation_added_unexpected_mcp_call",
        )
        record["logs"] = {
            "before": previous["logs_before"],
            "after": logs_after,
            "new_json_events": all_logs,
            "old_bytes_preserved": True,
            "original_paid_route_coverage": "historical_unmatched_registration_defect",
            "fixed_readonly_route_events": new_logs,
            "secret_matches": 0,
        }
        record["mcp_logs"] = {
            "before": previous["mcp_logs_before"],
            "after": mcp_after,
            "new_events": server_calls,
            "client_server_exact_uuid_match": True,
        }
        for item in record["old_reports"]:
            require(proof(Path(item["path"])) == item, "old_report_file_changed")
        passed_browser = Path(record["browser_result"]["path"])
        browser_path.write_bytes(passed_browser.read_bytes())
        record["files"].extend(
            [
                proof(browser_path),
                proof(Path(record["api"]["console_log"])),
                proof(archive / "api.server-state.json"),
            ]
        )
        record["billing"] = {
            "new_calls": 2,
            "new_actual_micro": 5187,
            "revalidation_new_calls": 0,
            "job_cost_not_added_again": True,
        }
        record["revalidation"]["status"] = "passed"
        record["revalidation"]["history"].append(
            {
                "event": "completed_task_revalidated",
                "at": datetime.now(UTC).isoformat(),
                "new_paid_task_posts": 0,
                "new_model_calls": 0,
                "new_actual_micro": 0,
                "browser_proof": proof(passed_browser),
            }
        )
        record["status"] = "passed"
    except Exception as error:
        record["status"] = "failed"
        code = str(error)
        record["safe_error_code"] = (
            code if re.fullmatch(r"[a-z0-9_]+", code) else "revalidation_failed"
        )
    finally:
        engine.dispose()
        record["finished_at"] = datetime.now(UTC).isoformat()
        save()
        require(
            not any(value.encode() in path.read_bytes() for value in SECRETS), "secret_in_evidence"
        )
        SECRETS.clear()
    require(record["status"] == "passed", record.get("safe_error_code", "revalidation_failed"))
    print(
        json.dumps(
            {
                "status": "passed",
                "mode": "revalidate_existing_task_only",
                "query_id": PAID_QUERY,
                "new_paid_posts": 0,
                "new_model_calls": 0,
                "path": str(path),
            },
            ensure_ascii=False,
        )
    )


def resume(path):
    """Only disk: deliberately called before importing configuration/runtime code."""
    record = json.loads(path.read_text("utf-8"))
    require(record["lesson"] == 20, "wrong_lesson")
    require(record["status"] == "passed", "saved_run_incomplete_no_automatic_replay")
    require(record["live_task_posts"] == 1, "not_exactly_one_admission")
    validate_audit(record["legacy_audit"], legacy=True)
    validate_audit(record["audit"])
    require(
        record["worker"]["gracefully_stopped"] and record["api"]["gracefully_stopped"],
        "owned_process_shutdown_missing",
    )
    for item in [*record["files"], *record["old_reports"]]:
        require(proof(Path(item["path"])) == item, "saved_file_sha_mismatch")
    require(record["billing"]["new_calls"] == len(record["audit"]["model_calls"]), "saved_billing")
    if record.get("revalidation"):
        require(
            record["query_id"] == PAID_QUERY
            and record["revalidation"]["status"] == "passed"
            and record["revalidation"]["new_paid_task_posts"] == 0
            and record["revalidation"]["worker_started"] is False
            and record["billing"]["revalidation_new_calls"] == 0,
            "saved_revalidation_boundary_missing",
        )
    print(
        json.dumps(
            {
                "status": "passed",
                "mode": "disk_only_resume",
                "path": str(path),
                "files_verified": len(record["files"]) + len(record["old_reports"]),
            },
            ensure_ascii=False,
        )
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument(
        "--retry-preflight",
        action="store_true",
        help="explicitly retry only a proven zero-admission PID-check failure",
    )
    mode.add_argument("--resume", action="store_true")
    mode.add_argument(
        "--revalidate",
        action="store_true",
        help="read-only task recovery for the fixed completed paid query; no Worker",
    )
    mode.add_argument("--serve-api", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "data/verification/20-observability.json"
    )
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--owner", default="local-reference")
    parser.add_argument("--other", default="local-east")
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--port", type=int)
    parser.add_argument("--stop-file", type=Path)
    parser.add_argument("--identity-file", type=Path)
    args = parser.parse_args()
    if args.resume:
        resume(args.output.resolve())
    elif args.revalidate:
        require(
            args.password_file is not None and not args.no_browser, "revalidate_requires_browser"
        )
        revalidate(args, args.output.resolve())
    elif args.serve_api:
        require(args.port and args.stop_file and args.identity_file, "api_control_arguments")
        serve_api(args)
    else:
        require(args.password_file is not None, "password_file_required")
        live(args, args.output.resolve())


if __name__ == "__main__":
    main()
