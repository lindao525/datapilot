"""Lesson 23 zero-model deployment acceptance; never manages service lifecycles.

snapshot/live require already running services. resume uses saved bytes only.
No task admission, resumption, report publication or model endpoint is called.
"""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
OWNER, OTHER = "local-reference", "local-east"
QUERY = "1cca9add-0165-4b9a-a770-60fc12132cba"
REQUEST = {
    "catalog_version": "retail-metrics-1.0.0",
    "metrics": ["net_sales"],
    "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
    "comparison": None, "group_by": [], "filters": [],
}


def require(value, code):
    if not value:
        raise RuntimeError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def atomic(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(".pending.json")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", "utf-8")
    temporary.replace(path)


def proof(path):
    raw = path.read_bytes()
    return {"path": str(path.resolve()), "bytes": len(raw), "sha256": sha(raw)}


def sources():
    paths = [ROOT / "scripts/verify_stage23.py", ROOT / "scripts/verify_stage20.py",
             ROOT / "scripts/verify_stage21.py", ROOT / "scripts/verify_stage22.py",
             ROOT / "compose.yaml", ROOT / "uv.lock", ROOT / "pyproject.toml",
             ROOT / ".dockerignore", ROOT / "tests/test_deployment_verifier23.py"]
    paths += [p for p in sorted((ROOT / "src").rglob("*"))
              if p.suffix in {".py", ".json", ".js", ".css", ".html"}]
    paths += sorted((ROOT / "migrations").rglob("*.py"))
    paths += sorted((ROOT / "infra").glob("*"))
    paths += sorted((ROOT / "deploy").glob("*"))
    return {str(p.relative_to(ROOT)).replace("\\", "/"): sha(p.read_bytes())
            for p in paths if p.is_file()}


def target(args):
    # Resolve from a fixed project root rather than accepting arbitrary output paths.
    data = (ROOT / "data").resolve()
    if args.target == "restore":
        args.restore_id = (args.restore_id or "").removeprefix("23-")
        require(bool(re.fullmatch(r"[0-9a-f]{32}", args.restore_id or "")), "restore_id_invalid")
        data = data / "restores" / ("23-" + args.restore_id)
        project = "datapilot-restore23-" + args.restore_id
    else:
        require(not args.restore_id, "main_restore_id_forbidden")
        project = "datapilot"
    folder = ROOT / "data/verification" / (
        "23-main" if args.target == "main" else "23-restore-" + args.restore_id
    )
    return data, folder.resolve(), project


def runtime(args):
    from datapilot.config import Settings
    from datapilot.persistence.local import engine_for, local_url

    data, folder, project = target(args)
    settings = Settings(_env_file=None, data_dir=data) if args.target == "restore" else Settings(
        data_dir=data)
    # The restore's copied credential file keeps its original port. Only the
    # validated restore.json below can select the isolated operator endpoint.
    url = local_url(settings, "admin")
    if args.target == "restore":
        record = json.loads((data / "restore.json").read_text("utf-8"))
        require(record["project"] == project and record["data_root"] == str(data)
                and record["port"] == 55434 and record["quarantine"] is True,
                "restore_target_record_mismatch")
        url = url.set(port=record["port"])
    expected_port = 55433 if args.target == "main" else 55434
    require(url.host == "127.0.0.1" and url.port == expected_port, "unexpected_database_target")
    return settings, engine_for(url), folder, project


def capture(args):
    from verify_stage20 import snapshot
    from verify_stage21 import artifact_snapshot

    settings, engine, folder, project = runtime(args)
    path = folder / (args.label + ".json")
    require(not path.exists(), "snapshot_exists_no_overwrite")
    try:
        state, _ = snapshot(engine, {sha(x.encode()) for x in (OWNER, OTHER)})
        value = {"format": "stage23.snapshot.v1", "target": args.target, "project": project,
                 "recorded_at": datetime.now(UTC).isoformat(), "database": state,
                 "artifacts": artifact_snapshot(settings), "sources": sources()}
        atomic(path, value)
        print(canonical({"snapshot": str(path), "sha256": proof(path)["sha256"],
                         "model_calls": state["model_calls"],
                         "actual_micro": state["actual_micro"]}))
    finally:
        engine.dispose()


def loopback_url(value, target_name):
    parsed = urlsplit(value)
    expected = 8000 if target_name == "main" else 8001
    require(parsed.scheme == "http" and parsed.hostname == "127.0.0.1"
            and parsed.port == expected and not parsed.username and not parsed.password
            and parsed.path in ("", "/") and not parsed.query and not parsed.fragment,
            "fixed_loopback_api_required")
    return value.rstrip("/")


def d_drive_source(value):
    normalized = value.replace("\\", "/").lower()
    return normalized.startswith(("d:/", "/run/desktop/mnt/host/d/", "/host_mnt/d/"))


def inventory(project, data, restore=False):
    """Docker emits selected fields only; no environment, argv, log or secret bytes."""
    result = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "label=com.docker.compose.project=" + project],
        check=True, capture_output=True, text=True, timeout=20,
    )
    identifiers = result.stdout.split()
    require(bool(identifiers), "compose_project_missing")
    fields = {"id": ".Id", "image": ".Image", "service":
              '(index .Config.Labels "com.docker.compose.service")',
              "user": ".Config.User", "state": ".State.Status",
              "health": ".State.Health.Status", "mounts": ".Mounts",
              "ports": ".NetworkSettings.Ports", "readonly": ".HostConfig.ReadonlyRootfs",
              "cap_drop": ".HostConfig.CapDrop", "security_opt": ".HostConfig.SecurityOpt",
              "tmpfs": '(index .HostConfig "Tmpfs")'}
    template = "{" + ",".join('"' + key + '":{{json ' + expression + '}}'
                               for key, expression in fields.items()) + "}"
    rows = []
    for identifier in identifiers:
        response = subprocess.run(["docker", "inspect", "--format", template, identifier],
                                  check=True, capture_output=True, text=True, timeout=20)
        rows.append(json.loads(response.stdout))
    expected = {"postgres", "api"} if restore else {
        "postgres", "redis", "redis-runtime", "api", "worker"}
    require({row["service"] for row in rows} == expected and len(rows) == len(expected),
            "container_set_mismatch")
    by_service = {row["service"]: row for row in rows}
    for row in rows:
        require(row["state"] == "running" and row["health"] == "healthy",
                "container_not_healthy_" + row["service"].replace("-", "_"))
        for bindings in (row["ports"] or {}).values():
            for binding in bindings or []:
                require(binding["HostIp"] == "127.0.0.1", "non_loopback_published_port")
        require(not any(m["Type"] == "volume" for m in row["mounts"]),
                "named_volume_has_no_d_drive_proof")
        for mount in row["mounts"]:
            if mount["Type"] == "bind":
                require(d_drive_source(mount["Source"]), "mount_not_on_d_drive")
        if row["service"] in {"api", "worker"}:
            require(row["user"] == "10001:10001" and row["readonly"]
                    and "ALL" in (row["cap_drop"] or [])
                    and "no-new-privileges:true" in (row["security_opt"] or []),
                    "runtime_hardening_missing")
            require("/app/data" in row["tmpfs"] and "/tmp" in row["tmpfs"],
                    "runtime_private_tmpfs_missing")
            mounts = {m["Destination"]: m for m in row["mounts"]}
            for name in ("reports", "charts", "logs", "datasets", "verification"):
                require("/app/data/" + name in mounts, "runtime_persistent_bind_missing")
                source = mounts["/app/data/" + name]["Source"].replace("\\", "/").lower()
                expected_suffix = str(data / name).replace("\\", "/").lower()[2:]
                require(source.endswith(expected_suffix), "runtime_bind_wrong_target")
            require(all(not m["RW"] for dest, m in mounts.items()
                        if dest.startswith("/run/secrets/")), "source_secret_not_readonly")
            require(not any(m["Destination"] == "/app/data/secrets" for m in row["mounts"]),
                    "private_secrets_overmounted")
    if not restore:
        require(by_service["api"]["image"] == by_service["worker"]["image"],
                "api_worker_image_mismatch")
    return rows


def version_table(revision):
    fingerprint = sha(canonical({"version_num": revision}).encode())
    return {"rows": 1, "row_sha256": [fingerprint], "sha256": sha(fingerprint.encode())}


def controlled_version_transition(previous, current, rows, record):
    """Only the reviewed main-cluster 0017 -> 0018 migration has this exception."""
    if previous == current:
        return None
    old, new = "0017_refund_time_index", "0018_deployment_gate"
    migration = record.get("migration", {})
    require(record.get("target") == "main" and record.get("project") == "datapilot",
            "version_transition_main_only")
    require(previous == version_table(old) and current == version_table(new)
            and rows == [{"version_num": new}], "version_transition_not_reviewed_single_revision")
    require(migration.get("format") == "stage23.main-migration.v1"
            and migration.get("revision_before") == old and migration.get("revision_after") == new
            and migration.get("version_table_before") == previous
            and migration.get("version_table_after") == current
            and migration.get("other_old_tables_exact") is True
            and migration.get("postgres_roles_rls_epoch_preserved") is True,
            "version_transition_migration_proof_mismatch")
    return {"from": old, "to": new, "before": previous, "after": current,
            "exception": "reviewed_main_version_row_only"}


def compare_database(before, after, raw, record):
    """Every old row survives; every new row must have a receipt owned by this run."""
    require(before["tables"].keys() == after["tables"].keys(), "database_table_set_changed")
    require(before["model_calls"] == after["model_calls"]
            and before["actual_micro"] == after["actual_micro"], "model_ledger_changed")
    require(before["retail_rows"] == after["retail_rows"] == 10256, "retail_count_changed")
    users = record["users"]
    calls = {call["client_call_id"]: call for call in record["all_calls"]}
    delta, version_transition = {}, None
    for table, previous in before["tables"].items():
        current = after["tables"][table]
        if table == "platform.alembic_version":
            version_transition = controlled_version_transition(
                previous, current, raw[table], record)
            if version_transition is not None:
                delta[table] = {"new_rows": 1, "new_row_sha256": current["row_sha256"],
                                "controlled_transition": version_transition}
                continue
        missing = Counter(previous["row_sha256"]) - Counter(current["row_sha256"])
        if table == "platform.identity_login_attempts":
            require(previous["protected_login_row_sha256"] == current["protected_login_row_sha256"],
                    "unselected_login_throttle_changed")
            require(all(current.get("expected_login_throttles", {}).get(k) == v
                        for k, v in previous.get("expected_login_throttles", {}).items()),
                    "login_policy_changed")
            require(sum(missing.values()) <= 2, "unexpected_login_changes")
        else:
            require(not missing, "old_row_changed_" + table.replace(".", "_"))
        remaining, additions = Counter(previous["row_sha256"]), []
        for row in raw[table]:
            fingerprint = sha(canonical(row).encode())
            if remaining[fingerprint]:
                remaining[fingerprint] -= 1
                continue
            if table == "platform.identity_sessions":
                valid = sha(row["token_sha256"].encode()) in record["sessions"] and any(
                    row["user_id"] == u["user_id"] and row["org_id"] == u["org_id"]
                    for u in users.values())
                valid = valid and row["revoked_at"] is not None
            elif table == "platform.identity_login_attempts":
                valid = row["account_sha256"] in {sha(x.encode()) for x in users}
                valid = valid and row["failures"] == 0 and row["blocked_until"] is None
            elif table == "platform.identity_delegations":
                valid = any(all(row[k] == u[k] for k in ("user_id", "org_id", "scope_sha256"))
                            for u in users.values())
            elif table == "platform.mcp_call_events":
                call = calls.get(row["client_call_id"])
                user = users[call["username"]] if call else {}
                valid = bool(call) and all(row[k] == user[k]
                                          for k in ("principal_id", "org_id", "scope_sha256"))
                valid = valid and row["connection_id"] == call["connection_id"]
                valid = valid and row["tool"] == call["tool"]
            elif table == "platform.runtime_events":
                # root orchestrates the one deployment API lifecycle outside this CLI.
                valid = row["kind"] in {"api_started", "api_stopped"}
            else:
                valid = False
            require(valid, "unrelated_new_row_" + table.replace(".", "_"))
            additions.append(fingerprint)
        delta[table] = {"new_rows": len(additions), "new_row_sha256": sorted(additions)}
    require(delta["platform.identity_sessions"]["new_rows"] == len(record["sessions"]),
            "session_count_mismatch")
    require(delta["platform.identity_delegations"]["new_rows"] == 2,
            "delegation_count_mismatch")
    require(delta["platform.mcp_call_events"]["new_rows"] == 2 * len(calls),
            "tool_audit_count_mismatch")
    return {"tables": delta, "old_rows_preserved": True, "model_calls_delta": 0,
            "actual_micro_delta": 0, "retail_rows": after["retail_rows"],
            "controlled_schema_version_transition": version_transition}


class Evidence:
    def __init__(self, folder, record):
        self.folder, self.record = folder, record
        self.sensitive = []

    def save(self):
        raw = canonical(self.record)
        require(not any(secret in raw for secret in self.sensitive if len(secret) >= 8),
                "secret_in_evidence")
        atomic(self.folder / "live.json", self.record)

    def put(self, name, value):
        raw = (json.dumps(value, ensure_ascii=False, indent=2, default=str) + "\n").encode()
        return self.put_bytes(name, raw)

    def put_bytes(self, name, raw):
        require(not any(secret.encode() in raw for secret in self.sensitive if len(secret) >= 8),
                "secret_in_saved_bytes")
        path = self.folder / name
        require(path.resolve().is_relative_to(self.folder), "evidence_path_escape")
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as stream:
            stream.write(raw)
        item = proof(path)
        self.record["files"].append(item)
        self.save()
        return item


def checked_get(client, route, headers=None, status=200):
    require(route.startswith("/") and not route.startswith("//"), "unsafe_http_route")
    response = client.get(route, headers=headers or {})
    require(response.status_code == status, "http_read_status_mismatch")
    return response


def quarantine_probes(client, headers):
    """Invalid bodies cannot admit work if a regression removes the middleware."""
    result = []
    for route in ("/api/v1/tasks", "/api/v1/model/proposals",
                  "/api/v1/tasks/" + QUERY + "/resume"):
        response = client.post(route, headers=headers, json={})
        require(response.status_code == 503
                and response.json().get("error", {}).get("code") == "restore_quarantine",
                "restore_mutation_not_quarantined")
        result.append({"route": route, "status": 503, "code": "restore_quarantine"})
    return result


def logout_sessions(client, tokens, record):
    for username, token in list(tokens.items()):
        headers = {"Authorization": "Bearer " + token}
        response = client.post("/api/v1/auth/logout", headers=headers)
        require(response.status_code == 204, "session_logout_failed")
        checked_get(client, "/api/v1/auth/me", headers, 401)
        record.setdefault("logged_out", []).append(username)
        del tokens[username]


def history(client, evidence, headers, foreign, raw, owner):
    route = "/api/v1/tasks/" + QUERY
    task = checked_get(client, route, headers).json()
    require(task["status"] == "completed" and task["result"]["status"] == "completed",
            "frozen_task_not_completed")
    totals = task["result"]["answer"]["sections"][0]["answer"]["totals"]
    require(str(totals["net_sales"]["value"]) == "25000", "frozen_task_total_mismatch")
    evidence.put("history/task22.json", task)
    evidence.put("history/task22-audit.json", checked_get(client, route + "/audit", headers).json())
    for suffix in ("", "/audit", "/charts", "/reports"):
        denied = checked_get(client, route + suffix, foreign, 404)
        require(QUERY not in denied.text, "foreign_task_id_leak")
    checked_get(client, route, status=401)
    candidates = [row for row in raw["platform.report_artifacts"]
                  if row["status"] == "ready" and all(row[k] == owner[k]
                  for k in ("principal_id", "org_id", "scope_sha256"))]
    require(bool(candidates), "existing_ready_report_required")
    report = sorted(candidates, key=lambda row: (row["created_at"], row["report_id"]))[-1]
    query_id, report_id = report["query_id"], report["report_id"]
    base = "/api/v1/tasks/" + query_id
    charts = checked_get(client, base + "/charts", headers).json()
    evidence.put("history/charts.json", charts)
    dto = checked_get(client, base + "/reports/" + report_id, headers).json()
    evidence.put("history/report.json", dto)
    for item in dto["files"]:
        route = item["download_url"]
        require(route.startswith(base + "/reports/" + report_id + "/files/"),
                "report_route_mismatch")
        response = checked_get(client, route, headers)
        require(sha(response.content) == item["sha256"] and len(response.content) == item["size"],
                "report_download_hash_mismatch")
        require(re.fullmatch(r"[a-z0-9-]+", item["file_id"]), "report_file_id_invalid")
        evidence.put_bytes("downloads/" + item["file_id"], response.content)
        checked_get(client, route, foreign, 404)
    for suffix in ("/charts", "/reports", "/reports/" + report_id):
        checked_get(client, base + suffix, foreign, 404)
    return {"task22": QUERY, "net_sales": "25000", "report_query_id": query_id,
            "report_id": report_id, "downloads": len(dto["files"]),
            "anonymous": 401, "foreign": 404}


def mcp_proofs(record, raw, events):
    all_calls = []
    for call in record["calls"]:
        user = record["users"][call["username"]]
        linked = [row for row in raw["platform.mcp_call_events"]
                  if row["connection_id"] == call["connection_id"] and row["tool"] == "get_catalog"]
        require(len(linked) == 2, "mcp_catalog_bootstrap_missing")
        final = next(row for row in linked if row["phase"] == "finished")
        bootstrap = {k: final[k] for k in ("client_call_id", "connection_id", "server_call_id",
                                         "tool", "category", "code")}
        bootstrap["username"] = call["username"]
        for receipt in (bootstrap, call):
            require(receipt["category"] == "success" and receipt["code"] == "ok",
                    "mcp_receipt_failed")
            for name in ("client_call_id", "connection_id", "server_call_id"):
                UUID(receipt[name])
            rows = [row for row in raw["platform.mcp_call_events"]
                    if row["client_call_id"] == receipt["client_call_id"]]
            require(len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"},
                    "mcp_database_pair_missing")
            require(all(all(row[k] == user[k] for k in ("principal_id", "org_id", "scope_sha256"))
                        for row in rows), "mcp_database_scope_mismatch")
            terminal = next(row for row in rows if row["phase"] == "finished")
            require(terminal["server_call_id"] == receipt["server_call_id"],
                    "mcp_database_server_id_mismatch")
            pair = [event for event in events
                    if event.get("client_call_id") == receipt["client_call_id"]]
            require(len(pair) == 2
                    and {event["event"] for event in pair} == {"started", "finished"},
                    "mcp_server_pair_missing")
            server = next(event for event in pair if event["event"] == "finished")
            require(server["call_id"] == receipt["server_call_id"] and server["code"] == "ok"
                    and server["scope_sha256"] == user["scope_sha256"],
                    "mcp_server_receipt_mismatch")
            all_calls.append(receipt)
    require(len({call["client_call_id"] for call in all_calls}) == 4,
            "mcp_client_uuid_reused")
    require(len({call["server_call_id"] for call in all_calls}) == 4,
            "mcp_server_uuid_reused")
    require(len(events) == 8, "unrelated_mcp_server_events")
    record["all_calls"] = all_calls


def validate_preflight_retry(previous, args, current_sources, base_url):
    require(previous.get("format") == "stage23.live.v1"
            and previous.get("status") == "failed_no_automatic_retry"
            and previous.get("target") == args.target
            and previous.get("project") == ("datapilot" if args.target == "main" else
                "datapilot-restore23-" + args.restore_id)
            and previous.get("base_url") == base_url, "retry_preflight_identity_mismatch")
    require(all(previous.get(key) == [] for key in ("sessions", "calls", "all_calls")),
            "retry_preflight_has_side_effect_receipts")
    prior = previous.get("preflight_retry", {})
    ancestors = prior.get("prior_intents", [prior["previous_intent"]] if prior else [])
    require(previous.get("files") == ancestors, "retry_preflight_has_non_intent_files")
    require(not any(key in previous for key in (
        "users", "pre_http", "login_intent", "tool_intent", "ready",
        "deployment", "history", "mcp_logs_before", "cleanup_error", "logged_out")),
        "retry_preflight_not_inventory_only")
    require(previous.get("phase", "container_inventory") in {
        "container_inventory", "readonly_user_preflight"},
            "retry_preflight_phase_not_zero")
    if "containers" in previous:
        containers = previous["containers"]
        expected = {"postgres", "api"} if args.target == "restore" else {
            "postgres", "redis", "redis-runtime", "api", "worker"}
        require(len(containers) == len(expected)
                and {row["service"] for row in containers} == expected
                and all(row["state"] == "running" and row["health"] == "healthy"
                        for row in containers), "retry_preflight_inventory_not_healthy")
    old_sources = previous.get("sources", {})
    require(bool(old_sources) and old_sources.keys() == current_sources.keys(),
            "retry_preflight_source_set_changed")
    changed = {name: {"before": old_sources[name], "after": current_sources[name]}
               for name in old_sources if old_sources[name] != current_sources[name]}
    require(set(changed) <= {"scripts/verify_stage23.py", "tests/test_deployment_verifier23.py"},
            "retry_preflight_unreviewed_source_change")
    return changed


def archive_preflight_retry(folder, args, current_sources, base_url):
    original = folder / "live.json"
    previous = json.loads(original.read_text("utf-8"))
    changed = validate_preflight_retry(previous, args, current_sources, base_url)
    for item in previous["files"]:
        path = Path(item["path"])
        require(path.resolve().is_relative_to(folder / "attempts") and proof(path) == item,
                "retry_preflight_ancestor_proof_mismatch")
    before = proof(folder / "before.json")
    if previous.get("preflight_retry"):
        require(previous["preflight_retry"]["before_snapshot"] == before,
                "retry_preflight_original_before_changed")
    raw = original.read_bytes()
    archive = folder / "attempts" / ("zero-preflight-" + sha(raw) + ".json")
    archive.parent.mkdir(exist_ok=True)
    if archive.exists():
        require(archive.read_bytes() == raw, "retry_preflight_archive_changed")
    else:
        with archive.open("xb") as stream:
            stream.write(raw)
    return {"reason": "explicit_readonly_preflight_retry", "previous_intent": proof(archive),
            "prior_intents": [*previous["files"], proof(archive)], "before_snapshot": before,
            "source_adoption": changed, "no_http_actions_in_original_attempt": True,
            "prior_database_access": "readonly_user_selection" if previous.get("containers")
            else "none"}


def live(args):
    import httpx2
    from verify_stage20 import capture_log_files, select_users, snapshot
    from verify_stage21 import artifact_snapshot
    from verify_stage22 import read_mcp_events

    base_url = loopback_url(args.base_url, args.target)
    settings, engine, folder, project = runtime(args)
    source_hashes = sources()
    retry = None
    if (folder / "live.json").exists():
        require(args.retry_preflight, "live_exists_no_retry")
        retry = archive_preflight_retry(folder, args, source_hashes, base_url)
    else:
        require(not args.retry_preflight, "retry_preflight_original_intent_required")
    before_path = folder / "before.json"
    require(before_path.is_file(), "before_snapshot_required")
    before = json.loads(before_path.read_text("utf-8"))
    private = args.password_file.resolve(strict=True)
    require(private.is_relative_to((ROOT / "data/secrets/identity").resolve()),
            "private_identity_file_required")
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    value = {"format": "stage23.live.v1", "status": "started", "target": args.target,
             "project": project, "base_url": base_url, "started_at": datetime.now(UTC).isoformat(),
             "files": [], "sessions": [], "calls": [], "all_calls": [],
             "sources": source_hashes, "phase": "container_inventory"}
    if retry:
        value["preflight_retry"] = retry
        value["files"].extend(retry["prior_intents"])
    evidence = Evidence(folder, value)
    evidence.sensitive = list(passwords.values())
    accounts = {sha(x.encode()) for x in (OWNER, OTHER)}
    tokens = {}
    try:
        value["containers"] = inventory(project, settings.data_dir, args.target == "restore")
        value["phase"] = "readonly_user_preflight"
        value["users"] = select_users(engine, passwords, OWNER, OTHER)
        initial, raw = snapshot(engine, accounts)
        # Initial snapshot may include the API lifecycle event since before.json.
        value["pre_http"] = initial
        version_name = "platform.alembic_version"
        if initial["tables"][version_name] != before["database"]["tables"][version_name]:
            migration_path = ROOT / "data/verification/23-main-migration.json"
            require(args.target == "main" and migration_path.is_file(),
                    "reviewed_main_migration_proof_required")
            value["migration"] = json.loads(migration_path.read_text("utf-8"))
            value["migration_source_proof"] = proof(migration_path)
            value["controlled_schema_version_transition"] = controlled_version_transition(
                before["database"]["tables"][version_name], initial["tables"][version_name],
                raw[version_name], value)
        logs_before = capture_log_files(settings, "mcp-tools-*.jsonl")
        value["mcp_logs_before"] = logs_before
        value["phase"] = "http_acceptance"
        evidence.save()
        evidence.put("before.json.copy", before)
        if "migration" in value:
            evidence.put_bytes("migration/main-migration.json", migration_path.read_bytes())
        for relative in value["sources"]:
            evidence.put_bytes("source/" + relative, (ROOT / relative).read_bytes())
        with httpx2.Client(base_url=base_url, timeout=90, trust_env=False,
                           follow_redirects=False) as client:
            value["ready"] = checked_get(client, "/health/ready").json()
            value["deployment"] = checked_get(client, "/health/deployment").json()
            require(value["deployment"]["deployment_mode"] == "compose"
                    and value["deployment"]["restore_quarantine"] == (args.target == "restore"),
                    "deployment_mode_mismatch")
            expected_enabled = args.target == "main"
            require(all(value["deployment"][key] == expected_enabled for key in
                        ("model_enabled", "queue_enabled", "governance_enabled",
                         "query_cache_enabled")), "deployment_capability_mismatch")
            checked_get(client, "/", status=307)
            static = []
            for route in ("/workbench", "/workbench/assets/app.js",
                          "/workbench/assets/styles.css"):
                response = checked_get(client, route)
                static.append({"route": route, "bytes": len(response.content),
                               "sha256": sha(response.content)})
            evidence.put("http-static.json", static)
            require(checked_get(client, "/api/v1/auth/config").json() == {"mode": "database"},
                    "database_auth_required")
            for username in (OWNER, OTHER):
                value["login_intent"] = username
                evidence.save()
                response = client.post("/api/v1/auth/login", json={"username": username,
                    "password": passwords[username], "org_id": value["users"][username]["org_id"]})
                require(response.status_code == 200, "login_failed_no_retry")
                token = response.json()["access_token"]
                tokens[username] = token
                evidence.sensitive.append(token)
                value["sessions"].append(sha(sha(token.encode()).encode()))
                evidence.save()
            headers = {name: {"Authorization": "Bearer " + token} for name, token in tokens.items()}
            if args.target == "restore":
                value["quarantine_probes"] = quarantine_probes(client, headers[OWNER])
            value["history"] = history(client, evidence, headers[OWNER], headers[OTHER],
                                       raw, value["users"][OWNER])
            for username in (OWNER, OTHER):
                value["tool_intent"] = username
                evidence.save()
                response = client.post("/api/v1/tool-calls", headers=headers[username],
                    json={"tool": "query_metrics", "arguments": {"request": REQUEST}})
                require(response.status_code == 200, "readonly_mcp_failed_no_retry")
                call = response.json()
                call["username"] = username
                require(call["category"] == "success" and not call["uncertain"],
                        "readonly_mcp_failed")
                require(all(call["data"]["scope"][k] == value["users"][username][k]
                            for k in ("principal_id", "org_id")), "tool_scope_mismatch")
                value["calls"].append(call)
                evidence.put("mcp/" + username + ".json", call)
            owner_amount = value["calls"][0]["data"]["totals"]["net_sales"]["value"]
            east_amount = value["calls"][1]["data"]["totals"]["net_sales"]["value"]
            require(str(owner_amount) == "25000" and str(east_amount) != str(owner_amount),
                    "mcp_scope_total_mismatch")
            logout_sessions(client, tokens, value)
            evidence.save()
        current, raw = snapshot(engine, accounts)
        value["after_http"] = current
        events, logs_after = read_mcp_events(settings, logs_before)
        mcp_proofs(value, raw, events)
        evidence.put("mcp/server-events.json", events)
        value["mcp_logs_after"] = logs_after
        value["database_delta"] = compare_database(before["database"], current, raw, value)
        require(before["artifacts"] == artifact_snapshot(settings), "existing_artifact_changed")
        value["status"] = "passed"
        value["finished_at"] = datetime.now(UTC).isoformat()
        evidence.save()
        atomic(folder / "live-proof.json", proof(folder / "live.json"))
        print(canonical({"status": "passed", "evidence": str(folder / "live.json"),
                         "model_calls_delta": 0, "actual_micro_delta": 0}))
    except BaseException:
        value["status"] = "failed_no_automatic_retry"
        evidence.save()
        raise
    finally:
        if tokens:
            try:
                with httpx2.Client(base_url=base_url, timeout=15, trust_env=False,
                                   follow_redirects=False) as cleanup:
                    logout_sessions(cleanup, tokens, value)
            except Exception:
                value["cleanup_error"] = "session_logout_incomplete"
            evidence.save()
        engine.dispose()


def resume(args):
    """No Settings, database, HTTP, Docker, model provider or process access."""
    _, folder, project = target(args)
    path = folder / "live.json"
    expected = json.loads((folder / "live-proof.json").read_text("utf-8"))
    require(proof(path) == expected, "saved_live_proof_mismatch")
    value = json.loads(path.read_text("utf-8"))
    require(value["format"] == "stage23.live.v1" and value["status"] == "passed"
            and value["project"] == project, "completed_evidence_required")
    for item in value["files"]:
        stored = Path(item["path"])
        require(stored.resolve().is_relative_to(folder), "saved_proof_path_escape")
        require(proof(stored) == item, "saved_file_proof_mismatch")
    source_proofs = {str(Path(item["path"]).relative_to(folder / "source")).replace("\\", "/"):
                     item["sha256"] for item in value["files"]
                     if Path(item["path"]).is_relative_to(folder / "source")}
    require(source_proofs == value["sources"], "source_provenance_mismatch")
    retry, adopted_sources = value.get("preflight_retry"), value["sources"]
    while retry:
        require(proof(folder / "before.json") == retry["before_snapshot"],
                "retry_preflight_original_before_changed")
        previous = json.loads(Path(retry["previous_intent"]["path"]).read_text("utf-8"))
        require(validate_preflight_retry(previous, args, adopted_sources, value["base_url"])
                == retry["source_adoption"], "saved_retry_source_adoption_mismatch")
        retry, adopted_sources = previous.get("preflight_retry"), previous["sources"]
    require(value["database_delta"]["old_rows_preserved"]
            and value["database_delta"]["model_calls_delta"] == 0
            and value["database_delta"]["actual_micro_delta"] == 0,
            "zero_model_preservation_proof_missing")
    if value.get("migration"):
        saved_migration = folder / "migration/main-migration.json"
        saved_proof = proof(saved_migration)
        source_proof = value["migration_source_proof"]
        require(saved_proof["sha256"] == source_proof["sha256"]
                and saved_proof["bytes"] == source_proof["bytes"]
                and json.loads(saved_migration.read_text("utf-8")) == value["migration"],
                "saved_migration_proof_mismatch")
        initial = json.loads((folder / "before.json.copy").read_text("utf-8"))
        name = "platform.alembic_version"
        transition = controlled_version_transition(
            initial["database"]["tables"][name], value["after_http"]["tables"][name],
            [{"version_num": "0018_deployment_gate"}], value)
        require(transition == value["database_delta"]["controlled_schema_version_transition"],
                "saved_version_transition_mismatch")
    after = folder / "after.json"
    if after.exists():
        final = json.loads(after.read_text("utf-8"))
        require(final["database"] == value["after_http"], "post_live_database_changed")
        before = json.loads((folder / "before.json").read_text("utf-8"))
        require(final["artifacts"] == before["artifacts"], "post_live_artifacts_changed")
    print(canonical({"status": "passed", "mode": "disk_only", "files": len(value["files"]),
                     "evidence": str(path)}))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    for command in ("snapshot", "live", "resume"):
        item = subs.add_parser(command)
        item.add_argument("--target", choices=("main", "restore"), default="main")
        item.add_argument("--restore-id")
        if command == "snapshot":
            item.add_argument("--label", choices=("before", "after"), required=True)
        if command == "live":
            item.add_argument("--base-url", required=True)
            item.add_argument("--retry-preflight", action="store_true",
                              help="Preserve and replace an inventory-only failed intent")
            item.add_argument("--password-file", type=Path,
                              default=ROOT / "data/secrets/identity/temporary-passwords-"
                              "2772e269-8d1b-402d-b27a-3bc188df3084.json")
    args = parser.parse_args(argv)
    try:
        if args.command == "snapshot":
            capture(args)
        elif args.command == "live":
            live(args)
        else:
            resume(args)
        return 0
    except Exception as error:
        # Never print exception text: database and HTTP libraries may include credentials.
        code = str(error) if type(error) is RuntimeError and re.fullmatch(
            r"[a-z0-9_.]+", str(error)) else "verification_failed_" + type(error).__name__
        print(canonical({"status": "failed", "code": code}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
