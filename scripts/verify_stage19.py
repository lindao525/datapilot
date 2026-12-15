"""Lesson 19 acceptance: real database login, no model or new analysis execution.

--live is single use. Every mutation is journaled before dispatch; an incomplete
run must be inspected, never automatically replayed. --resume reads disk only.
Credentials live in RAM or the protected identity password directory, never in
the public acceptance report, process arguments, URLs, screenshots or traces.
"""

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

import httpx2
import sqlalchemy as sa
from verify_stage15 import child_environment

from datapilot.config import Settings
from datapilot.identity.cli import _write_passwords
from datapilot.identity.store import IdentityStore
from datapilot.persistence.local import engine_for, local_url
from datapilot.semantic.catalog import digest
from datapilot.semantic.models import TrustedScope

ROOT = Path(__file__).resolve().parents[1]
QUERY = "68c28f73-043e-4a16-ac47-e724a81297b2"
REPORT = "c93c73b1-13a0-4097-bc58-56bf5020bb9d"
SECRET_VALUES = []


def require(value, code):
    if not value:
        raise RuntimeError(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    pending = path.with_suffix(".pending.json")
    pending.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", "utf-8")
    pending.replace(path)


def file_proof(path):
    return {"path": str(path), "bytes": path.stat().st_size, "sha256": sha(path.read_bytes())}


def audit_snapshot(settings):
    return [
        file_proof(path) for path in sorted((settings.data_dir / "logs").glob("mcp-tools-*.jsonl"))
    ]


def audit_delta(settings, before, mcp_rows):
    """Freeze every old byte, allowing PID reuse to append precisely this run."""
    old = {item["path"]: item for item in before}
    after = audit_snapshot(settings)
    require(set(old) <= {item["path"] for item in after}, "old_mcp_audit_removed")
    added = []
    for item in after:
        raw = Path(item["path"]).read_bytes()
        previous = old.get(item["path"])
        offset = previous["bytes"] if previous else 0
        if previous:
            require(sha(raw[:offset]) == previous["sha256"], "old_mcp_audit_bytes_changed")
        added.extend(json.loads(line) for line in raw[offset:].splitlines() if line)
    require(len(added) == 4, "unexpected_server_audit_event_count")
    for row in mcp_rows:
        matching = [
            item
            for item in added
            if item.get("client_call_id") == row["client_call_id"]
            and item.get("event") == row["phase"]
        ]
        require(len(matching) == 1, "server_client_audit_pair_missing")
        require(
            matching[0]["scope_sha256"] == row["scope_sha256"]
            and matching[0]["principal_id"] == row["principal_id"]
            and matching[0]["tool"] == row["tool"],
            "server_client_audit_identity_mismatch",
        )
        if row["phase"] == "finished":
            require(matching[0]["call_id"] == row["server_call_id"], "server_call_id_mismatch")
    return {"before": before, "after": after, "new_events": added, "old_bytes_preserved": True}


def private_passwords(settings, path):
    approved = (settings.data_dir / "secrets/identity").resolve()
    require(path.is_absolute() and path.resolve().is_relative_to(approved), "private_path_required")
    values = json.loads(path.read_text("utf-8-sig"))["temporary_passwords"]
    require(type(values) is dict and bool(values), "private_password_records_missing")
    SECRET_VALUES.extend(values.values())
    return values


def baseline(engine):
    """Admin is used only for bounded, read-only REPEATABLE READ evidence reads."""
    result = {"tables": {}, "runtime": [], "mcp": []}
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        connection.exec_driver_sql("SET LOCAL statement_timeout='15000ms'")
        tables = connection.execute(
            sa.text("""
            SELECT schemaname,tablename FROM pg_tables
            WHERE schemaname IN ('retail','platform') ORDER BY schemaname,tablename
        """)
        ).all()
        for schema, table in tables:
            if table.startswith("identity_") or table in {"runtime_events", "mcp_call_events"}:
                continue
            require(re.fullmatch(r"[a-z_]+", schema + table), "unapproved_database_identifier")
            rows = (
                connection.execute(
                    sa.text(
                        f'SELECT to_jsonb(t)::text FROM "{schema}"."{table}" t '
                        "ORDER BY to_jsonb(t)::text"
                    )
                )
                .scalars()
                .all()
            )
            result["tables"][f"{schema}.{table}"] = {
                "rows": len(rows),
                "sha256": sha("\n".join(rows).encode()),
            }
        result["model_calls"] = int(
            connection.scalar(sa.text("SELECT count(*) FROM platform.model_calls"))
        )
        result["model_cost_micro_cny"] = int(
            connection.scalar(
                sa.text("SELECT coalesce(sum(actual_micro),0) FROM platform.model_calls")
            )
        )
        result["retail_total_rows"] = sum(
            item["rows"] for name, item in result["tables"].items() if name.startswith("retail.")
        )
        for key, table in (("runtime", "runtime_events"), ("mcp", "mcp_call_events")):
            result[key] = (
                connection.execute(
                    sa.text(
                        f"SELECT to_jsonb(t) FROM platform.{table} t ORDER BY to_jsonb(t)::text"
                    )
                )
                .scalars()
                .all()
            )
    return result


def select_source(engine, passwords, query_id, report_id):
    with engine.connect().execution_options(isolation_level="REPEATABLE READ") as connection:
        connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        row = (
            connection.execute(
                sa.text("""
            SELECT r.query_id,r.report_id,r.principal_id,r.org_id,r.scope_sha256,
                   r.result_sha256,m.scope,u.username
            FROM platform.report_artifacts r
            JOIN platform.identity_memberships m
              ON m.principal_id=r.principal_id AND m.org_id=r.org_id
            JOIN platform.identity_users u ON u.user_id=m.user_id
            WHERE r.query_id=:query AND r.status='ready' AND m.active AND u.active
              AND m.scope_sha256=r.scope_sha256
            ORDER BY (r.report_id=:report) DESC,r.created_at DESC LIMIT 1
        """),
                {"query": UUID(query_id), "report": UUID(report_id)},
            )
            .mappings()
            .one()
        )
        orgs = list(connection.scalars(sa.text("SELECT org_id FROM retail.organizations")))
    require(row["username"] in passwords, "source_owner_password_not_in_supplied_private_file")
    scope = TrustedScope.model_validate(row["scope"])
    require(digest(scope) == row["scope_sha256"], "source_scope_digest_changed")
    require(not scope.mandatory_filters, "source_reference_scope_must_be_unfiltered")
    other = next((org for org in orgs if org != scope.org_id), None)
    require(other, "second_existing_simulated_organization_required")
    return dict(row), scope, other


@contextmanager
def owned_api(settings, folder, record, save):
    control = folder / ("19-api-" + uuid4().hex)
    control.mkdir()
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = child_environment(settings)
    env.update(DATAPILOT_AUTH_MODE="database")
    command = [
        sys.executable,
        str(ROOT / "scripts/interaction_demo_worker.py"),
        "--role",
        "api",
        "--control-dir",
        str(control),
        "--port",
        str(port),
    ]
    log_path = folder / "19-api-process.log"
    record["api"] = {
        "control": str(control),
        "base_url": f"http://127.0.0.1:{port}",
        "log_path": str(log_path),
        "auth_mode": "database",
        "intent": "start",
    }
    save()
    with log_path.open("a", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=env,
            stdout=log,
            stderr=log,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        record["api"]["launcher_pid"] = process.pid
        save()
        try:
            with httpx2.Client(
                base_url=record["api"]["base_url"], timeout=90, trust_env=False
            ) as client:
                until = time.monotonic() + 45
                while time.monotonic() < until:
                    require(process.poll() is None, "owned_api_exited_before_ready")
                    try:
                        if client.get("/health/ready").status_code == 200:
                            break
                    except httpx2.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("owned_api_readiness_timeout")
                identity = json.loads((control / "startup.json").read_text("utf-8"))
                require(
                    identity["pid"] == process.pid or identity["parent_pid"] == process.pid,
                    "owned_api_identity_mismatch",
                )
                record["api"]["identity"] = identity
                save()
                yield client
        finally:
            (control / "stop").write_text("stop\n", "ascii")
            if process.poll() is None:
                process.wait(timeout=60)
            record["api"]["exit_code"] = process.returncode
            record["api"]["stopped"] = True
            save()


def check_delta(before, after):
    require(before["tables"] == after["tables"], "business_or_analysis_fact_changed")
    require(before["model_calls"] == after["model_calls"] == 133, "model_calls_changed")
    require(
        before["model_cost_micro_cny"] == after["model_cost_micro_cny"] == 339699,
        "project_model_cost_changed",
    )
    require(
        before["retail_total_rows"] == after["retail_total_rows"] == 10256,
        "business_row_count_changed",
    )
    extra = {}
    for key in ("runtime", "mcp"):
        old = {json.dumps(row, sort_keys=True) for row in before[key]}
        new = {json.dumps(row, sort_keys=True) for row in after[key]}
        require(old <= new, "append_only_ledger_changed")
        extra[key] = [json.loads(row) for row in sorted(new - old)]
    require(
        Counter(row["kind"] for row in extra["runtime"])
        == Counter({"api_started": 1, "api_stopped": 1}),
        "runtime_lifecycle_not_paired",
    )
    calls = {}
    for row in extra["mcp"]:
        calls.setdefault(row["client_call_id"], []).append(row)
    require(bool(calls), "real_mcp_protocol_evidence_missing")
    require(
        Counter(row["tool"] for row in extra["mcp"] if row["phase"] == "finished")
        == Counter({"get_catalog": 1, "query_metrics": 1}),
        "unexpected_mcp_operations",
    )
    require(len({row["connection_id"] for row in extra["mcp"]}) == 1, "unexpected_mcp_connections")
    for rows in calls.values():
        require(
            {row["phase"] for row in rows} == {"started", "finished"} and len(rows) == 2,
            "mcp_event_pair_missing",
        )
        require(
            next(row for row in rows if row["phase"] == "finished")["category"] == "success",
            "mcp_call_not_successful",
        )
    return extra


def browser(settings, record, save, password_file, owner_file):
    env = child_environment(settings)
    env.update(
        DATAPILOT_AUTH_MODE="database",
        DATAPILOT_IDENTITY_PASSWORD_FILE=str(owner_file),
        DATAPILOT_IDENTITY19_PASSWORD_FILE=str(password_file),
    )
    proof = settings.data_dir / "verification/19-browser-server.json"
    write_json(
        proof,
        {
            "base_url": record["api"]["base_url"],
            "api_identity": record["api"]["identity"],
            "source": record["source"],
            "switcher": record["temporary_users"]["switcher"],
        },
    )
    env["DATAPILOT_IDENTITY19_SERVER_PROOF"] = str(proof)
    output = settings.data_dir / "verification/19-browser.json"
    binary = os.environ.get(
        "DATAPILOT_NODE_BINARY",
        "C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe",
    )
    record["browser_intent"] = {
        "operation": "login_owner_logout_login_new_user_switch_logout",
        "before_dispatch": True,
    }
    save()
    completed = subprocess.run(
        [
            binary,
            str(ROOT / "scripts/verify_identity19.mjs"),
            "--base-url",
            record["api"]["base_url"],
            "--output",
            str(output),
        ],
        cwd=ROOT,
        env=env,
        capture_output=True,
        timeout=210,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    require(completed.returncode == 0, "browser_failed_see_safe_browser_json")
    value = json.loads(output.read_text("utf-8"))
    require(value["status"] == "passed", "browser_evidence_not_passed")
    record["browser"] = file_proof(output)
    record["files"].extend(value["files"])
    save()


def live(settings, args, path):
    require(not path.exists(), "live_already_recorded_use_resume_no_automatic_replay")
    record = {
        "lesson": 19,
        "status": "running",
        "stage": "baseline",
        "files": [],
        "started_at": datetime.now(UTC).isoformat(),
        "operations": [],
        "policy": {
            "new_analysis_tasks": 0,
            "model_calls_allowed": 0,
            "original_grants_modified": False,
            "credentials_in_evidence": False,
        },
    }

    def save():
        write_json(path, record)

    save()
    admin = engine_for(local_url(settings, "admin"))
    app = engine_for(local_url(settings, "app"))
    store = IdentityStore(app)
    try:
        passwords = private_passwords(settings, args.password_file)
        before = baseline(admin)
        record["before"] = before
        record["audit_before"] = audit_snapshot(settings)
        require(
            before["model_calls"] == 133 and before["model_cost_micro_cny"] == 339699,
            "unexpected_cost_baseline",
        )
        require(before["retail_total_rows"] == 10256, "unexpected_business_baseline")
        source, scope, other_org = select_source(admin, passwords, args.query_id, args.report_id)
        record["source"] = {
            key: str(source[key])
            for key in (
                "query_id",
                "report_id",
                "principal_id",
                "org_id",
                "scope_sha256",
                "result_sha256",
                "username",
            )
        }
        suffix = uuid4().hex[:12]
        import secrets

        temporary = {
            kind: f"accept19-{kind}-{suffix}" for kind in ("switcher", "viewer", "disabled")
        }
        generated = {name: secrets.token_urlsafe(30) for name in temporary.values()}
        SECRET_VALUES.extend(generated.values())
        record["temporary_users"] = temporary
        record["temporary_identity_intent"] = {
            "new_users": 3,
            "new_memberships": 4,
            "existing_simulated_orgs_only": True,
            "mutations_limited_to_new_identity_rows": True,
        }
        save()
        password_file = _write_passwords(settings.data_dir, generated)
        record["temporary_password_file"] = str(password_file)
        save()
        for kind, name in temporary.items():
            store.create_user(name, generated[name])
            grant = scope.model_copy(update={"principal_id": name, "label": f"第19课验收 {kind}"})
            store.grant(name, grant, "viewer" if kind == "viewer" else "analyst")
            if kind == "switcher":
                store.create_organization(other_org, other_org)
                store.grant(name, grant.model_copy(update={"org_id": other_org}), "analyst")
        record["stage"] = "http_acceptance"
        save()
        with owned_api(settings, path.parent, record, save) as client:

            def call(label, method, endpoint, token=None, body=None, expected=200, headers=None):
                require(
                    endpoint.startswith("/api/v1/")
                    and not any(value in endpoint for value in ("..", "?", "#", ":", "\\")),
                    "literal_same_origin_api_path_required",
                )
                entry = {
                    "label": label,
                    "method": method,
                    "path": endpoint,
                    "intent_saved_before_send": True,
                }
                record["operations"].append(entry)
                save()
                auth = {"Authorization": f"Bearer {token}"} if token else {}
                response = client.request(
                    method, endpoint, headers={**auth, **(headers or {})}, json=body
                )
                entry["http_status"] = response.status_code
                save()
                require(
                    response.status_code
                    in ((expected,) if isinstance(expected, int) else expected),
                    "unexpected_http_status_" + label,
                )
                return response

            def login(label, name, password, org):
                response = call(
                    label,
                    "POST",
                    "/api/v1/auth/login",
                    body={"username": name, "password": password, "org_id": org},
                )
                value = response.json()
                token = value["access_token"]
                SECRET_VALUES.append(token)
                require(
                    value["token_type"] == "Bearer" and len(token) >= 32,
                    "opaque_session_credential_missing",
                )
                return token, value["identity"]

            require(
                call("database_mode", "GET", "/api/v1/auth/config").json() == {"mode": "database"},
                "formal_database_authentication_not_enabled",
            )
            old, identity = login(
                "source_owner_login",
                source["username"],
                passwords[source["username"]],
                scope.org_id,
            )
            require(
                digest(TrustedScope.model_validate(identity["scope"])) == digest(scope),
                "bootstrap_changed_original_scope",
            )
            qid, rid = str(source["query_id"]), str(source["report_id"])
            task = call("old_task", "GET", f"/api/v1/tasks/{qid}", old).json()
            require(
                task["status"] == "completed" and task["result_sha256"] == source["result_sha256"],
                "old_task_result_changed",
            )
            charts = call("old_charts", "GET", f"/api/v1/tasks/{qid}/charts", old).json()
            require(charts["result_sha256"] == task["result_sha256"], "old_chart_source_changed")
            report = call("old_report", "GET", f"/api/v1/tasks/{qid}/reports/{rid}", old).json()
            require(
                report["status"] == "ready" and report["result_sha256"] == task["result_sha256"],
                "old_report_source_changed",
            )
            for item in report["files"]:
                require(
                    re.fullmatch(
                        r"html|csv|evidence|charts|manifest|svg-[0-9a-f]{64}", item["file_id"]
                    ),
                    "unapproved_report_file_id",
                )
                require(
                    item["download_url"]
                    == f"/api/v1/tasks/{qid}/reports/{rid}/files/{item['file_id']}",
                    "download_path_binding_changed",
                )
                raw = call("old_download_" + item["kind"], "GET", item["download_url"], old).content
                require(
                    len(raw) == item["size"] and sha(raw) == item["sha256"],
                    "download_digest_changed",
                )
                target = path.parent / ("19-download-" + item["file_id"] + ".bin")
                target.write_bytes(raw)
                record["files"].append(file_proof(target))
            require(
                call(
                    "forged_org_header",
                    "GET",
                    "/api/v1/auth/me",
                    old,
                    headers={"X-Org-Id": other_org, "X-Principal-Id": temporary["switcher"]},
                ).json()["scope"]
                == identity["scope"],
                "untrusted_identity_header_accepted",
            )
            call("unauthenticated_task", "GET", f"/api/v1/tasks/{qid}", expected=401)
            token, _ = login(
                "new_user_login",
                temporary["switcher"],
                generated[temporary["switcher"]],
                scope.org_id,
            )
            forbidden = [
                f"/api/v1/tasks/{qid}",
                f"/api/v1/tasks/{qid}/charts",
                f"/api/v1/tasks/{qid}/reports",
                f"/api/v1/tasks/{qid}/reports/{rid}",
                report["files"][0]["download_url"],
                f"/api/v1/analysis-jobs/{qid}",
                f"/api/v1/queries/{qid}",
            ]
            for index, endpoint in enumerate(forbidden):
                call(f"cross_user_{index}", "GET", endpoint, token, expected=(403, 404))
            switched = call(
                "organization_switch",
                "POST",
                "/api/v1/auth/organization",
                token,
                body={"org_id": other_org},
            ).json()
            new = switched["access_token"]
            SECRET_VALUES.append(new)
            require(
                new != token and switched["identity"]["org"]["org_id"] == other_org,
                "organization_session_not_rotated",
            )
            require(
                switched["identity"]["scope"]["principal_id"] == temporary["switcher"],
                "switched_identity_principal_changed",
            )
            call("old_session_invalid_after_switch", "GET", "/api/v1/auth/me", token, expected=401)
            for index, endpoint in enumerate(forbidden):
                call(f"cross_org_{index}", "GET", endpoint, new, expected=(403, 404))
            call("logout", "POST", "/api/v1/auth/logout", new, expected=204)
            call("logged_out_session_denied", "GET", "/api/v1/auth/me", new, expected=401)
            relogin, _ = login(
                "fresh_login_after_logout",
                temporary["switcher"],
                generated[temporary["switcher"]],
                scope.org_id,
            )
            require(relogin != token and relogin != new, "relogin_reused_session")
            call("fresh_login_logout", "POST", "/api/v1/auth/logout", relogin, expected=204)
            viewer, viewer_identity = login(
                "viewer_login", temporary["viewer"], generated[temporary["viewer"]], scope.org_id
            )
            require(viewer_identity["role"] == "viewer", "viewer_role_missing")
            call(
                "viewer_rejected_before_task_creation",
                "POST",
                "/api/v1/tasks",
                viewer,
                body={"question": "2026年9月净销售额", "reference_date": "2026-10-23"},
                headers={"Idempotency-Key": str(uuid4())},
                expected=403,
            )
            record["operations"].append(
                {
                    "label": "revoke_only_temporary_viewer_membership",
                    "intent_saved_before_send": True,
                }
            )
            save()
            store.remove_membership(temporary["viewer"], scope.org_id)
            call(
                "revoked_membership_session_denied", "GET", "/api/v1/auth/me", viewer, expected=401
            )
            disabled, _ = login(
                "account_to_disable_login",
                temporary["disabled"],
                generated[temporary["disabled"]],
                scope.org_id,
            )
            record["operations"].append(
                {"label": "disable_only_temporary_user", "intent_saved_before_send": True}
            )
            save()
            store.disable_user(temporary["disabled"])
            call(
                "disabled_account_session_denied", "GET", "/api/v1/auth/me", disabled, expected=401
            )
            # One real stdio MCP exchange: initialization binds catalog identity,
            # then query_metrics executes deterministic SQL, with no model call.
            call("tools_registry", "GET", "/api/v1/tools", old)
            request = {
                "catalog_version": "retail-metrics-1.0.0",
                "metrics": ["net_sales"],
                "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
                "group_by": [],
                "filters": [],
            }
            mcp = call(
                "real_delegated_mcp_query",
                "POST",
                "/api/v1/tool-calls",
                old,
                body={"tool": "query_metrics", "arguments": {"request": request}},
            ).json()
            require(mcp["category"] == "success" and mcp["dispatched"], "delegated_mcp_failed")
            require(
                mcp["data"]["scope"]["principal_id"] == scope.principal_id
                and mcp["data"]["scope"]["org_id"] == scope.org_id,
                "delegated_scope_changed",
            )
            require(
                mcp["data"]["totals"]["net_sales"]["value"] == 25000,
                "simulated_september_net_sales_mismatch",
            )
            record["mcp"] = {
                "client_call_id": mcp["client_call_id"],
                "tool": mcp["tool"],
                "net_sales_cents": 25000,
                "scope_sha256": digest(scope),
            }
            call("owner_logout", "POST", "/api/v1/auth/logout", old, expected=204)
            browser(settings, record, save, password_file, args.password_file)
        record["stage"] = "final_immutable_baseline"
        after = baseline(admin)
        record["after"] = after
        record["allowed_append_only_delta"] = check_delta(before, after)
        delta = record["allowed_append_only_delta"]["mcp"]
        require(
            all(
                row["principal_id"] == scope.principal_id
                and row["org_id"] == scope.org_id
                and row["scope_sha256"] == digest(scope)
                for row in delta
            ),
            "unexpected_mcp_scope",
        )
        require(
            any(
                row["client_call_id"] == record["mcp"]["client_call_id"]
                and row["tool"] == "query_metrics"
                for row in delta
            ),
            "mcp_reply_not_bound_to_new_audit",
        )
        record["audit"] = audit_delta(
            settings, record["audit_before"], record["allowed_append_only_delta"]["mcp"]
        )
        # Read credential-bearing artifacts in RAM and check protected values
        # were not copied to public evidence or application/process logs.
        scan = [item["path"] for item in record["files"]]
        scan.extend(str(file) for file in (settings.data_dir / "logs").glob("*.log"))
        scan.extend(str(file) for file in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"))
        scan.append(record["api"]["log_path"])
        record["stage"] = "secret_leak_scan"
        save()
        scan.append(str(path))
        for name in scan:
            raw = Path(name).read_bytes()
            require(
                not any(value.encode() in raw for value in SECRET_VALUES), "secret_leak_detected"
            )
        record["secret_scan"] = {"files_checked": len(scan), "credential_matches": 0}
        record["status"] = "passed"
        record["stage"] = "completed"
        record["finished_at"] = datetime.now(UTC).isoformat()
        save()
    except Exception as error:
        record["status"] = "failed"
        record["safe_error_type"] = type(error).__name__
        if isinstance(error, RuntimeError) and re.fullmatch(r"[a-z0-9_]+", str(error)):
            record["safe_error_code"] = str(error)
        save()
        raise RuntimeError("lesson19_failed_see_saved_safe_evidence_no_automatic_replay") from None
    finally:
        admin.dispose()
        app.dispose()


def resume(settings, path):
    """Pure disk inspection, deliberately before any engines or HTTP clients exist."""
    record = json.loads(path.read_text("utf-8"))
    require(record["lesson"] == 19 and record["status"] == "passed", "saved_acceptance_not_passed")
    require(record["api"]["stopped"] and record["api"]["exit_code"] == 0, "api_not_stopped")
    check_delta(record["before"], record["after"])
    files = [*record["files"], record["browser"]]
    for item in files:
        target = Path(item["path"])
        require(
            target.resolve().is_relative_to(settings.data_dir / "verification"),
            "saved_file_outside_verification",
        )
        require(file_proof(target) == item, "saved_file_digest_changed")
    for item in record["audit"]["after"]:
        target = Path(item["path"])
        require(
            target.resolve().is_relative_to(settings.data_dir / "logs"), "saved_audit_outside_logs"
        )
        require(file_proof(target) == item, "saved_mcp_audit_digest_changed")
    return {
        "status": "passed",
        "mode": "resume_disk_only",
        "verified_files": len(files),
        "model_calls_added": 0,
        "cost_micro_cny_added": 0,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--resume", action="store_true")
    parser.add_argument("--password-file", type=Path)
    parser.add_argument("--query-id", default=QUERY)
    parser.add_argument("--report-id", default=REPORT)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    settings = Settings()
    path = args.output or settings.data_dir / "verification/19-identity.json"
    require(
        path.is_absolute() and path.resolve().is_relative_to(settings.data_dir / "verification"),
        "output_outside_verification",
    )
    if args.resume:
        print(json.dumps(resume(settings, path), ensure_ascii=False))
        return
    require(args.password_file is not None, "bootstrap_private_password_file_required")
    require(
        settings.auth_mode == "database" and settings.database_enabled,
        "formal_database_auth_mode_required",
    )
    live(settings, args, path)
    print(
        json.dumps(
            {
                "status": "passed",
                "evidence": str(path),
                "model_calls_added": 0,
                "cost_micro_cny_added": 0,
                "business_rows": 10256,
            },
            ensure_ascii=False,
        )
    )


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_type": type(error).__name__,
                    "message": "Inspect saved lesson19 evidence; no automatic replay.",
                }
            )
        )
        raise SystemExit(1) from None
