"""Explicit recovery side effects; synthetic files/rows only, never DB or HTTP."""

import importlib.util
import sys
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location(
    "sideeffects_runner24", ROOT / "scripts/verify_stage24.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


def snapshot(rows):
    return {
        "tables": {
            table: {
                "rows": len(items),
                "row_sha256": sorted(runner.sha(runner.canonical(row).encode()) for row in items),
            }
            for table, items in rows.items()
        },
        "model_calls": 0,
        "actual_micro": 0,
    }


@pytest.fixture
def sideeffects(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "ROOT", tmp_path)
    root = tmp_path / "data"
    users = {
        "unit": {"user_id": "unit-user", "org_id": "unit-org"},
        "other": {"user_id": "other-user", "org_id": "other-org"},
    }
    old = {
        "platform.identity_sessions": [{"token_sha256": "old", "old": True}],
        "platform.runtime_events": [{"id": "old-event", "kind": "api_started"}],
        "platform.query_runs": [{"query_id": "old-query", "value": "immutable"}],
    }
    before = snapshot(old)
    original_value = {"sessions": [], "users": users, "before": before}
    original_folder = root / "original"
    runner.write(original_folder / "run.json", original_value)
    original = SimpleNamespace(folder=original_folder, value=original_value)
    monkeypatch.setattr(runner.Journal, "read", lambda _path: original)
    sources, docs = {}, {}

    def save(name, value, *, suffix=".json"):
        path = root / (name + suffix)
        if suffix == ".json":
            runner.write(path, value)
            docs[name] = value
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value, encoding="utf-8")
        sources[name] = runner.proof(path)
        return sources[name]

    for name in ("auth_stdout", "failed_closure_stdout", "deploy_stdout", "runtime_stdout"):
        save(name, "synthetic operation output", suffix=".log")
    helper = root / "tmp/auth-proof.py"
    helper.parent.mkdir(parents=True)
    helper.write_text("# synthetic normal authentication helper\n", encoding="utf-8")
    sources["auth_helper"] = runner.proof(helper)

    def operation(name, stdout, command, start, finish, status="passed", exit_code=0):
        return save(
            name,
            {
                "cwd": str(tmp_path),
                "command": command,
                "started_at": start,
                "finished_at": finish,
                "status": status,
                "exit_code": exit_code,
                "log_path": sources[stdout]["path"],
                "log_sha256": sources[stdout]["sha256"],
            },
        )

    operation(
        "auth_operation",
        "auth_stdout",
        [".venv/Scripts/python.exe", "data/tmp/auth-proof.py"],
        "2026-11-10T11:32:20+00:00",
        "2026-11-10T11:32:30+00:00",
    )
    image = "sha256:" + "e" * 64
    save(
        "auth_result",
        {
            "status": "passed",
            "provider_calls": 0,
            "tool_calls": 0,
            "task_posts": 0,
            "report_posts": 0,
            "login_status": 200,
            "me_status": 200,
            "logout_status": 204,
            "revoked_me_status": 401,
            "private_values_printed": False,
            "image_id": image,
        },
    )
    session_rows = []
    for index, user in enumerate((users["unit"], users["unit"], users["other"])):
        session_rows.append(
            {
                **user,
                "token_sha256": f"synthetic-token-hash-{index}",
                "user_epoch": 1,
                "expires_at": "2026-11-10T12:32:25+00:00",
                "created_at": (
                    "2026-11-10T11:32:25+00:00" if index == 0 else "2026-11-10T11:32:45+00:00"
                ),
                "revoked_at": (
                    "2026-11-10T11:32:26+00:00" if index == 0 else "2026-11-10T11:33:00+00:00"
                ),
            }
        )
    public_sessions = [
        {
            **{k: v for k, v in row.items() if k != "token_sha256"},
            "double_sha256": runner.sha(row["token_sha256"].encode()),
            "row_sha256": runner.sha(runner.canonical(row).encode()),
        }
        for row in session_rows
    ]
    auth_proof = sources["auth_operation"]
    save(
        "auth_observation",
        {
            "scope": "read_only_current_observation_not_original_token_receipt",
            "auth_operation": {
                **auth_proof,
                **{k: docs["auth_operation"][k] for k in ("started_at", "finished_at")},
            },
            "new_sessions": public_sessions,
        },
    )
    original_proof = runner.proof(original_folder / "run.json")
    failed = {
        "status": "partial_finalization_failed",
        "original_run": original_proof,
        "before": before,
        "logout_errors": [],
        "sessions": [row["double_sha256"] for row in public_sessions[1:]],
        "operations": [
            {"route": route, "response": response}
            for route, response in (("/api/v1/auth/login", 200),) * 2
            + (("/api/v1/auth/logout", 204),) * 2
        ],
    }
    save("failed_closure", failed)
    operation(
        "failed_closure_operation",
        "failed_closure_stdout",
        [
            ".venv/Scripts/python.exe",
            "scripts/verify_stage24.py",
            "--partial-finalize",
            "--run",
            "data/original",
            "--output",
            "data",
        ],
        "2026-11-10T11:32:40+00:00",
        "2026-11-10T11:33:05+00:00",
        "failed",
        1,
    )
    operation(
        "deploy_operation",
        "deploy_stdout",
        [
            "docker",
            "compose",
            "--profile",
            "app",
            "up",
            "-d",
            "--no-build",
            "--wait",
        ],
        "2026-11-10T11:30:23+00:00",
        "2026-11-10T11:31:03+00:00",
        "failed",
        1,
    )
    operation(
        "runtime_operation",
        "runtime_stdout",
        [
            ".venv/Scripts/python.exe",
            "data/tmp/24-resume1110-runtime-proof.py",
            "unit-head",
        ],
        "2026-11-10T11:32:10+00:00",
        "2026-11-10T11:32:15+00:00",
    )
    api = {
        "id": "unit-container",
        "image": image,
        "status": "running",
        "health": "healthy",
        "started_at": "2026-11-10T11:31:03+00:00",
    }
    save("image_proof", {"status": "passed", "image_id": image})
    save(
        "readiness_proof",
        {"status": "passed", "image_id": image, "containers": [{"service": "api", **api}]},
    )
    event = {
        "id": "unit-startup",
        "kind": "api_started",
        "details": {"version": "0.1.0"},
        "created_at": "2026-11-10T11:31:31+00:00",
    }
    public_event = {"row": event, "row_sha256": runner.sha(runner.canonical(event).encode())}
    save(
        "lifecycle_observation",
        {
            "scope": "current_read_only_observation_not_original_startup_process_receipt",
            "original_run": original_proof,
            "api_container": api,
            **{
                k: sources[k]
                for k in ("deploy_operation", "deploy_stdout", "image_proof", "readiness_proof")
            },
            "added_runtime_events": [public_event],
        },
    )
    artifact = {
        "classification": "inferred_attribution_not_original_receipt",
        "original_run": original_proof,
        "sources": sources,
        "session_row_sha256": [row["row_sha256"] for row in public_sessions],
        "runtime_row_sha256": [public_event["row_sha256"]],
    }
    path = root / "sideeffects.json"
    runner.write(path, artifact)
    raw = deepcopy(old)
    raw["platform.identity_sessions"].extend(session_rows)
    raw["platform.runtime_events"].append(deepcopy(event))

    def refresh(name, edit):
        value = deepcopy(docs[name])
        edit(value)
        runner.write(Path(sources[name]["path"]), value)
        sources[name] = runner.proof(sources[name]["path"])
        runner.write(path, artifact)

    return SimpleNamespace(
        path=path,
        original=original,
        raw=raw,
        before=before,
        artifact=artifact,
        refresh=refresh,
        docs=docs,
    )


def delta(sideeffects, tmp_path):
    selected = runner.load_closure_sideeffects(sideeffects.path, sideeffects.original)
    journal = runner.Journal(
        tmp_path,
        {
            "cases": [],
            "users": sideeffects.original.value["users"],
            "sessions": [],
            "processes": [],
            "closure_sideeffects": selected,
        },
    )
    return runner.closure_database_delta(
        sideeffects.before, snapshot(sideeffects.raw), sideeffects.raw, journal
    )


def test_exact_three_sessions_one_startup_keep_complete_delta_and_original_snapshots(
    sideeffects, tmp_path
):
    old = deepcopy(sideeffects.before)
    raw = deepcopy(sideeffects.raw)
    result = delta(sideeffects, tmp_path)
    assert result["tables"]["platform.identity_sessions"]["new_rows"] == 3
    assert result["tables"]["platform.runtime_events"]["new_rows"] == 1
    assert result["new_calls"] == result["actual_micro"] == 0
    assert (
        result["sideeffect_attribution"]["classification"]
        == "inferred_attribution_not_original_receipt"
    )
    assert sideeffects.before == old and sideeffects.raw == raw


@pytest.mark.parametrize(
    "kind",
    [
        "unknown_session",
        "unknown_startup",
        "invented_stop",
        "unrelated_business_row",
        "old_row_changed",
    ],
)
def test_exact_sideeffects_do_not_hide_other_new_rows_or_original_row_changes(
    sideeffects, tmp_path, kind
):
    if kind == "unknown_session":
        sideeffects.raw["platform.identity_sessions"].append(
            {
                "user_id": "unit-user",
                "org_id": "unit-org",
                "token_sha256": "other-token",
                "revoked_at": "2026-11-10T11:33:00+00:00",
            }
        )
    elif kind in {"unknown_startup", "invented_stop"}:
        sideeffects.raw["platform.runtime_events"].append(
            {
                "id": "unattributed",
                "kind": "api_started" if kind == "unknown_startup" else "api_stopped",
            }
        )
    elif kind == "unrelated_business_row":
        sideeffects.raw["platform.query_runs"].append({"query_id": "unowned"})
    else:
        sideeffects.raw["platform.query_runs"][0]["value"] = "changed-old-data"
    with pytest.raises(
        RuntimeError, match="unrelated_new_row|api_lifecycle_count_mismatch|old_row_changed"
    ):
        delta(sideeffects, tmp_path)


@pytest.mark.parametrize("change", ["row_changed", "not_revoked", "wrong_owner"])
def test_current_sideeffect_full_row_sha_and_revocation_cannot_change(
    sideeffects, tmp_path, change
):
    row = sideeffects.raw["platform.identity_sessions"][-1]
    row[
        "revoked_at"
        if change == "not_revoked"
        else "user_id"
        if change == "wrong_owner"
        else "created_at"
    ] = None if change == "not_revoked" else "changed"
    with pytest.raises(RuntimeError, match="closure_sideeffects_current_rows_changed"):
        delta(sideeffects, tmp_path)


def test_source_file_proof_changes_fail_closed(sideeffects):
    path = Path(sideeffects.artifact["sources"]["auth_helper"]["path"])
    path.write_text("changed helper", encoding="utf-8")
    with pytest.raises(RuntimeError, match="closure_sideeffects_source_changed"):
        runner.load_closure_sideeffects(sideeffects.path, sideeffects.original)


@pytest.mark.parametrize(
    "name,edit,code",
    [
        ("auth_result", lambda x: x.update(task_posts=1), "auth_source_mismatch"),
        (
            "auth_observation",
            lambda x: x["new_sessions"][0].update(user_id="foreign"),
            "session_owner_mismatch",
        ),
        (
            "auth_observation",
            lambda x: x["new_sessions"][0].update(revoked_at=None),
            "session_owner_mismatch",
        ),
        ("failed_closure", lambda x: x.update(sessions=[]), "failed_session_count_mismatch"),
        ("auth_operation", lambda x: x.update(command=["arbitrary"]), "auth_source_mismatch"),
    ],
)
def test_rehashed_external_claims_still_require_exact_owner_receipts_and_zero_business_posts(
    sideeffects, name, edit, code
):
    sideeffects.refresh(name, edit)
    with pytest.raises(RuntimeError, match=code + "|auth_source_mismatch"):
        runner.load_closure_sideeffects(sideeffects.path, sideeffects.original)


def test_startup_cannot_be_relabelled_stop_even_with_rehashed_observation(sideeffects):
    sideeffects.refresh(
        "lifecycle_observation",
        lambda x: x["added_runtime_events"][0]["row"].update(kind="api_stopped"),
    )
    with pytest.raises(RuntimeError, match="startup_binding_mismatch"):
        runner.load_closure_sideeffects(sideeffects.path, sideeffects.original)


@pytest.mark.parametrize(
    "field,changed",
    [
        ("created_at", "2026-11-10T11:32:24+00:00"),
        ("revoked_at", "2026-11-10T11:32:27+00:00"),
        ("expires_at", "2026-11-10T12:00:00+00:00"),
        ("user_epoch", 2),
    ],
)
def test_session_observed_window_and_epoch_must_belong_to_exact_current_row(
    sideeffects, tmp_path, field, changed
):
    row = sideeffects.raw["platform.identity_sessions"][1]
    row[field] = changed
    fingerprint = runner.sha(runner.canonical(row).encode())
    sideeffects.artifact["session_row_sha256"][0] = fingerprint
    sideeffects.refresh(
        "auth_observation", lambda x: x["new_sessions"][0].update(row_sha256=fingerprint)
    )
    with pytest.raises(RuntimeError, match="closure_sideeffects_current_session_mismatch"):
        delta(sideeffects, tmp_path)


@pytest.mark.parametrize(
    "field,changed",
    [
        ("created_at", "2026-11-10T11:31:32+00:00"),
        ("details", {"version": "wrong"}),
    ],
)
def test_runtime_observation_fields_must_belong_to_exact_current_event(
    sideeffects, tmp_path, field, changed
):
    row = sideeffects.raw["platform.runtime_events"][-1]
    row[field] = changed
    fingerprint = runner.sha(runner.canonical(row).encode())
    sideeffects.artifact["runtime_row_sha256"][0] = fingerprint
    sideeffects.refresh(
        "lifecycle_observation",
        lambda x: x["added_runtime_events"][0].update(row_sha256=fingerprint),
    )
    with pytest.raises(RuntimeError, match="closure_sideeffects_current_event_mismatch"):
        delta(sideeffects, tmp_path)
