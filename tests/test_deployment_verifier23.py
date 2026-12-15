"""Offline deployment evidence guards; no Docker, network, database or model."""

import builtins
import copy
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("verify_stage23", ROOT / "scripts/verify_stage23.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


def test_loopback_only_and_separate_restore_port():
    assert VERIFY.loopback_url("http://127.0.0.1:8000/", "main") == "http://127.0.0.1:8000"
    assert VERIFY.loopback_url("http://127.0.0.1:8001", "restore").endswith(":8001")
    for value in ("http://localhost:8000", "http://127.0.0.1:8001", "https://127.0.0.1:8000",
                  "http://u:p@127.0.0.1:8000", "http://127.0.0.1:8000/a",
                  "http://127.0.0.1:8000?secret=x"):
        with pytest.raises(RuntimeError, match="fixed_loopback"):
            VERIFY.loopback_url(value, "main")


def test_restore_id_is_fixed_and_accepts_backup_cli_prefix(tmp_path, monkeypatch):
    monkeypatch.setattr(VERIFY, "ROOT", tmp_path)
    args = SimpleNamespace(target="restore", restore_id="23-" + "a" * 32)
    data, folder, project = VERIFY.target(args)
    assert data == tmp_path / "data/restores" / ("23-" + "a" * 32)
    assert folder.parent == tmp_path / "data/verification"
    assert project == "datapilot-restore23-" + "a" * 32
    args.restore_id = "../main"
    with pytest.raises(RuntimeError, match="restore_id_invalid"):
        VERIFY.target(args)


@pytest.mark.parametrize("path,expected", [
    ("D:\\Project\\data", True), ("/run/desktop/mnt/host/d/Project/data", True),
    ("/host_mnt/d/Project/data", True), ("C:\\data", False),
    ("/var/lib/docker/volumes/v/_data", False), ("/tmp/d/data", False),
])
def test_actual_mount_source_must_prove_d_drive(path, expected):
    assert VERIFY.d_drive_source(path) is expected


def fixture_database():
    tables = {
        "retail.orders": [{"id": 1, "amount": 25000}],
        "platform.model_calls": [{"call_id": "old", "actual_micro": 5}],
        "platform.identity_sessions": [], "platform.identity_delegations": [],
        "platform.mcp_call_events": [], "platform.runtime_events": [],
        "platform.analysis_jobs": [{"query_id": "old", "status": "completed"}],
    }
    raw = copy.deepcopy(tables)
    state = {"tables": {}, "retail_rows": 10256, "model_calls": 1, "actual_micro": 5}
    for name, rows in tables.items():
        state["tables"][name] = {"row_sha256": [
            VERIFY.sha(VERIFY.canonical(row).encode()) for row in rows]}
    owner = {"user_id": "u", "principal_id": "p", "org_id": "o", "scope_sha256": "s"}
    record = {"users": {"local-reference": owner}, "all_calls": [], "sessions": []}
    return state, raw, record


def test_database_guard_rejects_old_changes_even_when_counts_match():
    before, raw, record = fixture_database()
    after = copy.deepcopy(before)
    raw["retail.orders"][0]["amount"] = 0
    after["tables"]["retail.orders"]["row_sha256"] = [
        VERIFY.sha(VERIFY.canonical(raw["retail.orders"][0]).encode())]
    with pytest.raises(RuntimeError, match="old_row_changed_retail_orders"):
        VERIFY.compare_database(before, after, raw, record)


def test_database_guard_rejects_even_one_model_charge():
    before, raw, record = fixture_database()
    after = copy.deepcopy(before)
    after["actual_micro"] += 1
    with pytest.raises(RuntimeError, match="model_ledger_changed"):
        VERIFY.compare_database(before, after, raw, record)


def test_database_guard_rejects_unrelated_task_insertion():
    before, raw, record = fixture_database()
    after = copy.deepcopy(before)
    raw["platform.analysis_jobs"].append({"query_id": "new", "status": "ready"})
    after["tables"]["platform.analysis_jobs"]["row_sha256"].append(
        VERIFY.sha(VERIFY.canonical(raw["platform.analysis_jobs"][-1]).encode()))
    with pytest.raises(RuntimeError, match="unrelated_new_row_platform_analysis_jobs"):
        VERIFY.compare_database(before, after, raw, record)


def test_evidence_refuses_secret_and_overwrite(tmp_path):
    evidence = VERIFY.Evidence(tmp_path, {"files": []})
    evidence.sensitive = ["private-token-value"]
    with pytest.raises(RuntimeError, match="secret_in_saved_bytes"):
        evidence.put("x.json", {"token": "private-token-value"})
    evidence.put("x.json", {"safe": True})
    with pytest.raises(FileExistsError):
        evidence.put("x.json", {"safe": False})


def test_disk_resume_requires_no_runtime_imports_and_detects_tampering(tmp_path, monkeypatch):
    monkeypatch.setattr(VERIFY, "ROOT", tmp_path)
    folder = tmp_path / "data/verification/23-main"
    folder.mkdir(parents=True)
    source = folder / "source/scripts/verify_stage23.py"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"saved source bytes")
    value = {"format": "stage23.live.v1", "status": "passed", "project": "datapilot",
             "files": [VERIFY.proof(source)],
             "sources": {"scripts/verify_stage23.py": VERIFY.sha(source.read_bytes())},
             "database_delta": {"old_rows_preserved": True, "model_calls_delta": 0,
                                "actual_micro_delta": 0}}
    VERIFY.atomic(folder / "live.json", value)
    VERIFY.atomic(folder / "live-proof.json", VERIFY.proof(folder / "live.json"))
    original = builtins.__import__

    def guarded(name, *args, **kwargs):
        if name.startswith(("datapilot", "httpx", "sqlalchemy", "psycopg", "redis")):
            raise AssertionError("runtime imported by disk resume")
        return original(name, *args, **kwargs)

    with monkeypatch.context() as scope:
        scope.setattr(builtins, "__import__", guarded)
        first = VERIFY.main(["resume"])
        source.write_bytes(b"tampered source")
        second = VERIFY.main(["resume"])
    assert first == 0
    assert second == 1
    assert json.loads((folder / "live.json").read_text("utf-8")) == value


def test_http_routes_cannot_redirect_credentials_to_external_hosts():
    with pytest.raises(RuntimeError, match="unsafe_http_route"):
        VERIFY.checked_get(None, "//other.example/path", {"Authorization": "Bearer private"})


def test_quarantine_probes_require_specific_503_without_admitting_valid_work():
    class Client:
        def __init__(self, code):
            self.requests, self.code = [], code

        def post(self, route, **kwargs):
            self.requests.append((route, kwargs))
            return SimpleNamespace(status_code=503,
                                   json=lambda: {"error": {"code": self.code}})

    client = Client("restore_quarantine")
    result = VERIFY.quarantine_probes(client, {"Authorization": "Bearer private"})
    assert len(result) == 3
    assert all(kwargs["json"] == {} for _, kwargs in client.requests)
    with pytest.raises(RuntimeError, match="restore_mutation_not_quarantined"):
        VERIFY.quarantine_probes(Client("queue_disabled"), {})


def test_logout_checks_revocation_and_removes_only_cleaned_tokens():
    calls = []

    class Client:
        def post(self, route, **kwargs):
            calls.append(route)
            return SimpleNamespace(status_code=204)

        def get(self, route, **kwargs):
            calls.append(route)
            return SimpleNamespace(status_code=401)

    tokens, record = {"a": "secret-a", "b": "secret-b"}, {}
    VERIFY.logout_sessions(Client(), tokens, record)
    assert tokens == {}
    assert record["logged_out"] == ["a", "b"]
    assert calls == ["/api/v1/auth/logout", "/api/v1/auth/me"] * 2


def migration_fixture():
    old, new = "0017_refund_time_index", "0018_deployment_gate"
    before, after = VERIFY.version_table(old), VERIFY.version_table(new)
    record = {"target": "main", "project": "datapilot", "migration": {
        "format": "stage23.main-migration.v1", "revision_before": old, "revision_after": new,
        "version_table_before": copy.deepcopy(before), "version_table_after": copy.deepcopy(after),
        "other_old_tables_exact": True, "postgres_roles_rls_epoch_preserved": True}}
    return before, after, [{"version_num": new}], record


def test_reviewed_main_schema_transition_requires_exact_single_row_and_proof():
    before, after, rows, record = migration_fixture()
    result = VERIFY.controlled_version_transition(before, after, rows, record)
    assert result["from"] == "0017_refund_time_index"
    assert result["to"] == "0018_deployment_gate"
    record["migration"]["version_table_before"]["sha256"] = "tampered"
    with pytest.raises(RuntimeError, match="version_transition_migration_proof_mismatch"):
        VERIFY.controlled_version_transition(before, after, rows, record)
    before, after, rows, record = migration_fixture()
    rows.append({"version_num": "unreviewed"})
    with pytest.raises(RuntimeError, match="version_transition_not_reviewed_single_revision"):
        VERIFY.controlled_version_transition(before, after, rows, record)


def test_restore_never_accepts_main_version_exception_or_any_new_revision():
    before, after, rows, record = migration_fixture()
    record.update(target="restore", project="datapilot-restore23-" + "a" * 32)
    with pytest.raises(RuntimeError, match="version_transition_main_only"):
        VERIFY.controlled_version_transition(before, after, rows, record)
    assert VERIFY.controlled_version_transition(after, after, rows, record) is None
    record.update(target="main", project="datapilot")
    with pytest.raises(RuntimeError, match="version_transition_not_reviewed_single_revision"):
        VERIFY.controlled_version_transition(before, VERIFY.version_table("0019_unreviewed"),
                                             [{"version_num": "0019_unreviewed"}], record)


def test_explicit_inventory_retry_archives_exact_bytes_and_rejects_any_http_intent(tmp_path):
    args = SimpleNamespace(target="main", restore_id=None)
    old_sources = {"scripts/verify_stage23.py": "old", "compose.yaml": "frozen"}
    current_sources = {"scripts/verify_stage23.py": "fixed", "compose.yaml": "frozen"}
    previous = {"format": "stage23.live.v1", "status": "failed_no_automatic_retry",
                "target": "main", "project": "datapilot", "base_url": "http://127.0.0.1:8000",
                "files": [], "sessions": [], "calls": [], "all_calls": [], "sources": old_sources}
    VERIFY.atomic(tmp_path / "live.json", previous)
    VERIFY.atomic(tmp_path / "before.json", {"baseline": "immutable"})
    original = (tmp_path / "live.json").read_bytes()
    baseline = VERIFY.proof(tmp_path / "before.json")
    retry = VERIFY.archive_preflight_retry(tmp_path, args, current_sources,
                                           "http://127.0.0.1:8000")
    assert Path(retry["previous_intent"]["path"]).read_bytes() == original
    assert (tmp_path / "live.json").read_bytes() == original
    assert retry["before_snapshot"] == baseline == VERIFY.proof(tmp_path / "before.json")
    assert set(retry["source_adoption"]) == {"scripts/verify_stage23.py"}
    for forbidden in ("login_intent", "tool_intent", "pre_http", "ready", "users"):
        unsafe = previous | {forbidden: "possibly_started"}
        with pytest.raises(RuntimeError, match="retry_preflight_not_inventory_only"):
            VERIFY.validate_preflight_retry(unsafe, args, current_sources, previous["base_url"])
    with pytest.raises(RuntimeError, match="retry_preflight_unreviewed_source_change"):
        VERIFY.validate_preflight_retry(previous, args, current_sources | {"compose.yaml": "new"},
                                         previous["base_url"])


def test_readonly_user_preflight_retry_preserves_complete_two_attempt_history(tmp_path):
    args = SimpleNamespace(target="main", restore_id=None)
    sources = {"scripts/verify_stage23.py": "first", "compose.yaml": "frozen"}
    initial = {"format": "stage23.live.v1", "status": "failed_no_automatic_retry",
               "target": "main", "project": "datapilot", "base_url": "http://127.0.0.1:8000",
               "files": [], "sessions": [], "calls": [], "all_calls": [], "sources": sources}
    VERIFY.atomic(tmp_path / "live.json", initial)
    VERIFY.atomic(tmp_path / "before.json", {"baseline": "original"})
    fixed = sources | {"scripts/verify_stage23.py": "fixed-inspect"}
    prior = VERIFY.archive_preflight_retry(tmp_path, args, fixed, initial["base_url"])
    previous = initial | {"sources": fixed, "files": prior["prior_intents"],
                          "preflight_retry": prior, "phase": "readonly_user_preflight",
                          "containers": [{"service": service, "state": "running",
                                          "health": "healthy"} for service in
                                         ("postgres", "redis", "redis-runtime", "api", "worker")]}
    VERIFY.atomic(tmp_path / "live.json", previous)
    original_failed_bytes = (tmp_path / "live.json").read_bytes()
    adopted = fixed | {"scripts/verify_stage23.py": "fixed-private-file"}
    retry = VERIFY.archive_preflight_retry(tmp_path, args, adopted, initial["base_url"])
    assert len(retry["prior_intents"]) == 2
    assert retry["prior_intents"][0] == prior["previous_intent"]
    assert Path(retry["prior_intents"][1]["path"]).read_bytes() == original_failed_bytes
    assert retry["before_snapshot"] == prior["before_snapshot"]
    assert retry["prior_database_access"] == "readonly_user_selection"
    unsafe = previous | {"login_intent": "local-reference"}
    with pytest.raises(RuntimeError, match="retry_preflight_not_inventory_only"):
        VERIFY.validate_preflight_retry(unsafe, args, adopted, initial["base_url"])


def test_restore_operator_ignores_main_env_paths_and_uses_only_validated_restore_port(
    tmp_path, monkeypatch,
):
    from pydantic import ValidationError

    from datapilot.config import Settings
    from datapilot.persistence import local

    monkeypatch.setattr(VERIFY, "ROOT", tmp_path)
    monkeypatch.chdir(tmp_path)
    main_data = tmp_path / "data"
    identifier = "a" * 32
    restore = main_data / "restores" / ("23-" + identifier)
    (restore / "secrets").mkdir(parents=True)
    (tmp_path / ".env").write_text(
        "DATAPILOT_DATA_DIR=" + main_data.as_posix() + "\nDATAPILOT_SEMANTIC_ACCESS_FILE="
        + (main_data / "secrets/semantic-access.json").as_posix() + "\n", "utf-8")
    VERIFY.atomic(restore / "secrets/db-local.json", {
        "port": 55433, "passwords": {role: "synthetic-test-password-only-1234567890"
                                     for role in local.ROLES}})
    VERIFY.atomic(restore / "restore.json", {
        "project": "datapilot-restore23-" + identifier, "data_root": str(restore),
        "port": 55434, "quarantine": True})
    with pytest.raises(ValidationError):
        Settings(data_dir=restore)
    selected, sentinel = [], object()

    def fake_engine(url):
        selected.append(url)
        return sentinel

    monkeypatch.setattr(local, "engine_for", fake_engine)
    settings, engine, _, _ = VERIFY.runtime(
        SimpleNamespace(target="restore", restore_id=identifier))
    assert engine is sentinel
    assert settings.data_dir == restore and settings.semantic_access_file is None
    assert settings.deployment_mode == "host" and not settings.database_enabled
    assert len(selected) == 1
    assert selected[0].host == "127.0.0.1" and selected[0].port == 55434
    assert selected[0].username == "datapilot_admin"
