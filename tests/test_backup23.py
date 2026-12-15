"""Offline: boundary rejection, exclusive private files and interrupted restores.

No Docker commands, PostgreSQL connections, model calls or existing data writes.
"""

import json
import os
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from datapilot.backup import cli, database, files, service
from datapilot.backup.files import BackupError


@pytest.fixture
def private(tmp_path):
    return files.private_directory(tmp_path / "private")


def test_private_directory_is_exclusive_and_restricted(private):
    with pytest.raises((BackupError, FileExistsError)):
        files.private_directory(private)
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        length = wintypes.DWORD()
        advapi.GetFileSecurityW(str(private), 4, None, 0, ctypes.byref(length))
        descriptor = ctypes.create_string_buffer(length.value)
        assert advapi.GetFileSecurityW(str(private), 4, descriptor, length, ctypes.byref(length))
        control, revision = wintypes.WORD(), wintypes.DWORD()
        assert advapi.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        )
        assert control.value & 0x1000  # SE_DACL_PROTECTED: no inherited broad ACL.
    else:
        assert private.stat().st_mode & 0o777 == 0o700


def test_copy_tree_checks_bytes_and_never_overwrites(private, tmp_path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "private.key").write_bytes(b"secret-not-for-evidence")
    expected = files.copy_tree(source, private / "copy")
    assert expected == files.tree_proof(private / "copy")
    assert b"secret-not-for-evidence" not in files.canonical(expected)
    with pytest.raises(FileExistsError):
        files.copy_tree(source, private / "copy")


def test_hardlinks_are_rejected(private):
    (private / "original").write_bytes(b"private")
    os.link(private / "original", private / "linked")
    with pytest.raises(BackupError, match="non_regular_file"):
        files.file_proof(private / "linked")


def test_relative_escape_rejected(private):
    with pytest.raises(BackupError, match="path_outside_owned_root"):
        files.checked_path(private.parent / "escape", root=private)


def test_manifest_atomic_rewrite_is_opt_in(private):
    path = private / "manifest.json"
    files.write_json(path, {"status": "creating"})
    files.write_json(path, {"status": "failed"}, replace=True)
    assert json.loads(path.read_bytes()) == {"status": "failed"}


def valid_container(pg_root, port=55434):
    project = "datapilot-restore23-" + "a" * 32
    return {
        "Name": "/" + project + "-postgres-1",
        "Config": {
            "Image": service.POSTGRES_IMAGE,
            "Labels": {
                "com.docker.compose.project": project,
                "com.docker.compose.service": "postgres",
            },
        },
        "State": {"Running": True},
        "Mounts": [{"Destination": "/var/lib/postgresql", "Type": "bind", "Source": str(pg_root)}],
        "HostConfig": {
            "PortBindings": {"5432/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(port)}]}
        },
    }


def test_postgres_identity_accepts_only_exact_ownership(private):
    record = valid_container(private / "postgres")
    project = "datapilot-restore23-" + "a" * 32
    service.check_postgres(
        record,
        project=project,
        container=project + "-postgres-1",
        pg_root=private / "postgres",
        port=55434,
    )


@pytest.mark.parametrize(
    "mutation,code",
    [
        (
            lambda r: r["Config"]["Labels"].update({"com.docker.compose.project": "datapilot"}),
            "container_not_owned_postgres",
        ),
        (lambda r: r["Config"].update(Image="postgres:latest"), "postgres_image_mismatch"),
        (lambda r: r["Mounts"][0].update(Type="volume"), "postgres_bind_mount_required"),
        (
            lambda r: r["Mounts"][0].update(Source="D:/main/postgres"),
            "postgres_bind_source_mismatch",
        ),
        (
            lambda r: r["HostConfig"]["PortBindings"]["5432/tcp"][0].update(HostIp="0.0.0.0"),
            "postgres_loopback_port_mismatch",
        ),
        (
            lambda r: r["HostConfig"]["PortBindings"]["5432/tcp"][0].update(HostPort="55433"),
            "postgres_loopback_port_mismatch",
        ),
    ],
)
def test_postgres_identity_rejects_foreign_main_and_public_bind(private, mutation, code):
    record = valid_container(private / "postgres")
    mutation(record)
    project = "datapilot-restore23-" + "a" * 32
    with pytest.raises(BackupError, match=code):
        service.check_postgres(
            record,
            project=project,
            container=project + "-postgres-1",
            pg_root=private / "postgres",
            port=55434,
        )


@pytest.mark.parametrize("name", ["datapilot-postgres-2", "other", "x; docker stop datapilot", ""])
def test_inspect_forbids_arbitrary_container_without_docker(monkeypatch, name):
    monkeypatch.setattr(service, "run", lambda *a, **k: pytest.fail("must reject before Docker"))
    with pytest.raises(BackupError, match="container_name_forbidden"):
        service.inspect(name)


def proof_record():
    return {
        "version": 1,
        "project": "datapilot",
        "captured_at": datetime.now(UTC).isoformat(),
        "api_stopped": True,
        "worker_stopped": True,
        "host_writers_stopped": True,
        "external_writers_frozen": True,
    }


def test_maintenance_proof_requires_fresh_operator_attestation(private):
    verification = private / "verification"
    verification.mkdir()
    path = verification / "maintenance.json"
    record = proof_record()
    path.write_text(json.dumps(record))
    assert service.maintenance_proof(private, path)["sha256"] == files.file_proof(path)["sha256"]
    record["captured_at"] = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    path.write_text(json.dumps(record))
    with pytest.raises(BackupError, match="maintenance_proof_expired"):
        service.maintenance_proof(private, path)


def test_database_maintenance_reads_real_states_and_rejects_unknown(monkeypatch):
    statements = []

    def query(_connection, statement):
        statements.append(statement)
        return [{"n": int("model_calls" in statement)}]

    monkeypatch.setattr(database, "query", query)
    with pytest.raises(BackupError, match="maintenance_database_not_quiescent"):
        database.maintenance_state(object())
    assert any("pg_stat_activity" in value for value in statements)
    assert any("reserved','uncertain" in value for value in statements)


def test_maintenance_blocks_building_reports_matching_schema_contract(monkeypatch):
    from datapilot.persistence.schema_reports import report_artifacts

    status_constraint = next(
        item for item in report_artifacts.constraints if item.name == "ck_report_status"
    )
    assert "'building'" in str(status_constraint.sqltext)
    assert "'rendering'" not in str(status_constraint.sqltext)

    def query(_connection, statement):
        if "report_artifacts" in statement:
            assert "status='building'" in statement
            return [{"n": 1}]
        return [{"n": 0}]

    monkeypatch.setattr(database, "query", query)
    with pytest.raises(BackupError, match="maintenance_database_not_quiescent"):
        database.maintenance_state(object())


def role_record():
    return {
        "version": 1,
        "roles": [
            {
                "rolname": name,
                **{flag: flag == "rolcanlogin" for flag in database.ROLE_FLAGS},
                "rolconnlimit": -1,
                "rolvaliduntil": "infinity",
                "rolpassword": None,
            }
            for name in database.ROLES
        ],
        "memberships": [],
        "settings": [],
    }


def test_role_bundle_refuses_seventh_or_foreign_role():
    record = role_record()
    record["roles"][0]["rolname"] = "postgres"
    with pytest.raises(BackupError, match="six_project_roles_required"):
        database.validate_roles(record)
    record = role_record()
    record["memberships"] = [
        {
            "role": "pg_execute_server_program",
            "member": "datapilot_app",
            "grantor": "datapilot_admin",
            "admin_option": False,
            "inherit_option": False,
            "set_option": False,
        }
    ]
    with pytest.raises(BackupError, match="role_membership_invalid"):
        database.validate_roles(record)


def test_role_settings_are_quoted_values_never_executable_sql():
    statements = []

    class Cursor:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, statement):
            statements.append(statement.as_string())

    record = role_record()
    record["settings"] = [
        {
            "rolname": "datapilot_reader",
            "database": None,
            "setconfig": ["search_path=public'; DROP SCHEMA retail CASCADE; --"],
        }
    ]
    database.restore_roles(SimpleNamespace(cursor=Cursor), record)
    assert "SET \"search_path\" TO 'public''; DROP SCHEMA retail CASCADE; --'" in statements[-1]
    assert all('CREATE ROLE "postgres"' not in value for value in statements)


def test_restore_refuses_nonempty_database_before_writes(private, monkeypatch):
    called = []
    connection = SimpleNamespace(__enter__=lambda self: self, __exit__=lambda *a: None)

    class Connection:
        def __enter__(self):
            return connection

        def __exit__(self, *args):
            pass

    record = {"status": "prepared", "port": 55434}
    monkeypatch.setattr(service, "restore_record", lambda *a: (private, record, private, {}))
    monkeypatch.setattr(service, "connect", lambda *a, **k: Connection())
    monkeypatch.setattr(
        service, "query", lambda *a: [{"datname": "postgres"}, {"datname": "datapilot"}]
    )
    monkeypatch.setattr(service, "restore_roles", lambda *a, **k: called.append("mutation"))
    with pytest.raises(BackupError, match="restore_cluster_not_empty"):
        service.restore(private, "23-" + "b" * 32)
    assert called == [] and not (private / "restore.json").exists()


def test_failed_restore_journal_prevents_replay(private, monkeypatch):
    record = {"status": "failed_restore", "port": 55434}
    monkeypatch.setattr(service, "restore_record", lambda *a: (private, record, private, {}))
    monkeypatch.setattr(service, "connect", lambda *a, **k: pytest.fail("must not reconnect"))
    with pytest.raises(BackupError, match="restore_not_fresh_prepared"):
        service.restore(private, "23-" + "b" * 32)


def test_cli_hides_raw_provider_database_or_dump_errors(monkeypatch, capsys, private):
    def fail(*args):
        raise RuntimeError("postgresql://secret:password@host provider-key dump-row")

    monkeypatch.setattr(service, "resume", fail)
    assert cli.main(["--data-dir", str(private), "resume", "--backup-id", "23-" + "b" * 32]) == 1
    output = capsys.readouterr().out
    assert "password" not in output and "provider-key" not in output and "dump-row" not in output
    assert json.loads(output)["code"] == "backup_operation_failed"


@pytest.fixture
def recovery_rows(private, monkeypatch):
    from datapilot.recovery.crypto import Vault
    from datapilot.recovery.model import RecoveryModelReceipt
    from datapilot.recovery.runtime import DurableRuntime
    from datapilot.recovery.saver import FencedPostgresSaver

    vault = Vault.prepare(private)
    job = {
        "query_id": "11111111-1111-4111-8111-111111111111",
        "principal_id": "person-a",
        "org_id": "org-a",
        "scope_sha256": "a" * 64,
        "binding_sha256": "b" * 64,
        "data_version": 3,
        "idem_sha256": "c" * 64,
        "request_sha256": "d" * 64,
    }
    token = SimpleNamespace(**job)
    input_binding = {
        "purpose": "analysis_input_v1",
        "idem_sha256": job["idem_sha256"],
        "request_sha256": job["request_sha256"],
        "scope_sha256": job["scope_sha256"],
        "binding_sha256": job["binding_sha256"],
        "key_id": vault.key_id,
    }
    job["encrypted_body"] = vault.seal(
        {"question": "private-plaintext-do-not-log"}, binding=input_binding
    )
    checkpoint = {
        "query_id": job["query_id"],
        "checkpoint_ns": "",
        "checkpoint_id": "cp-1",
        "parent_checkpoint_id": None,
    }
    saver = FencedPostgresSaver(None, token, vault)
    checkpoint["checkpoint_bundle"] = vault.seal(
        {
            "checkpoint": {"id": "cp-1"},
            "metadata": {},
            "new_versions": {},
            "parent_checkpoint_id": None,
        },
        binding=saver._binding("", "cp-1", "checkpoint"),
    )
    pending = {
        "query_id": job["query_id"],
        "checkpoint_ns": "",
        "checkpoint_id": "cp-1",
        "task_id": "task-1",
        "write_index": 0,
    }
    pending["writes_bundle"] = vault.seal(
        {"channel": "state", "value": "private-pending", "task_path": ""},
        binding=saver._binding("", "cp-1", "pending_write", task_id="task-1", write_index=0),
    )
    model = {
        "query_id": job["query_id"],
        "op_key": "model:plan",
        "kind": "model",
        "input_sha256": "e" * 64,
        "model_call_id": "22222222-2222-4222-8222-222222222222",
    }
    model_binding = RecoveryModelReceipt(
        None, token, vault, model["op_key"], model["input_sha256"]
    ).binding()
    model["encrypted_result"] = vault.seal(
        {
            "result": {
                "proposal": {},
                "validation": {},
                "execution_status": "proposed_not_executed",
                "receipt": {"model_call_id": model["model_call_id"], "cost_micro_cny": 2},
            }
        },
        binding=model_binding,
    )
    tool = {
        "query_id": job["query_id"],
        "op_key": "tool:query",
        "kind": "tool",
        "input_sha256": "f" * 64,
        "model_call_id": None,
    }
    runtime = SimpleNamespace(identifier=job["query_id"], token=token, vault=vault)
    tool["encrypted_result"] = vault.seal(
        {"tool": "data.query", "code": "query_succeeded"},
        binding=DurableRuntime.operation_binding(runtime, tool),
    )
    local = {
        "query_id": job["query_id"],
        "op_key": "model:refused",
        "kind": "model",
        "input_sha256": "0" * 64,
        "model_call_id": None,
    }
    local["encrypted_result"] = vault.seal(
        {"code": "model_budget_exceeded", "status": 429},
        binding=DurableRuntime.operation_binding(runtime, local),
    )
    receipts = [
        {
            "query_id": job["query_id"],
            "op_key": model["op_key"],
            "model_call_id": model["model_call_id"],
            "encrypted_result": model["encrypted_result"],
        }
    ]
    rows = {
        "analysis_jobs": [job],
        "analysis_checkpoints": [checkpoint],
        "analysis_pending_writes": [pending],
        "analysis_operations": [model, tool, local],
        "analysis_model_receipts": receipts,
    }

    def query(_connection, statement):
        assert statement.startswith("SELECT ")
        return rows[statement.split("platform.", 1)[1].split()[0]]

    monkeypatch.setattr(database, "query", query)
    return rows


def test_recovery_payload_authentication_covers_all_encrypted_types(private, recovery_rows):
    result = database.verify_recovery_payloads(object(), private)
    assert result["counts"] == {
        "job_inputs": 1,
        "checkpoints": 1,
        "pending_writes": 1,
        "operations": 3,
        "receipts": 1,
    }
    assert result["authenticated"] == 7
    assert result["worker_started"] is False and result["model_calls_sent"] == 0
    assert "private-plaintext" not in files.canonical(result).decode()
    assert "private-pending" not in files.canonical(result).decode()


@pytest.mark.parametrize("damage", ["wrong_valid_key", "corrupt_checkpoint", "wrong_binding"])
def test_recovery_payload_failures_hide_secrets_and_block_success(
    private, recovery_rows, monkeypatch, capsys, damage
):
    if damage == "wrong_valid_key":
        from cryptography.fernet import Fernet

        (private / "secrets/recovery.key").write_bytes(Fernet.generate_key())
    elif damage == "corrupt_checkpoint":
        recovery_rows["analysis_checkpoints"][0]["checkpoint_bundle"] = "corrupt-secret-token"
    else:
        recovery_rows["analysis_pending_writes"][0]["task_id"] = "different-task"
    monkeypatch.setattr(
        service, "resume", lambda *a: database.verify_recovery_payloads(object(), private)
    )
    assert cli.main(["--data-dir", str(private), "resume", "--backup-id", "23-" + "b" * 32]) == 1
    output = capsys.readouterr().out
    assert json.loads(output) == {
        "status": "failed",
        "code": "recovery_payload_authentication_failed",
    }
    assert "private-plaintext" not in output and "corrupt-secret" not in output


def test_constraint_normalization_proves_only_literal_varchar_array_cast_equivalence():
    before = (
        "CHECK (((status)::text = ANY ((ARRAY['a'::character varying, "
        "'b,c''d'::character varying])::text[])))"
    )
    after = (
        "CHECK (((status)::text = ANY (ARRAY[('a'::character varying)::text, "
        "('b,c''d'::character varying)::text])))"
    )
    assert database.normalize_constraint_definition(before) == after
    assert database.normalize_constraint_definition(after) == after
    changed_value = after.replace("'a'", "'other'")
    changed_operator = after.replace(" = ANY", " <> ANY")
    assert database.normalize_constraint_definition(before) != changed_value
    assert database.normalize_constraint_definition(before) != changed_operator


@pytest.mark.parametrize(
    "expression",
    [
        "(ARRAY[external_function()::character varying])::text[]",
        "(ARRAY['truncate-me'::character varying(3)])::text[]",
        "(ARRAY[NULL::character varying])::text[]",
        "(ARRAY['a'::character varying])::integer[]",
    ],
)
def test_constraint_normalization_leaves_unproven_casts_untouched(expression):
    assert database.normalize_constraint_definition(expression) == expression


def test_normalized_constraints_retain_validation_and_deferrable_semantics(monkeypatch):
    original = {
        "nspname": "platform",
        "relname": "jobs",
        "conname": "check_status",
        "definition": "CHECK (active)",
    }
    attributes = {key: original[key] for key in ("nspname", "relname", "conname")}
    attributes.update(
        contype="c",
        convalidated=True,
        conislocal=True,
        coninhcount=0,
        connoinherit=False,
        condeferrable=False,
        condeferred=False,
        state={"conenforced": True},
    )

    def query(_connection, statement):
        return [original] if statement == database.CONSTRAINT_QUERY else [attributes.copy()]

    monkeypatch.setattr(database, "query", query)
    before = database.constraint_rows(object(), normalized=True)
    attributes["convalidated"] = False
    assert database.constraint_rows(object(), normalized=True) != before
    attributes["convalidated"] = True
    attributes["condeferrable"] = True
    assert database.constraint_rows(object(), normalized=True) != before


def test_new_backup_constraint_evidence_is_self_contained_and_preserves_structure(monkeypatch):
    original = {
        "nspname": "platform",
        "relname": "jobs",
        "conname": "state",
        "definition": "CHECK (active)",
    }
    normalized = {**original, "convalidated": True, "condeferrable": False}
    monkeypatch.setattr(
        database,
        "constraint_rows",
        lambda connection, *, normalized=False: (
            [globals_row.copy()]
            if not normalized
            else [{**globals_row, "convalidated": True, "condeferrable": False}]
        ),
    )
    globals_row = original
    expected = database.constraint_semantics(object())
    assert expected["source_original"] == {"rows": 1, "sha256": files.digest([original])}
    assert expected["normalized_constraints"]["sha256"] == files.digest([normalized])
    assert expected["structural_metadata"]["sha256"] == files.digest(
        [{key: value for key, value in normalized.items() if key != "definition"}]
    )
    changed = json.loads(json.dumps(expected))
    changed["structural_metadata"]["sha256"] = "0" * 64
    monkeypatch.setattr(database, "constraint_semantics", lambda connection: changed)
    with pytest.raises(BackupError, match="restored_normalized_constraints_mismatch"):
        database.verify_constraint_semantics(object(), expected, expected["source_original"])


def test_verify_new_manifest_constraint_evidence_never_connects_main(private, monkeypatch):
    import copy

    import datapilot.recovery.crypto as recovery_crypto

    frozen_raw = {"rows": 497, "sha256": "a" * 64}
    expected = {
        "tables": {"platform.jobs": {"rows": 1, "sha256": "b" * 64}},
        "catalog": {"constraints": frozen_raw, "functions": {"rows": 10, "sha256": "c" * 64}},
    }
    semantics = {
        "version": 1,
        "algorithm": database.CONSTRAINT_NORMALIZATION,
        "source_original": frozen_raw,
        "normalized_constraints": {"rows": 497, "sha256": "d" * 64},
        "structural_metadata": {"rows": 497, "sha256": "e" * 64},
    }
    manifest = {
        "backup_id": "23-" + "a" * 32,
        "database_fingerprint": expected,
        "constraint_semantics": semantics,
        "roles_sha256": files.digest({}),
        "recovery_payloads": {},
        "recovery_key_id": "key-fingerprint",
    }
    actual = copy.deepcopy(expected)
    actual["catalog"]["constraints"]["sha256"] = "f" * 64
    record = {"status": "restored_unverified", "port": 55434, "backup_id": manifest["backup_id"]}
    source = private / "source"
    monkeypatch.setattr(service, "restore_record", lambda *a: (private, record, source, manifest))
    connected = []

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def execute(self, statement):
            assert statement == "ROLLBACK"

    def connect(root, port):
        assert root == private and port == 55434
        connected.append(port)
        return Connection()

    monkeypatch.setattr(service, "connect", connect)
    monkeypatch.setattr(service, "transaction", lambda connection: None)
    monkeypatch.setattr(service, "database_fingerprint", lambda connection: copy.deepcopy(actual))
    monkeypatch.setattr(database, "constraint_semantics", lambda connection: semantics)
    monkeypatch.setattr(service, "capture_roles", lambda connection: {})
    monkeypatch.setattr(service, "verify_recovery_payloads", lambda *a: {})
    monkeypatch.setattr(service, "query", lambda *a: [])
    monkeypatch.setattr(
        recovery_crypto, "Vault", lambda root: SimpleNamespace(key_id="key-fingerprint")
    )
    result = service.verify(private, "23-" + "b" * 32)
    assert connected == [55434]
    assert result["status"] == "verified_quarantine"
    assert result["constraint_normalization"] == database.CONSTRAINT_NORMALIZATION
    assert result["actual_database_sha256"] == files.digest(actual)
    assert result["database_sha256"] == files.digest(actual)
    assert result["reference_database_sha256"] == files.digest(expected)
    assert result["actual_database_sha256"] != result["reference_database_sha256"]
