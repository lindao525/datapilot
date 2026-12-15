"""Versioned restore images: offline checks, no Docker, DB or model execution."""

import copy
import hashlib
import io
import json
import tarfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from datapilot.backup import files, service
from datapilot.backup.files import BackupError
from datapilot.deployment.bootstrap import EXPECTED_SCHEMA_HEAD

IMAGE = "sha256:" + "a" * 64
HEAD = "0019_dimension_initplans"
LEGACY_HEAD = "0018_deployment_gate"
ROOT = Path(__file__).resolve().parents[1]


def archive(raw, *, name="bootstrap.py", link=False, extra=False):
    target = io.BytesIO()
    with tarfile.open(fileobj=target, mode="w") as bundle:
        member = tarfile.TarInfo(name)
        member.size = len(raw)
        if link:
            member.type = tarfile.SYMTYPE
            member.linkname = "/run/secrets/forbidden"
        bundle.addfile(member, io.BytesIO(raw))
        if extra:
            bundle.addfile(tarfile.TarInfo("unrequested.py"), io.BytesIO())
    return target.getvalue()


def application(head=HEAD):
    return {
        "version": 1,
        "image_id": IMAGE,
        "schema_revision": head,
        "bootstrap_sha256": "b" * 64,
    }


def containers():
    records = []
    for offset, name in enumerate(("api", "worker", "redis", "redis-runtime"), 1):
        records.append(
            {
                "Name": f"/datapilot-{name}-1",
                "Id": str(offset) * 64,
                "Image": IMAGE,
                "Config": {
                    "Labels": {
                        "com.docker.compose.project": "datapilot",
                        "com.docker.compose.service": name,
                    }
                },
                "State": {"Running": False},
                "HostConfig": {"ReadonlyRootfs": True},
                "Mounts": [{"Destination": "/app/data/reports"}],
            }
        )
    return records


def install_inventory(monkeypatch, records):
    def run(arguments, **kwargs):
        if arguments[:3] == ["docker", "ps", "-aq"]:
            return "\n".join(row["Id"] for row in records).encode()
        assert arguments[:2] == ["docker", "inspect"]
        return json.dumps(records).encode()

    monkeypatch.setattr(service, "run", run)


def test_lesson24_main_and_legacy_restore_versions_are_explicit():
    assert EXPECTED_SCHEMA_HEAD == "0021_fullscope_fk_fastpath"
    compose = (ROOT / "compose.yaml").read_text("utf-8")
    assert compose.count("image: datapilot-app:lesson24") == 2
    restore = (ROOT / "deploy/compose.restore23.yaml").read_text("utf-8")
    assert "image: ${DATAPILOT_RESTORE_APP_IMAGE:-datapilot-app:lesson23}" in restore
    assert service.restore_app_image({"source": {}}) == "datapilot-app:lesson23"
    assert service.restore_app_image({"source": {"application": application()}}) == IMAGE


@pytest.mark.parametrize(
    "damage,code",
    [
        ("different_image", "source_application_images_differ"),
        ("running", "maintenance_service_still_running"),
        ("missing_worker", "cold_source_containers_required"),
        ("duplicate", "duplicate_source_service"),
        ("foreign_project", "foreign_container"),
        ("wrong_name", "source_application_identity_invalid"),
        ("mutable_root", "source_bootstrap_must_be_image_file"),
        ("bootstrap_mount", "source_bootstrap_must_be_image_file"),
        ("parent_mount", "source_bootstrap_must_be_image_file"),
        ("image_url", "source_application_identity_invalid"),
    ],
)
def test_source_inventory_refuses_mixed_running_or_unowned_apps(monkeypatch, damage, code):
    records = containers()
    if damage == "different_image":
        records[1]["Image"] = "sha256:" + "c" * 64
    elif damage == "running":
        records[0]["State"]["Running"] = True
    elif damage == "missing_worker":
        records.pop(1)
    elif damage == "duplicate":
        records.append(copy.deepcopy(records[0]))
    elif damage == "foreign_project":
        records[0]["Config"]["Labels"]["com.docker.compose.project"] = "other"
    elif damage == "wrong_name":
        records[0]["Name"] = "/foreign-api-1"
    elif damage == "mutable_root":
        records[0]["HostConfig"]["ReadonlyRootfs"] = False
    elif damage in {"bootstrap_mount", "parent_mount"}:
        records[0]["Mounts"] = [
            {
                "Destination": (
                    service.BOOTSTRAP_PATH if damage == "bootstrap_mount" else "/opt/venv"
                )
            }
        ]
    elif damage == "image_url":
        records[0]["Image"] = "untrusted.invalid/image:latest"
    install_inventory(monkeypatch, records)
    with pytest.raises(BackupError, match=code):
        service.cold_services()


@pytest.mark.parametrize("head", [HEAD, LEGACY_HEAD])
def test_stopped_image_bootstrap_is_ast_read_and_matches_real_db(monkeypatch, head):
    install_inventory(monkeypatch, containers())
    services = service.cold_services()
    raw = f'EXPECTED_SCHEMA_HEAD = "{head}"\nraise RuntimeError("never execute")\n'.encode()
    called = []

    def run(arguments, **kwargs):
        called.append(arguments)
        return archive(raw)

    monkeypatch.setattr(service, "run", run)
    result = service.source_application(services, head)
    assert result == {**application(head), "bootstrap_sha256": hashlib.sha256(raw).hexdigest()}
    assert called == [["docker", "cp", "datapilot-api-1:" + service.BOOTSTRAP_PATH, "-"]]
    assert "never execute" not in json.dumps(result)


@pytest.mark.parametrize(
    "raw,options,code",
    [
        (b'EXPECTED_SCHEMA_HEAD = "0018_deployment_gate"', {}, "source_image_schema_mismatch"),
        (b"EXPECTED_SCHEMA_HEAD = compute()", {}, "source_bootstrap_revision_invalid"),
        (
            b'EXPECTED_SCHEMA_HEAD = "0019_dimension_initplans"',
            {"name": "../bootstrap.py"},
            "source_bootstrap_archive_invalid",
        ),
        (
            b'EXPECTED_SCHEMA_HEAD = "0019_dimension_initplans"',
            {"link": True},
            "source_bootstrap_archive_invalid",
        ),
        (
            b'EXPECTED_SCHEMA_HEAD = "0019_dimension_initplans"',
            {"extra": True},
            "source_bootstrap_archive_invalid",
        ),
        (
            b'EXPECTED_SCHEMA_HEAD = "0019_dimension_initplans"\nEXPECTED_SCHEMA_HEAD = "other"',
            {},
            "source_bootstrap_revision_invalid",
        ),
    ],
)
def test_bootstrap_refuses_wrong_schema_expressions_or_unrequested_paths(
    monkeypatch,
    raw,
    options,
    code,
):
    services = [{"service": name, "image_id": IMAGE} for name in ("api", "worker")]
    monkeypatch.setattr(service, "run", lambda *a, **k: archive(raw, **options))
    with pytest.raises(BackupError, match=code):
        service.source_application(services, HEAD)


@pytest.mark.parametrize(
    "image",
    [
        "untrusted.invalid/image:latest",
        "datapilot-app:lesson24",
        "sha256:" + "a" * 63,
        "sha256:" + "A" * 64,
        IMAGE + "\nDATAPILOT_RESTORE_PROJECT=foreign",
        None,
    ],
)
def test_metadata_never_supplies_arbitrary_image_references(image):
    record = application()
    record["image_id"] = image
    with pytest.raises(BackupError, match="backup_application_metadata_invalid"):
        service.restore_app_image({"source": {"application": record}})


@pytest.mark.parametrize(
    "rows",
    [
        [],
        [{"version_num": HEAD}, {"version_num": LEGACY_HEAD}],
        [{"version_num": "../invalid"}],
        [{"version_num": None}],
    ],
)
def test_schema_query_requires_one_valid_revision(monkeypatch, rows):
    monkeypatch.setattr(service, "query", lambda *a: rows)
    with pytest.raises(BackupError, match="source_schema_revision_invalid"):
        service.schema_revision(object())


def test_backup_cannot_complete_when_actual_db19_has_old_image18(tmp_path, monkeypatch):
    import datapilot.recovery.crypto as crypto

    data = files.private_directory(tmp_path / "data")
    monkeypatch.setattr(service, "maintenance_proof", lambda *a: {})
    monkeypatch.setattr(service, "inspect", lambda *a: {})
    monkeypatch.setattr(service, "check_postgres", lambda *a, **k: None)
    monkeypatch.setattr(crypto, "Vault", lambda *a: SimpleNamespace(key_id="key-fingerprint"))
    services = [{"service": name, "image_id": IMAGE} for name in ("api", "worker")]
    monkeypatch.setattr(service, "cold_services", lambda: services)

    class Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

    monkeypatch.setattr(service, "connect", lambda *a: Connection())
    monkeypatch.setattr(service, "transaction", lambda *a: None)

    def query(connection, statement):
        assert statement == "SELECT version_num FROM platform.alembic_version"
        return [{"version_num": HEAD}]

    monkeypatch.setattr(service, "query", query)

    def run(arguments, **kwargs):
        assert arguments == ["docker", "cp", "datapilot-api-1:" + service.BOOTSTRAP_PATH, "-"]
        return archive(f'EXPECTED_SCHEMA_HEAD = "{LEGACY_HEAD}"'.encode())

    monkeypatch.setattr(service, "run", run)
    with pytest.raises(BackupError, match="source_image_schema_mismatch"):
        service.backup(data, data / "unused-proof.json")
    manifests = list((data / "backups").glob("*/manifest.json"))
    assert len(manifests) == 1
    manifest = json.loads(manifests[0].read_text("utf-8"))
    assert manifest["status"] == "failed" and manifest["code"] == "source_image_schema_mismatch"
    assert not (manifests[0].parent / "database.dump").exists()


@pytest.mark.parametrize(
    "metadata,expected", [(application(), IMAGE), (None, service.LEGACY_APP_IMAGE)]
)
def test_prepare_restore_private_env_uses_metadata_or_explicit_legacy_fallback(
    tmp_path,
    monkeypatch,
    metadata,
    expected,
):
    data = files.private_directory(tmp_path / "data")
    source = files.private_directory(data / "source")
    for folder in service.FOLDERS:
        (source / folder).mkdir()
    files.write_json(
        source / "secrets/db-local.json",
        {
            "passwords": {
                "app": "a" * 32,
                "reader": "b" * 32,
            }
        },
    )
    files.write_json(source / "manifest.json", {})
    manifest = {"source": {"application": metadata} if metadata else {}}
    monkeypatch.setattr(service, "load_backup", lambda *a: (source, manifest))
    result = service.prepare_restore(data, "23-" + "a" * 32, 55434)
    env_path = Path(result["env_file"])
    assert env_path.is_relative_to(data / "restores")
    assert f"DATAPILOT_RESTORE_APP_IMAGE={expected}\n" in env_path.read_text("utf-8")
    record = json.loads((env_path.parent / "restore.json").read_text("utf-8"))
    assert record["app_image"] == expected and record["quarantine"] is True
    assert "passwords" not in env_path.read_text("utf-8")
    assert files.checked_path(env_path, root=data, file=True) == env_path
