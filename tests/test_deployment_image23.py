"""Offline tests for image context, Compose isolation and exclusive preparation."""

import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "prepare_deployment23", ROOT / "scripts/prepare_deployment23.py"
)
prepare_module = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prepare_module)


def source_tree(tmp_path):
    root = tmp_path.resolve()
    (root / "secrets").mkdir()
    record = {
        "port": 55433,
        "passwords": {
            role: (role + "_") * 16 for role in ("admin", "owner", "ingest", "reader", "app")
        },
    }
    (root / "secrets/db-local.json").write_text(json.dumps(record), encoding="utf-8")
    for name in prepare_module.REQUIRED_SECRETS:
        (root / "secrets" / name).write_bytes(b"offline-fixture-only")
    return SimpleNamespace(data_dir=root), record


def test_prepare_exports_only_two_roles_and_preserves_sources(tmp_path):
    settings, record = source_tree(tmp_path)
    source = settings.data_dir / "secrets/db-local.json"
    original = source.read_bytes()
    first = prepare_module.prepare(settings)
    target = settings.data_dir / "deployment/secrets"
    assert set(path.name for path in target.iterdir()) == {
        "postgres-app.txt",
        "postgres-reader.txt",
    }
    assert set(first["created"]) == {"postgres-app.txt", "postgres-reader.txt"}
    for role in ("app", "reader"):
        assert (target / f"postgres-{role}.txt").read_text() == record["passwords"][role]
        prepare_module._validate_private_file(target / f"postgres-{role}.txt")
    assert prepare_module.prepare(settings)["created"] == []
    assert source.read_bytes() == original
    assert first["environment_changed"] is False and first["services_started"] is False
    assert all(
        (settings.data_dir / name).is_dir() for name in prepare_module.PERSISTENT_DIRECTORIES
    )


def test_prepare_refuses_rotation_without_replacing_output(tmp_path):
    settings, record = source_tree(tmp_path)
    prepare_module.prepare(settings)
    output = settings.data_dir / "deployment/secrets/postgres-app.txt"
    original = output.read_bytes()
    record["passwords"]["app"] = "different_" * 8
    (settings.data_dir / "secrets/db-local.json").write_text(json.dumps(record), encoding="utf-8")
    with pytest.raises(ValueError, match="refusing rotation"):
        prepare_module.prepare(settings)
    assert output.read_bytes() == original


def test_missing_source_has_no_partial_exports(tmp_path):
    settings, _ = source_tree(tmp_path)
    (settings.data_dir / "secrets/model-local.json").unlink()
    with pytest.raises(FileNotFoundError):
        prepare_module.prepare(settings)
    assert not (settings.data_dir / "deployment").exists()


def test_prepare_refuses_parent_escape(tmp_path):
    settings, _ = source_tree(tmp_path)
    # Path canonicalization must not turn an escaping alias into an approved root.
    settings.data_dir = settings.data_dir / ".." / settings.data_dir.name
    with pytest.raises(ValueError):
        prepare_module.prepare(settings)


def test_compose_profile_has_only_minimal_secrets_and_bind_mounts():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    assert set(compose["services"]) == {"postgres", "redis", "redis-runtime", "api", "worker"}
    for name in ("postgres", "redis", "redis-runtime"):
        assert "profiles" not in compose["services"][name]
    for name in ("api", "worker"):
        service = compose["services"][name]
        assert service["profiles"] == ["app"]
        assert service["image"] == "datapilot-app:lesson24"
        assert service["user"] == "10001:10001" and service["read_only"] is True
        assert service["cap_drop"] == ["ALL"]
        assert service["security_opt"] == ["no-new-privileges:true"]
        assert service["environment"]["DATAPILOT_DEPLOYMENT_MODE"] == "compose"
        assert "env_file" not in service
        expected = {"postgres-app.txt", "postgres-reader.txt", *prepare_module.REQUIRED_SECRETS}
        assert {item["target"] for item in service["secrets"]} == expected
        assert len(service["volumes"]) == len(prepare_module.PERSISTENT_DIRECTORIES)
        for volume in service["volumes"]:
            assert volume["type"] == "bind" and volume["bind"]["create_host_path"] is False
            assert volume["target"] in {
                f"/app/data/{part}" for part in prepare_module.PERSISTENT_DIRECTORIES
            }
        assert service["healthcheck"]["test"] == [
            "CMD",
            "python",
            "-m",
            "datapilot.deployment",
            f"health-{name}",
        ]
    assert compose["services"]["api"]["ports"] == ["127.0.0.1:8000:8000"]
    assert "ports" not in compose["services"]["worker"]


def test_build_context_is_allowlisted_and_installs_locked_noneditable_package():
    ignore = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    rules = [line for line in ignore if line and not line.startswith("#")]
    assert rules[0] == "**"
    assert {line for line in rules if line.startswith("!")} == {
        "!pyproject.toml",
        "!uv.lock",
        "!README.md",
        "!src/",
        "!src/**",
        "!evals/",
        "!evals/retail-v1.json",
        "!deploy/",
        "!deploy/Dockerfile",
    }
    dockerfile = (ROOT / "deploy/Dockerfile").read_text(encoding="utf-8")
    assert "uv sync --locked --no-dev --no-editable" in dockerfile
    assert "USER 10001:10001" in dockerfile
    assert "COPY . " not in dockerfile
    assert "web'/'index.html" in dockerfile and "evaluation'/'retail-v1.json" in dockerfile
    assert (
        len(
            [
                line
                for line in dockerfile.splitlines()
                if line.startswith("FROM ") and "@sha256:" in line
            ]
        )
        == 3
    )


def test_restore_is_separate_postgres_quarantine():
    restore = yaml.safe_load((ROOT / "deploy/compose.restore23.yaml").read_text(encoding="utf-8"))
    assert restore["name"] == "${DATAPILOT_RESTORE_PROJECT:?Set DATAPILOT_RESTORE_PROJECT}"
    postgres = restore["services"]["postgres"]
    assert postgres["environment"]["POSTGRES_DB"] == "postgres"
    assert postgres["ports"][0].startswith("127.0.0.1:${DATAPILOT_RESTORE_POSTGRES_PORT:")
    assert all("DATAPILOT_RESTORE_DATA_DIR" in volume["source"] for volume in postgres["volumes"])
    assert "worker" not in restore["services"]
    api = restore["services"]["api"]
    assert api["profiles"] == ["recovery"]
    assert api["environment"]["DATAPILOT_RESTORE_QUARANTINE"] == "true"
    for feature in ("MODEL", "QUEUE", "GOVERNANCE", "QUERY_CACHE"):
        assert api["environment"][f"DATAPILOT_{feature}_ENABLED"] == "false"
    assert set(api["depends_on"]) == {"postgres"}
