from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from datapilot.api import health
from datapilot.app import create_app
from datapilot.config import Settings
from datapilot.storage import STORAGE_NAMES


def test_health_lifecycle_and_real_storage(tmp_path: Path) -> None:
    root = tmp_path / "runtime"
    app = create_app(Settings(data_dir=root, _env_file=None))
    assert not root.exists(), "Factory construction must not initialize storage"
    with TestClient(app) as client:
        live = client.get("/health/live")
        assert live.status_code == 200
        assert live.json()["status"] == "alive"
        assert live.json()["service"] == "datapilot"
        ready = client.get("/health/ready")
        assert ready.status_code == 200
        assert ready.json() == {
            "status": "ready",
            "service": "datapilot",
            "checks": {"storage": "ok"},
        }
        assert set(app.state.storage_paths) == set(STORAGE_NAMES)
        assert all(
            path.is_dir() and path.is_relative_to(root) for path in app.state.storage_paths.values()
        )
        assert not list(root.rglob(".datapilot-probe-*"))


def test_storage_failure_is_not_reported_as_ready(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app = create_app(Settings(data_dir=tmp_path, _env_file=None))
    with TestClient(app) as client:

        def fail_probe(directory: Path) -> None:
            raise PermissionError("sensitive-internal-path")

        monkeypatch.setattr(health, "probe_directory", fail_probe)
        response = client.get("/health/ready")
        assert response.status_code == 503
        assert response.json()["checks"] == {"storage": "unavailable"}
        assert "sensitive-internal-path" not in response.text
        assert client.get("/health/live").status_code == 200


def test_startup_fails_when_a_storage_directory_is_a_file(tmp_path: Path) -> None:
    (tmp_path / "logs").write_text("occupied", encoding="utf-8")
    app = create_app(Settings(data_dir=tmp_path, _env_file=None))
    with pytest.raises(OSError), TestClient(app):
        pass


def test_openapi_documents_actual_health_endpoints(tmp_path: Path) -> None:
    with TestClient(create_app(Settings(data_dir=tmp_path, _env_file=None))) as client:
        schema = client.get("/openapi.json").json()
        assert {"/health/live", "/health/ready"} <= set(schema["paths"])
        assert "503" in schema["paths"]["/health/ready"]["get"]["responses"]
        assert client.get("/docs").status_code == 200
