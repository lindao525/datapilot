from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.exc import OperationalError

from datapilot.api import health
from datapilot.app import create_app
from datapilot.config import Settings


@pytest.mark.parametrize(
    "bad_url",
    [
        "sqlite:///data.sqlite",
        "postgresql+psycopg://datapilot_admin:example@localhost/datapilot",
        "not-a-url",
    ],
)
def test_platform_config_rejects_unapproved_driver_or_privileged_role(tmp_path: Path, bad_url):
    with pytest.raises(ValidationError):
        Settings(data_dir=tmp_path, database_url=bad_url, _env_file=None)


def test_enabled_database_requires_both_role_urls(tmp_path: Path):
    with pytest.raises(ValidationError):
        Settings(data_dir=tmp_path, database_enabled=True, _env_file=None)


def test_database_readiness_failure_is_distinct_from_liveness(tmp_path: Path, monkeypatch):
    app = create_app(Settings(data_dir=tmp_path, _env_file=None))
    with TestClient(app) as client:
        app.state.db_engine = object()
        try:

            def fail(engine):
                raise OperationalError(
                    "probe", None, OSError("private internal connection information")
                )

            monkeypatch.setattr(health, "probe_database", fail)
            response = client.get("/health/ready")
            assert response.status_code == 503
            assert response.json()["checks"] == {"storage": "ok", "postgresql": "unavailable"}
            assert "private" not in response.text
            assert client.get("/health/live").status_code == 200
        finally:
            app.state.db_engine = None
