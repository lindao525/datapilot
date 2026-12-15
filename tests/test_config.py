import os
from pathlib import Path

import pytest
from pydantic import ValidationError

from datapilot.config import Settings


def test_data_directory_is_required() -> None:
    with pytest.raises(ValidationError, match="data_dir"):
        Settings(_env_file=None)


def test_process_environment_overrides_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f'DATAPILOT_DATA_DIR="{tmp_path.as_posix()}"\nDATAPILOT_PORT=8100\n', encoding="utf-8"
    )
    monkeypatch.setenv("DATAPILOT_PORT", "8200")
    settings = Settings(_env_file=env_file)
    assert settings.port == 8200
    assert settings.data_dir == tmp_path.resolve()


@pytest.mark.parametrize("value", ["data", ".", "D:relative"])
def test_relative_data_directory_is_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        Settings(data_dir=value, _env_file=None)


@pytest.mark.skipif(os.name != "nt", reason="Windows-specific D-drive policy")
@pytest.mark.parametrize("value", ["C:/datapilot/data", "D:/"])
def test_unapproved_windows_storage_is_rejected(value: str) -> None:
    with pytest.raises(ValidationError):
        Settings(data_dir=value, _env_file=None)


@pytest.mark.parametrize("port", [0, 65536, "not-a-port"])
def test_invalid_port_is_rejected(tmp_path: Path, port: object) -> None:
    with pytest.raises(ValidationError):
        Settings(data_dir=tmp_path, port=port, _env_file=None)


def test_unknown_dotenv_key_is_rejected(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        f'DATAPILOT_DATA_DIR="{tmp_path.as_posix()}"\nDATAPILOT_PROT=8100\n', encoding="utf-8"
    )
    with pytest.raises(ValidationError):
        Settings(_env_file=env_file)
