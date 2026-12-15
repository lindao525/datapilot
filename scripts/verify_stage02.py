"""Repeatable real-process smoke checks; all output stays under project data/."""

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from importlib.metadata import version
from pathlib import Path
from urllib.error import URLError
from urllib.request import urlopen

from datapilot.config import Settings
from datapilot.storage import initialize_storage

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_ROOT = PROJECT_ROOT / "data"
RECORD_DIR = DATA_ROOT / "verification"


def command_output(command: list[str], *, timeout: int = 20) -> str:
    result = subprocess.run(
        command,
        cwd=PROJECT_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=True,
    )
    return result.stdout.strip()


def request_json(url: str) -> dict:
    with urlopen(url, timeout=2) as response:
        if response.status != 200:
            raise AssertionError(f"Unexpected HTTP status: {response.status}")
        return json.load(response)


def smoke_checks() -> dict:
    RECORD_DIR.mkdir(parents=True, exist_ok=True)
    smoke_dir = RECORD_DIR / "02-process-cases"
    smoke_dir.mkdir(exist_ok=True)
    temp_dir = DATA_ROOT / "tmp"
    temp_dir.mkdir(exist_ok=True)
    # Do not copy or print DATAPILOT secrets from the developer's environment.
    clean_env = {
        key: value for key, value in os.environ.items() if not key.upper().startswith("DATAPILOT_")
    }
    clean_env.update(TEMP=str(temp_dir), TMP=str(temp_dir), PYTHONUTF8="1")
    clean_env["DATAPILOT_DATABASE_ENABLED"] = "false"  # Preserve the course-02 scope.
    invalid_cases = {
        "missing_data_dir": {},
        "relative_data_dir": {"DATAPILOT_DATA_DIR": "data"},
        "invalid_port": {"DATAPILOT_DATA_DIR": str(DATA_ROOT), "DATAPILOT_PORT": "0"},
    }
    if os.name == "nt":
        invalid_cases["outside_drive_d"] = {"DATAPILOT_DATA_DIR": "C:/datapilot/data"}
    case_results = {}
    for name, overrides in invalid_cases.items():
        result = subprocess.run(
            [sys.executable, "-m", "datapilot.cli"],
            cwd=smoke_dir,
            env=clean_env | overrides,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=15,
            check=False,
        )
        if result.returncode != 2 or "configuration invalid" not in result.stderr:
            raise AssertionError(f"Invalid configuration did not fail safely: {name}")
        case_results[name] = {"exit_code": result.returncode, "result": "passed"}

    settings = Settings(data_dir=DATA_ROOT, _env_file=None)
    storage_paths = initialize_storage(settings.data_dir)
    with socket.socket() as listener:
        try:
            listener.bind(("127.0.0.1", 8000))
        except OSError:
            listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    base_url = f"http://127.0.0.1:{port}"
    server_env = clean_env | {
        "DATAPILOT_DATA_DIR": str(settings.data_dir),
        "DATAPILOT_PORT": str(port),
        "DATAPILOT_HOST": "127.0.0.1",
    }
    with (RECORD_DIR / "02-server.stdout.log").open("w", encoding="utf-8") as stdout:
        with (RECORD_DIR / "02-server.stderr.log").open("w", encoding="utf-8") as stderr:
            process = subprocess.Popen(
                [sys.executable, "-m", "datapilot.cli"],
                cwd=PROJECT_ROOT,
                env=server_env,
                stdout=stdout,
                stderr=stderr,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            try:
                deadline = time.monotonic() + 20
                while True:
                    if process.poll() is not None:
                        raise AssertionError("HTTP server exited before it became available")
                    try:
                        live = request_json(f"{base_url}/health/live")
                        break
                    except (URLError, TimeoutError):
                        if time.monotonic() >= deadline:
                            raise AssertionError("HTTP server startup timed out") from None
                        time.sleep(0.2)
                if live["status"] != "alive" or live["service"] != "datapilot":
                    raise AssertionError("Unexpected liveness response")
                ready = request_json(f"{base_url}/health/ready")
                if ready != {
                    "status": "ready",
                    "service": "datapilot",
                    "checks": {"storage": "ok"},
                }:
                    raise AssertionError("Unexpected readiness response")
                schema = request_json(f"{base_url}/openapi.json")
                if not {"/health/live", "/health/ready"} <= set(schema["paths"]):
                    raise AssertionError("Unexpected API paths")
                with urlopen(f"{base_url}/docs", timeout=2) as response:
                    docs_status = response.status
                    if docs_status != 200 or b"swagger-ui" not in response.read():
                        raise AssertionError("API documentation response failed")
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
    log_path = storage_paths["logs"] / "api.log"
    if not log_path.is_file() or "Application startup completed" not in log_path.read_text(
        encoding="utf-8"
    ):
        raise AssertionError("Application log not persisted")
    return {
        "result": "passed",
        "tested_base_url": base_url,
        "verification_server_stopped": process.poll() is not None,
        "liveness": live,
        "readiness": ready,
        "docs_http_status": docs_status,
        "invalid_configuration_cases": case_results,
        "resolved_data_root": str(settings.data_dir),
        "resolved_storage_paths": {name: str(path) for name, path in storage_paths.items()},
        "application_log": str(log_path),
        "note": "HTTP smoke only; docs external assets, DB, Redis and models are not tested",
    }


def main() -> None:
    if Path.cwd().resolve() != PROJECT_ROOT:
        raise SystemExit("Run from the DataPilot project root")
    record = {
        "checked_at_utc": datetime.now(UTC).isoformat(),
        "python": sys.version,
        "python_executable": sys.executable,
        "tools": {
            "uv": command_output(["uv", "--version"]),
            "git": command_output(["git", "--version"]),
            "docker": command_output(["docker", "--version"]),
            "compose": command_output(["docker", "compose", "version"]),
            "docker_engine": command_output(["docker", "info", "--format", "{{.ServerVersion}}"]),
        },
        "packages": {
            name: version(name)
            for name in (
                "datapilot",
                "fastapi",
                "uvicorn",
                "pydantic",
                "pydantic-settings",
                "httpx2",
                "pytest",
                "ruff",
            )
        },
        "free_bytes_on_project_drive": shutil.disk_usage(PROJECT_ROOT).free,
        "http_smoke": smoke_checks(),
    }
    record_path = RECORD_DIR / "02-environment-and-http.json"
    record_path.write_text(
        json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Stage 02 environment and HTTP verification passed: {record_path}")


if __name__ == "__main__":
    main()
