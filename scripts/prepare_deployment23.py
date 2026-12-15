"""Export only app/reader credentials into this project's private D-drive storage.

This command starts no service, performs no network IO, never edits .env and
never rotates or repairs existing secrets. It must run before the app profile.
"""

import hmac
import json
import re
from pathlib import Path

from datapilot.config import Settings
from datapilot.recovery.crypto import _private_path, _read_private, _root
from datapilot.runtime_resources import _validate_private_file, _write_private_new

PROJECT_ROOT = Path(__file__).resolve().parents[1]
REQUIRED_SECRETS = (
    "model-local.json",
    "recovery.key",
    "redis-password.txt",
    "redis-cache-password.txt",
    "redis-governance-password.txt",
    "query-cache.key",
)
PERSISTENT_DIRECTORIES = ("reports", "charts", "logs", "datasets", "verification")


def prepare(settings):
    root = _root(settings.data_dir)
    deployment = root / "deployment"
    _root(deployment)
    # Validate all sources and existing outputs before creating any new file.
    source = _private_path(root, "db-local.json")
    record = json.loads(_read_private(source, limit=8192))
    if set(record) != {"port", "passwords"} or set(record["passwords"]) != {
        "admin",
        "owner",
        "ingest",
        "reader",
        "app",
    }:
        raise ValueError("Unexpected local role record")
    exports = {}
    for role in ("app", "reader"):
        password = record["passwords"][role]
        if (
            not isinstance(password, str)
            or re.fullmatch(r"[A-Za-z0-9_-]{32,128}", password) is None
        ):
            raise ValueError("Invalid designated role credential")
        exports[f"postgres-{role}.txt"] = password.encode("ascii")
    for name in REQUIRED_SECRETS:
        _read_private(_private_path(root, name), limit=16384)
    paths = {name: _private_path(deployment, name) for name in exports}
    for name, path in paths.items():
        if path.exists():
            _validate_private_file(path)
            if not hmac.compare_digest(_read_private(path, limit=128), exports[name]):
                raise ValueError("Existing deployment credential differs; refusing rotation")
    directories = [root / name for name in PERSISTENT_DIRECTORIES]
    for directory in directories:
        if directory.resolve() != directory or (directory.exists() and not directory.is_dir()):
            raise ValueError("Persistent directory resolves outside its designated path")
    deployment.mkdir(mode=0o700, exist_ok=True)
    _private_path(deployment, "postgres-app.txt", create_directory=True)
    created = []
    for name, path in paths.items():
        if not path.exists():
            _write_private_new(path, exports[name])
            created.append(name)
    for directory in directories:
        directory.mkdir(mode=0o750, exist_ok=True)
    return {
        "status": "prepared",
        "created": created,
        "persistent_directories": list(PERSISTENT_DIRECTORIES),
        "credential_roles": ["app", "reader"],
        "credentials_printed": False,
        "environment_changed": False,
        "services_started": False,
    }


def main():
    if Path.cwd().resolve() != PROJECT_ROOT:
        raise SystemExit("Run from the DataPilot project root")
    try:
        print(json.dumps(prepare(Settings()), ensure_ascii=False))
    except Exception:
        print(json.dumps({"status": "failed", "code": "deployment_preparation_failed"}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
