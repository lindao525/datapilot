"""Readiness from actual worker outbox progress, without credentials or model IO."""

import json
import os
import time
from pathlib import Path
from uuid import UUID

HEARTBEAT_NAME = "worker-heartbeat.json"
MAX_HEARTBEAT_AGE = 30


def heartbeat_path(settings):
    return settings.data_dir / "logs" / HEARTBEAT_NAME


def write_heartbeat(path, worker_id):
    content = json.dumps(
        {"pid": os.getpid(), "worker_id": worker_id, "published_at": time.time()},
        separators=(",", ":"),
    )
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        stream.write(content)
    os.replace(temporary, path)


def worker_healthy(path, *, now=None):
    try:
        if path.is_symlink() or path.is_junction() or path.stat().st_size > 1024:
            return False
        record = json.loads(path.read_bytes())
        if set(record) != {"pid", "worker_id", "published_at"}:
            return False
        if type(record["pid"]) is not int or record["pid"] <= 0:
            return False
        if (
            type(record["worker_id"]) is not str
            or str(UUID(record["worker_id"])) != record["worker_id"]
        ):
            return False
        if type(record["published_at"]) not in {int, float}:
            return False
        age = (time.time() if now is None else now) - record["published_at"]
        return 0 <= age <= MAX_HEARTBEAT_AGE
    except (OSError, ValueError, TypeError, KeyError):
        return False


def api_healthy():
    from urllib.request import urlopen

    try:
        with urlopen("http://127.0.0.1:8000/health/ready", timeout=3) as response:
            record = json.loads(response.read(4096))
        return record.get("status") == "ready" and record.get("checks") == {
            "storage": "ok",
            "postgresql": "ok",
        }
    except (OSError, ValueError):
        return False


def deployed_worker_healthy():
    return worker_healthy(Path("/app/data/logs") / HEARTBEAT_NAME)
