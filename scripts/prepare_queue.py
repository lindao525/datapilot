"""Prepare local queue credentials exclusively; never rotate an existing credential."""

import hashlib
import json
import os
import secrets

from dotenv import set_key

from datapilot.config import Settings
from datapilot.recovery.crypto import _private_path, _read_private, _root
from datapilot.tasks.config import load_password


def write_new(path, raw):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)


def prepare(settings):
    root = _root(settings.data_dir)
    created = []
    for operations, name in ((False, "redis-password.txt"), (True, "redis-ops-password.txt")):
        path = _private_path(root, name, create_directory=True)
        if not path.exists():
            write_new(path, secrets.token_urlsafe(48).encode("ascii"))
            created.append(name)
        load_password(settings, operations=operations)
    queue_sha = hashlib.sha256(load_password(settings).encode("ascii")).hexdigest()
    ops_sha = hashlib.sha256(load_password(settings, operations=True).encode("ascii")).hexdigest()
    keys = "~datapilot:tasks:v1:datapilot ~datapilot:tasks:v1:datapilot_test"
    acl = (
        "user default off\n"
        f"user datapilot_queue on #{queue_sha} {keys} -@all "
        "+ping +type +client|setinfo +client|setname +xadd +xreadgroup "
        "+xautoclaim +xack +xgroup|create\n"
        f"user datapilot_ops on #{ops_sha} {keys} -@all "
        "+ping +client|setinfo +client|setname +info +config|get +xlen +xpending "
        "+xrange +xinfo +acl|whoami +acl|dryrun "
        "(~datapilot:tasks:v1:datapilot_test +del +xgroup|destroy)\n"
    ).encode("ascii")
    path = _private_path(root, "redis.acl")
    if path.exists():
        if _read_private(path) != acl:
            raise RuntimeError("Existing Redis ACL differs; inspect explicitly before changing it")
    else:
        write_new(path, acl)
        created.append("redis.acl")
    log_dir = root / "redis/log"
    if not log_dir.resolve().is_relative_to(root):
        raise ValueError
    log_dir.mkdir(parents=True, exist_ok=True)
    return {"status": "prepared", "created": created, "redis_port": settings.redis_port}


if __name__ == "__main__":
    try:
        settings = Settings()
        result = prepare(settings)
        set_key(".env", "DATAPILOT_QUEUE_ENABLED", "true")
        print(json.dumps(result))
    except Exception:
        print(json.dumps({"status": "failed", "code": "queue_preparation_failed"}))
        raise SystemExit(1) from None
