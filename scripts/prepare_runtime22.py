"""Explicit, idempotent preparation for the separate lesson 22 runtime Redis.

No services are started and no .env is changed. Existing credentials and keys
are never rewritten. One explicit ACL tightening accepts only the exact original
lesson 22 ACL, saves a private backup and replaces that ACL atomically.
"""

import argparse
import hashlib
import json
import os
import secrets
from uuid import uuid4

from datapilot.config import Settings
from datapilot.recovery.crypto import _private_path, _read_private, _root
from datapilot.runtime_resources import (
    _validate_private_file,
    _write_private_new,
    generate_cache_key,
    load_cache_key,
    load_password,
)


def expected_acl(settings, *, _original_cache_permissions=False):
    hashes = {
        role: hashlib.sha256(load_password(settings, role=role).encode("ascii")).hexdigest()
        for role in ("cache", "governance", "ops")
    }
    clients = "+ping +client|setinfo +client|setname"
    cache_commands = "+get +set"
    if _original_cache_permissions:
        cache_commands += " +del +pttl +ttl +eval"
    return (
        "user default off\n"
        f"user datapilot_cache on #{hashes['cache']} "
        "~datapilot:query-cache:v1:* -@all "
        f"{clients} {cache_commands}\n"
        f"user datapilot_governance on #{hashes['governance']} "
        "~datapilot:governance:v1:* -@all "
        f"{clients} +eval +time +hmget +hset +pexpire\n"
        f"user datapilot_runtime_ops on #{hashes['ops']} -@all "
        f"{clients} +info +acl|whoami +acl|dryrun\n"
    ).encode("ascii")


def _tighten_cache_acl(settings, root, acl_path, expected):
    """Explicit one-way upgrade of this turn's unstarted runtime ACL only."""
    actual = _read_private(acl_path, limit=4096)
    if actual == expected:
        return False
    original = expected_acl(settings, _original_cache_permissions=True)
    if actual != original:
        raise ValueError("Runtime ACL does not match the exact supported original ACL")
    backup = _private_path(root, "redis-runtime-before-tighten22.acl")
    if backup.exists():
        _validate_private_file(backup)
        if _read_private(backup, limit=4096) != original:
            raise ValueError("Existing runtime ACL backup differs")
    else:
        _write_private_new(backup, original)
    temporary = _private_path(root, f"redis-runtime-tighten22-{uuid4().hex}.tmp")
    try:
        _write_private_new(temporary, expected)
        # Refuse replacement if the operator changed the original while the
        # protected backup/temp were being created. Password/key files untouched.
        _validate_private_file(acl_path)
        if _read_private(acl_path, limit=4096) != original:
            raise ValueError("Runtime ACL changed during explicit tightening")
        os.replace(temporary, acl_path)
        _validate_private_file(acl_path)
    finally:
        if temporary.exists():
            temporary.unlink()
    return True


def prepare(settings, *, tighten_cache_acl=False):
    root = _root(settings.data_dir)
    specifications = (
        ("redis-cache-password.txt", lambda: secrets.token_urlsafe(48).encode("ascii")),
        ("redis-governance-password.txt", lambda: secrets.token_urlsafe(48).encode("ascii")),
        ("redis-runtime-ops-password.txt", lambda: secrets.token_urlsafe(48).encode("ascii")),
        ("query-cache.key", generate_cache_key),
    )
    # Validate every existing runtime file before creating anything else. This
    # detects accidental public ACLs without silently broadening/narrowing them.
    paths = {name: _private_path(root, name, create_directory=True) for name, _ in specifications}
    acl_path = _private_path(root, "redis-runtime.acl")
    for path in (*paths.values(), acl_path):
        if path.exists():
            _validate_private_file(path)
    for role, name in (
        ("cache", "redis-cache-password.txt"),
        ("governance", "redis-governance-password.txt"),
        ("ops", "redis-runtime-ops-password.txt"),
    ):
        if paths[name].exists():
            load_password(settings, role=role)
    if paths["query-cache.key"].exists():
        load_cache_key(settings)
    if acl_path.exists() and any(not path.exists() for path in paths.values()):
        raise ValueError("Existing ACL requires all original runtime credentials")
    created = []
    for name, factory in specifications:
        if not paths[name].exists():
            _write_private_new(paths[name], factory())
            created.append(name)
    acl = expected_acl(settings)
    tightened = False
    if acl_path.exists():
        if tighten_cache_acl:
            tightened = _tighten_cache_acl(settings, root, acl_path, acl)
        if _read_private(acl_path, limit=4096) != acl:
            raise ValueError("Existing runtime ACL differs; explicit review is required")
    else:
        _write_private_new(acl_path, acl)
        created.append(acl_path.name)
    log_dir = root / "redis-runtime" / "log"
    if log_dir.resolve() != log_dir or not log_dir.resolve().is_relative_to(root):
        raise ValueError("Runtime persistence path is unsafe")
    log_dir.mkdir(parents=True, exist_ok=True)
    return {
        "status": "prepared",
        "created": created,
        "runtime_redis_port": getattr(settings, "runtime_redis_port", 56381),
        "persistence_dir": str(log_dir.parent),
        "credentials_printed": False,
        "environment_changed": False,
        "cache_acl_tightened": tightened,
    }


def main():
    parser = argparse.ArgumentParser(description="Prepare isolated lesson 22 runtime Redis")
    parser.add_argument(
        "--tighten-cache-acl",
        action="store_true",
        help="Explicitly tighten only the exact original lesson 22 cache ACL, with private backup",
    )
    args = parser.parse_args()
    try:
        print(
            json.dumps(
                prepare(Settings(), tighten_cache_acl=args.tighten_cache_acl), ensure_ascii=False
            )
        )
    except Exception:
        print(json.dumps({"status": "failed", "code": "runtime_preparation_failed"}))
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
