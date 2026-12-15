"""Authenticated, context-bound JSON recovery data; no secret values in public errors."""

import base64
import hashlib
import json
import math
import os
import stat
from pathlib import Path

from cryptography.fernet import Fernet

from datapilot.semantic.errors import SemanticError

MAX_PLAINTEXT_BYTES = 1024 * 1024
MAX_TOKEN_BYTES = 4 * ((MAX_PLAINTEXT_BYTES + 75) // 3 + 1)
_ROLES = {"admin", "owner", "ingest", "reader", "app"}


def _error(code, message, *, status=422):
    return SemanticError(code, message, status=status)


def _validate_json(value):
    """Accept JSON builtins only, including dictionary keys; reject cycles and NaN."""
    active = set()

    def visit(item, depth):
        if depth > 100:
            raise ValueError
        kind = type(item)
        if item is None or kind in (str, bool, int):
            return
        if kind is float:
            if not math.isfinite(item):
                raise ValueError
            return
        if kind not in (dict, list) or id(item) in active:
            raise ValueError
        active.add(id(item))
        if kind is dict:
            if any(type(key) is not str for key in item):
                raise ValueError
            for child in item.values():
                visit(child, depth + 1)
        else:
            for child in item:
                visit(child, depth + 1)
        active.remove(id(item))

    visit(value, 0)


def _encode(value):
    try:
        _validate_json(value)
        raw = json.dumps(
            value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        if len(raw) > MAX_PLAINTEXT_BYTES:
            raise ValueError
        return raw
    except Exception:
        raise _error("recovery_invalid_payload", "恢复数据必须为上限以内的严格 JSON") from None


def _decode(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError

    if len(raw) > MAX_PLAINTEXT_BYTES:
        raise ValueError
    result = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)
    _validate_json(result)
    return result


def _root(data_dir, *, create=False):
    root = Path(data_dir)
    if (
        not root.is_absolute()
        or root.resolve() != root
        or root == Path(root.anchor)
        or (os.name == "nt" and root.drive.upper() != "D:")
    ):
        raise ValueError
    if create:
        root.mkdir(parents=True, exist_ok=True)
    if root.exists() and not root.is_dir():
        raise ValueError
    return root


def _private_path(root, name, *, create_directory=False):
    directory = root / "secrets"
    if (
        directory.is_symlink()
        or directory.is_junction()
        or directory.resolve() != directory
        or directory.resolve().parent != root
    ):
        raise ValueError
    if create_directory:
        directory.mkdir(mode=0o700, exist_ok=True)
    if directory.exists() and not directory.is_dir():
        raise ValueError
    path = directory / name
    if (
        path.is_symlink()
        or path.is_junction()
        or path.resolve() != path
        or path.resolve().parent != directory
    ):
        raise ValueError
    return path


def _read_private(path, *, limit=MAX_PLAINTEXT_BYTES):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise ValueError
        raw = source.read(limit + 1)
        if len(raw) > limit or not os.path.samestat(metadata, path.stat()):
            raise ValueError
        if path.is_symlink() or path.is_junction() or path.resolve() != path:
            raise ValueError
        return raw


def _key(raw):
    decoded = base64.b64decode(raw, altchars=b"-_", validate=True)
    if len(raw) != 44 or len(decoded) != 32 or base64.urlsafe_b64encode(decoded) != raw:
        raise ValueError
    return Fernet(raw)


class Vault:
    """Read an existing key only. Key creation requires the explicit prepare operation."""

    def __init__(self, data_dir):
        try:
            self._path = _private_path(_root(data_dir), "recovery.key")
            raw = _read_private(self._path, limit=44)
            self._fernet = _key(raw)
            self.key_id = hashlib.sha256(raw).hexdigest()
        except Exception:
            raise _error(
                "recovery_key_unavailable", "恢复密钥缺失、无效或存储边界不安全", status=503
            ) from None

    @classmethod
    def prepare(cls, data_dir):
        """Create once with exclusive OS creation; never repair or replace an existing key."""
        try:
            path = _private_path(
                _root(data_dir, create=True), "recovery.key", create_directory=True
            )
            if path.exists():
                raise FileExistsError
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            with os.fdopen(os.open(path, flags, 0o600), "wb") as target:
                target.write(Fernet.generate_key())
                target.flush()
                os.fsync(target.fileno())
        except FileExistsError:
            raise _error(
                "recovery_key_exists", "恢复密钥文件已存在，拒绝覆盖或轮换", status=409
            ) from None
        except Exception:
            raise _error(
                "recovery_key_unavailable", "恢复密钥初始化失败或存储边界不安全", status=503
            ) from None
        return cls(data_dir)

    def seal(self, value, *, binding: dict) -> str:
        if type(binding) is not dict:
            raise _error("recovery_invalid_payload", "恢复数据绑定必须为严格 JSON 对象")
        raw = _encode({"version": 1, "binding": binding, "value": value})
        try:
            return self._fernet.encrypt(raw).decode("ascii")
        except Exception:
            raise _error("recovery_invalid_payload", "恢复数据加密失败") from None

    def open(self, token, *, binding: dict):
        if type(binding) is not dict:
            raise _error("recovery_invalid_payload", "恢复数据绑定必须为严格 JSON 对象")
        expected_binding = _encode(binding)
        try:
            if type(token) is not str or len(token) > MAX_TOKEN_BYTES:
                raise ValueError
            encoded = token.encode("ascii")
            decoded = base64.b64decode(encoded, altchars=b"-_", validate=True)
            if base64.urlsafe_b64encode(decoded) != encoded:
                raise ValueError
            raw = self._fernet.decrypt(encoded)
            envelope = _decode(raw)
            if (
                type(envelope) is not dict
                or set(envelope) != {"version", "binding", "value"}
                or type(envelope["version"]) is not int
                or envelope["version"] != 1
                or type(envelope["binding"]) is not dict
            ):
                raise ValueError
        except Exception:
            raise _error("recovery_invalid_token", "恢复数据认证或格式校验失败") from None
        if _encode(envelope["binding"]) != expected_binding:
            raise _error("recovery_binding_mismatch", "恢复数据与当前任务绑定不一致")
        return envelope["value"]


def prepare(data_dir):
    return Vault.prepare(data_dir)


def guard_input(value, settings):
    """Refuse known project credentials anywhere in JSON keys/values; do no external IO."""
    _encode(value)
    protected = []
    try:
        from sqlalchemy.engine import make_url

        from datapilot.model.settings import ModelCredential
        from datapilot.semantic.catalog import load_catalog, validate_scope
        from datapilot.semantic.models import AccessFile

        root = _root(settings.data_dir)
        db_path = _private_path(root, "db-local.json")
        if db_path.exists():
            record = _decode(_read_private(db_path))
            passwords = record["passwords"]
            if (
                type(passwords) is not dict
                or set(passwords) != _ROLES
                or any(type(item) is not str or len(item) < 32 for item in passwords.values())
                or type(record["port"]) is not int
                or not 1024 <= record["port"] <= 65535
            ):
                raise ValueError
            protected.extend(passwords.values())
        model_path = _private_path(root, "model-local.json")
        if model_path.exists():
            credential = ModelCredential.model_validate(_decode(_read_private(model_path)))
            protected.append(credential.api_key.get_secret_value())
        elif getattr(settings, "model_enabled", False):
            raise ValueError
        access_setting = getattr(settings, "semantic_access_file", None)
        access_paths = [_private_path(root, "semantic-access.json")]
        if access_setting is not None:
            configured = Path(access_setting)
            if configured.parent != root / "secrets":
                raise ValueError
            configured = _private_path(root, configured.name)
            if not configured.exists():
                raise ValueError
            if configured not in access_paths:
                access_paths.append(configured)
        for access_path in access_paths:
            if not access_path.exists():
                continue
            access = AccessFile.model_validate(_decode(_read_private(access_path)))
            tokens, principals = set(), set()
            for record in access.principals:
                secret = record.token.get_secret_value()
                if len(secret) < 32 or secret in tokens or record.scope.principal_id in principals:
                    raise ValueError
                validate_scope(record.scope, load_catalog())
                tokens.add(secret)
                principals.add(record.scope.principal_id)
            protected.extend(tokens)
        recovery_path = _private_path(root, "recovery.key")
        if recovery_path.exists():
            raw = _read_private(recovery_path, limit=44)
            _key(raw)
            protected.append(raw.decode("ascii"))
        for operations, name in ((False, "redis-password.txt"), (True, "redis-ops-password.txt")):
            if _private_path(root, name).exists():
                from datapilot.tasks.config import load_password

                protected.append(load_password(settings, operations=operations))
        from datapilot.runtime_resources import load_cache_key
        from datapilot.runtime_resources import load_password as load_runtime_password

        for role, name in (
            ("cache", "redis-cache-password.txt"),
            ("governance", "redis-governance-password.txt"),
            ("ops", "redis-runtime-ops-password.txt"),
        ):
            if _private_path(root, name).exists():
                protected.append(load_runtime_password(settings, role=role))
        if _private_path(root, "query-cache.key").exists():
            protected.append(load_cache_key(settings).decode("ascii"))
        for field in ("database_url", "analytics_database_url"):
            secret_value = getattr(settings, field, None)
            if secret_value is not None:
                dsn = secret_value.get_secret_value()
                url = make_url(dsn)
                if not url.password:
                    raise ValueError
                protected.extend([dsn, url.password])
    except Exception:
        raise _error(
            "recovery_guard_unavailable", "本项目私有凭据保护配置无效", status=503
        ) from None
    pending = [value]
    while pending:
        item = pending.pop()
        if type(item) is str:
            if any(secret and secret in item for secret in protected):
                raise _error("recovery_sensitive_input", "输入包含本项目私有凭据，拒绝保存")
        elif type(item) is dict:
            pending.extend(item.keys())
            pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
