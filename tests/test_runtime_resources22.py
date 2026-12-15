"""Offline runtime boundaries; no Redis, Docker, DB or model operations."""

from pathlib import Path
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from datapilot import runtime_resources as runtime
from datapilot.semantic.errors import SemanticError


def settings(tmp_path, database="datapilot_test"):
    return SimpleNamespace(
        data_dir=tmp_path.resolve(),
        runtime_redis_port=56381,
        database_url=SecretStr(f"postgresql+psycopg://datapilot_app:fake@localhost/{database}"),
    )


def test_client_is_lazy_loopback_bounded_and_uses_only_role(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(
        runtime, "load_password", lambda config, *, role: calls.append(role) or "fake"
    )
    client = runtime.new_client(settings(tmp_path), role="governance")
    config = client.connection_pool.connection_kwargs
    assert calls == ["governance"]
    assert config["host"] == "127.0.0.1" and config["db"] == 0
    assert config["port"] == 56381 and config["username"] == "datapilot_governance"
    assert config["socket_timeout"] == config["socket_connect_timeout"] == 0.3
    assert config["decode_responses"] is False
    assert config["retry"].get_retries() == 0
    client.close()


@pytest.mark.parametrize("role", ["queue", "admin", "recovery", "../governance"])
def test_unknown_roles_never_read_files(role, monkeypatch, tmp_path):
    monkeypatch.setattr(runtime, "_read_runtime_file", lambda *a, **k: pytest.fail("read"))
    with pytest.raises(SemanticError, match="运行资源凭据"):
        runtime.load_password(settings(tmp_path), role=role)


def test_mcp_cache_role_rejects_governance_ops_and_their_namespaces(monkeypatch, tmp_path):
    monkeypatch.setenv("DATAPILOT_RUNTIME_ROLE", "cache")
    for role in ("governance", "ops"):
        with pytest.raises(SemanticError):
            runtime.new_client(settings(tmp_path), role=role)
        with pytest.raises(SemanticError):
            runtime.load_password(settings(tmp_path), role=role)
        with pytest.raises(SemanticError):
            runtime.namespace(settings(tmp_path), role=role)
    for name in ("recovery.key", "redis-runtime-ops-password.txt", "redis-governance-password.txt"):
        with pytest.raises(SemanticError):
            runtime._read_runtime_file(settings(tmp_path), name, limit=128)


def test_mcp_database_fallback_and_prod_test_namespaces(tmp_path):
    assert runtime.namespace(settings(tmp_path)) == "datapilot:query-cache:v1:datapilot_test:"
    assert runtime.namespace(settings(tmp_path, "datapilot")) != runtime.namespace(
        settings(tmp_path)
    )
    config = settings(tmp_path)
    config.analytics_database_url = SecretStr(
        "postgresql+psycopg://reader:fake@localhost/analytics"
    )
    assert runtime.namespace(config) == "datapilot:query-cache:v1:analytics:"
    assert runtime.namespace(config, role="governance", analytics=False).endswith(
        ":datapilot_test:"
    )


@pytest.mark.parametrize("database", ["", "foo:bar", "../datapilot", "x" * 64])
def test_bad_database_namespace_is_sanitized(tmp_path, database):
    with pytest.raises(SemanticError) as caught:
        runtime.namespace(settings(tmp_path, database))
    assert "fake" not in str(caught.value)


@pytest.mark.parametrize("port", [True, 0, 65536, "56381"])
def test_invalid_ports_fail_before_secret_read(monkeypatch, tmp_path, port):
    config = settings(tmp_path)
    config.runtime_redis_port = port
    monkeypatch.setattr(runtime, "load_password", lambda *a, **k: pytest.fail("read"))
    with pytest.raises(SemanticError):
        runtime.new_client(config)


def test_fixed_filename_and_sanitized_errors(monkeypatch, tmp_path):
    called = []

    def fake_read(config, name, *, limit):
        called.append((name, limit))
        raise OSError("a-private-value")

    monkeypatch.setattr(runtime, "_read_runtime_file", fake_read)
    with pytest.raises(SemanticError) as caught:
        runtime.load_password(settings(tmp_path), role="cache")
    assert called == [("redis-cache-password.txt", 128)]
    assert "a-private-value" not in str(caught.value)
    assert caught.value.__cause__ is None


def test_cache_key_is_distinct_fixed_file(monkeypatch, tmp_path):
    from cryptography.fernet import Fernet

    raw = Fernet.generate_key()
    called = []

    def fake_read(config, name, *, limit):
        called.append((name, limit))
        return raw

    monkeypatch.setattr(runtime, "_read_runtime_file", fake_read)
    assert runtime.load_cache_key(settings(tmp_path)) == raw
    assert called == [("query-cache.key", 44)]


def test_preparation_idempotence_acl_and_original_files(monkeypatch, tmp_path):
    # In-memory private IO: do not create actual secret files, even test secrets.
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "prepare_runtime22", Path(__file__).resolve().parents[1] / "scripts/prepare_runtime22.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    files = {}

    class MemoryPath:
        def __init__(self, name):
            self.name = name

        def exists(self):
            return self.name in files

    monkeypatch.setattr(module, "_private_path", lambda root, name, **k: MemoryPath(name))
    monkeypatch.setattr(module, "_validate_private_file", lambda path: None)
    monkeypatch.setattr(module, "_read_private", lambda path, **k: files[path.name])
    monkeypatch.setattr(
        module, "_write_private_new", lambda path, raw: files.update({path.name: raw})
    )
    monkeypatch.setattr(
        module,
        "load_password",
        lambda config, *, role: files[runtime._ROLES[role][1]].decode("ascii"),
    )
    monkeypatch.setattr(module, "load_cache_key", lambda config: files["query-cache.key"])
    config = settings(tmp_path)
    first = module.prepare(config)
    saved = dict(files)
    second = module.prepare(config)
    assert len(first["created"]) == 5 and second["created"] == [] and files == saved
    acl = files["redis-runtime.acl"].decode("ascii")
    assert "~datapilot:query-cache:v1:*" in acl
    assert "~datapilot:governance:v1:*" in acl
    cache_line = next(line for line in acl.splitlines() if line.startswith("user datapilot_cache "))
    assert "+eval" not in cache_line and "+del" not in cache_line and "+pttl" not in cache_line
    assert "+get +set" in cache_line
    assert "+flush" not in acl and "+config" not in acl and "+@" not in acl
    assert "redis.acl" not in files and "recovery.key" not in files
    files["redis-runtime.acl"] = b"changed"
    with pytest.raises(ValueError, match="differs"):
        module.prepare(config)
    assert files["redis-runtime.acl"] == b"changed"


@pytest.mark.parametrize("case", ["original", "already_tight", "unknown", "bad_backup"])
def test_explicit_acl_tightening_only_exact_original(monkeypatch, tmp_path, case):
    """In-memory filesystem proves backup, replacement and rejection without credentials."""
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "prepare_runtime22_tighten",
        Path(__file__).resolve().parents[1] / "scripts/prepare_runtime22.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "load_password", lambda config, *, role: "fake-password-" + role)
    expected = module.expected_acl(None)
    original = module.expected_acl(None, _original_cache_permissions=True)
    files = {"redis-runtime.acl": expected if case == "already_tight" else original}
    if case == "unknown":
        files["redis-runtime.acl"] = b"unknown-operator-acl"
    if case == "bad_backup":
        files["redis-runtime-before-tighten22.acl"] = b"unknown-backup"
    writes, replacements = [], []

    class MemoryPath:
        def __init__(self, name):
            self.name = name

        def exists(self):
            return self.name in files

        def unlink(self):
            del files[self.name]

    def write(path, raw):
        assert path.name not in files
        files[path.name] = raw
        writes.append(path.name)

    def replace(source, target):
        replacements.append((source.name, target.name))
        files[target.name] = files.pop(source.name)

    monkeypatch.setattr(module, "_private_path", lambda root, name: MemoryPath(name))
    monkeypatch.setattr(module, "_read_private", lambda path, **kwargs: files[path.name])
    monkeypatch.setattr(module, "_validate_private_file", lambda path: None)
    monkeypatch.setattr(module, "_write_private_new", write)
    monkeypatch.setattr(module.os, "replace", replace)
    path = MemoryPath("redis-runtime.acl")
    if case in {"unknown", "bad_backup"}:
        before = dict(files)
        with pytest.raises(ValueError):
            module._tighten_cache_acl(None, tmp_path, path, expected)
        assert files == before and not replacements and not writes
    else:
        changed = module._tighten_cache_acl(None, tmp_path, path, expected)
        assert changed == (case == "original")
        assert files["redis-runtime.acl"] == expected
        assert len(replacements) == (case == "original")
        if changed:
            assert files["redis-runtime-before-tighten22.acl"] == original
        assert module._tighten_cache_acl(None, tmp_path, path, expected) is False
