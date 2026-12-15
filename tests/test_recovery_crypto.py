"""Recovery encryption uses fake secrets and temporary D-drive files only."""

import hashlib
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.fernet import Fernet
from pydantic import SecretStr

from datapilot.recovery.crypto import MAX_PLAINTEXT_BYTES, Vault, guard_input, prepare
from datapilot.semantic.catalog import CURRENT_VERSION
from datapilot.semantic.errors import SemanticError

BINDING = {"task_id": "fake-task", "principal_id": "fake-principal", "kind": "input"}
MODEL_SECRET = "fake-model-secret-" + "x" * 32
ACCESS_SECRET = "fake-access-secret-" + "y" * 32


@pytest.fixture
def vault(tmp_path):
    return prepare(tmp_path)


def assert_error(code, call):
    with pytest.raises(SemanticError) as caught:
        call()
    assert caught.value.code == code
    assert caught.value.details == {}
    assert caught.value.__suppress_context__ or caught.value.__context__ is None
    return caught.value


def settings(tmp_path, **changes):
    return SimpleNamespace(data_dir=tmp_path, **changes)


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value), encoding="utf-8")


def access_record():
    return {
        "principals": [
            {
                "token": ACCESS_SECRET,
                "scope": {
                    "principal_id": "fake-principal",
                    "label": "测试",
                    "org_id": "org_reference",
                    "metric_ids": ["net_sales"],
                    "dimension_ids": ["channel"],
                },
            }
        ]
    }


def test_round_trip_json_unicode_and_random_iv(vault):
    value = {"question": "分析 2026 年销售额", "items": [None, True, 3, 4.5]}
    first = vault.seal(value, binding=BINDING)
    second = vault.seal(value, binding=BINDING)
    assert first != second
    assert "销售额" not in first
    assert vault.open(first, binding=BINDING) == value
    assert vault.open(second, binding=dict(reversed(list(BINDING.items())))) == value
    assert len(vault.key_id) == 64
    assert "fake-task" not in repr(vault)


def test_key_id_is_public_digest_and_reload_is_read_only(tmp_path, vault):
    key_path = tmp_path / "secrets/recovery.key"
    key = key_path.read_bytes()
    assert vault.key_id == hashlib.sha256(key).hexdigest()
    assert Vault(tmp_path).key_id == vault.key_id
    assert_error("recovery_key_exists", lambda: Vault.prepare(tmp_path))
    assert key_path.read_bytes() == key


def test_missing_key_is_not_generated(tmp_path):
    assert_error("recovery_key_unavailable", lambda: Vault(tmp_path))
    assert not (tmp_path / "secrets").exists()


def test_concurrent_prepare_has_exactly_one_successful_creator(tmp_path):
    def attempt():
        try:
            return prepare(tmp_path).key_id
        except SemanticError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: attempt(), range(2)))
    assert results.count("recovery_key_exists") == 1
    assert Vault(tmp_path).key_id in results


def test_hard_link_key_is_rejected(tmp_path):
    private = tmp_path / "secrets"
    private.mkdir()
    source = tmp_path / "fake-key"
    source.write_bytes(Fernet.generate_key())
    os.link(source, private / "recovery.key")
    assert_error("recovery_key_unavailable", lambda: Vault(tmp_path))
    assert_error("recovery_guard_unavailable", lambda: guard_input({}, settings(tmp_path)))


def test_key_directory_cannot_be_a_key(tmp_path):
    path = tmp_path / "secrets/recovery.key"
    path.mkdir(parents=True)
    assert_error("recovery_key_unavailable", lambda: Vault(tmp_path))
    assert_error("recovery_key_exists", lambda: prepare(tmp_path))


@pytest.mark.parametrize("bad", [b"", b"broken-key", b"A" * 44, Fernet.generate_key() + b"\n"])
def test_bad_existing_key_is_not_replaced(tmp_path, bad):
    directory = tmp_path / "secrets"
    directory.mkdir()
    path = directory / "recovery.key"
    path.write_bytes(bad)
    assert_error("recovery_key_unavailable", lambda: Vault(tmp_path))
    assert_error("recovery_key_exists", lambda: prepare(tmp_path))
    assert path.read_bytes() == bad


def test_tampering_wrong_key_and_binding_are_rejected(tmp_path, vault):
    token = vault.seal({"a": 1}, binding=BINDING)
    changed = token[:40] + ("A" if token[40] != "A" else "B") + token[41:]
    assert_error("recovery_invalid_token", lambda: vault.open(changed, binding=BINDING))
    assert_error(
        "recovery_binding_mismatch",
        lambda: vault.open(token, binding=BINDING | {"task_id": "other-task"}),
    )
    other = prepare(tmp_path / "other")
    assert_error("recovery_invalid_token", lambda: other.open(token, binding=BINDING))


def test_noncanonical_base64_token_is_rejected(vault):
    token = vault.seal({}, binding=BINDING)
    assert_error("recovery_invalid_token", lambda: vault.open(token + " ", binding=BINDING))
    assert_error("recovery_invalid_token", lambda: vault.open(token + "=", binding=BINDING))


def test_binding_comparison_distinguishes_boolean_and_number(vault):
    token = vault.seal({}, binding={"generation": 1})
    assert_error(
        "recovery_binding_mismatch", lambda: vault.open(token, binding={"generation": True})
    )


@pytest.mark.parametrize("value", [float("nan"), float("inf"), {1: "bad"}, (1, 2), object()])
def test_only_strict_json_can_be_encrypted(vault, value):
    assert_error("recovery_invalid_payload", lambda value=value: vault.seal(value, binding=BINDING))


def test_cyclic_deep_and_large_values_are_rejected(vault):
    cycle = []
    cycle.append(cycle)
    deep = []
    for _ in range(102):
        deep = [deep]
    for value in (cycle, deep, "a" * MAX_PLAINTEXT_BYTES):
        assert_error(
            "recovery_invalid_payload", lambda value=value: vault.seal(value, binding=BINDING)
        )
    token = vault.seal("a" * (MAX_PLAINTEXT_BYTES - 200), binding=BINDING)
    assert len(vault.open(token, binding=BINDING)) == MAX_PLAINTEXT_BYTES - 200


def test_size_limit_includes_the_entire_binding_envelope(vault):
    overhead = len(
        json.dumps(
            {"version": 1, "binding": BINDING, "value": ""},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    )
    allowed = "x" * (MAX_PLAINTEXT_BYTES - overhead)
    token = vault.seal(allowed, binding=BINDING)
    assert vault.open(token, binding=BINDING) == allowed
    assert_error("recovery_invalid_payload", lambda: vault.seal(allowed + "x", binding=BINDING))


@pytest.mark.parametrize("binding", [[], {"a": float("nan")}, {1: "bad"}])
def test_bad_binding_is_safe(vault, binding):
    assert_error("recovery_invalid_payload", lambda: vault.seal({}, binding=binding))
    assert_error("recovery_invalid_payload", lambda: vault.open("fake-token", binding=binding))


@pytest.mark.parametrize(
    "token",
    [None, b"fake", "", "密文", "a" * 1_500_000],
    ids=["none", "bytes", "empty", "unicode", "oversize"],
)
def test_bad_tokens_are_safe(vault, token):
    assert_error("recovery_invalid_token", lambda: vault.open(token, binding=BINDING))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"version":1,"binding":{},"value":NaN}',
        b'{"version":1,"binding":{},"value":1,"value":2}',
        b'{"version":true,"binding":{},"value":1}',
        b'{"version":2,"binding":{},"value":1}',
        b'{"version":1,"binding":{},"value":1,"extra":2}',
        b'{"version":1,"binding":[],"value":1}',
        b"not-json",
        b"a" * (MAX_PLAINTEXT_BYTES + 1),
    ],
    ids=[
        "nan",
        "duplicate",
        "bool-version",
        "version",
        "extra",
        "list-binding",
        "garbage",
        "oversize",
    ],
)
def test_authenticated_but_invalid_envelopes_are_rejected(tmp_path, vault, raw):
    test_fernet = Fernet((tmp_path / "secrets/recovery.key").read_bytes())
    token = test_fernet.encrypt(raw).decode("ascii")
    assert_error("recovery_invalid_token", lambda: vault.open(token, binding={}))


def test_path_escape_is_rejected_without_reading_target(tmp_path, monkeypatch):
    original = Path.resolve

    def escaped(path, *args, **kwargs):
        if path.name == "secrets":
            return tmp_path.parent / "outside"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", escaped)
    assert_error("recovery_key_unavailable", lambda: Vault(tmp_path))
    assert_error("recovery_key_unavailable", lambda: prepare(tmp_path))
    assert_error("recovery_guard_unavailable", lambda: guard_input({}, settings(tmp_path)))


def test_key_path_escape_and_guard_optional_file_escape_fail_closed(tmp_path, monkeypatch):
    original = Path.resolve

    def escaped(path, *args, **kwargs):
        if path.name in {"recovery.key", "model-local.json"}:
            return tmp_path.parent / path.name
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", escaped)
    assert_error("recovery_key_unavailable", lambda: prepare(tmp_path))
    assert_error("recovery_guard_unavailable", lambda: guard_input({}, settings(tmp_path)))


def test_guard_allows_business_json_with_optional_missing_configs(tmp_path):
    assert (
        guard_input({"question": "分析销售额", "catalog": CURRENT_VERSION}, settings(tmp_path))
        is None
    )
    assert not (tmp_path / "secrets").exists()


def test_guard_rejects_all_five_database_passwords_in_nested_keys_and_values(tmp_path):
    passwords = {
        role: f"fake-{role}-" + "x" * 32 for role in ("admin", "owner", "ingest", "reader", "app")
    }
    write_json(tmp_path / "secrets/db-local.json", {"port": 55433, "passwords": passwords})
    for password in passwords.values():
        for value in ({"question": ["prefix-" + password]}, {password: "question"}):
            error = assert_error(
                "recovery_sensitive_input",
                lambda value=value: guard_input(value, settings(tmp_path)),
            )
            assert password not in str(error.public())


def test_guard_rejects_model_and_access_secrets(tmp_path):
    write_json(
        tmp_path / "secrets/model-local.json",
        {"host": "https://dashscope.aliyuncs.com", "api_key": MODEL_SECRET},
    )
    write_json(tmp_path / "secrets/semantic-access.json", access_record())
    for secret in (MODEL_SECRET, ACCESS_SECRET):
        error = assert_error(
            "recovery_sensitive_input",
            lambda secret=secret: guard_input({"question": secret}, settings(tmp_path)),
        )
        assert secret not in str(error.public())


def test_guard_checks_configured_access_file_in_addition_to_default(tmp_path):
    target = tmp_path / "secrets/semantic-access-test.json"
    write_json(target, access_record())
    assert_error(
        "recovery_sensitive_input",
        lambda: guard_input(ACCESS_SECRET, settings(tmp_path, semantic_access_file=target)),
    )


def test_guard_checks_dsn_and_decoded_password_for_both_roles(tmp_path):
    password = "fake-password!with-symbols"
    for field in ("database_url", "analytics_database_url"):
        dsn = "postgresql+psycopg://datapilot_app:fake-password%21with-symbols@localhost/test"
        configured = settings(tmp_path, **{field: SecretStr(dsn)})
        for secret in (dsn, password):
            assert_error(
                "recovery_sensitive_input",
                lambda secret=secret, configured=configured: guard_input(secret, configured),
            )


def test_guard_checks_recovery_key(tmp_path, vault):
    fake_key = (tmp_path / "secrets/recovery.key").read_text(encoding="ascii")
    error = assert_error(
        "recovery_sensitive_input", lambda: guard_input({"question": fake_key}, settings(tmp_path))
    )
    assert fake_key not in str(error.public())


@pytest.mark.parametrize(
    "filename",
    ["db-local.json", "model-local.json", "semantic-access.json", "recovery.key"],
)
def test_existing_corrupt_optional_secrets_refuse_all_input(tmp_path, filename):
    directory = tmp_path / "secrets"
    directory.mkdir()
    (directory / filename).write_text("fake-secret-invalid-json", encoding="utf-8")
    error = assert_error(
        "recovery_guard_unavailable",
        lambda: guard_input({"question": "销售额"}, settings(tmp_path)),
    )
    assert "fake-secret-invalid-json" not in str(error.public())


def test_missing_explicitly_configured_credentials_refuse_input(tmp_path):
    for configured in (
        settings(tmp_path, model_enabled=True),
        settings(tmp_path, semantic_access_file=tmp_path / "secrets/missing.json"),
        settings(tmp_path, semantic_access_file=tmp_path.parent / "foreign.json"),
        settings(tmp_path, database_url=SecretStr("fake-invalid-dsn")),
    ):
        assert_error(
            "recovery_guard_unavailable", lambda configured=configured: guard_input({}, configured)
        )


def test_guard_strict_json_errors_hide_values(tmp_path):
    error = assert_error(
        "recovery_invalid_payload",
        lambda: guard_input({"question": MODEL_SECRET, "bad": float("nan")}, settings(tmp_path)),
    )
    assert MODEL_SECRET not in str(error.public())


@pytest.mark.parametrize("filename", ["db-local.json", "model-local.json", "semantic-access.json"])
def test_guard_rejects_oversized_credential_files(tmp_path, filename):
    path = tmp_path / "secrets" / filename
    path.parent.mkdir()
    path.write_bytes(b"x" * (MAX_PLAINTEXT_BYTES + 1))
    assert_error("recovery_guard_unavailable", lambda: guard_input({}, settings(tmp_path)))
