"""All new runtime credentials are refused before provider IO or durable writes."""

import json
from datetime import date
from unittest.mock import AsyncMock, Mock

import pytest
from test_performance_api22 import BODY, QUERY_ID
from test_performance_api22 import performance_api as performance_api

from datapilot.analysis.plans import TaskInput
from datapilot.model.errors import ModelError
from datapilot.model.provider import ModelService
from datapilot.recovery.crypto import guard_input
from datapilot.recovery.service import DurablePlanningService
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

RUNTIME_FILES = (
    ("cache", "redis-cache-password.txt"),
    ("governance", "redis-governance-password.txt"),
    ("ops", "redis-runtime-ops-password.txt"),
    ("key", "query-cache.key"),
)


@pytest.mark.parametrize("role,filename", RUNTIME_FILES)
def test_runtime_credentials_block_nested_provider_input_and_api_persistence(
    performance_api,
    monkeypatch,
    role,
    filename,
):
    api = performance_api
    private = api.settings.data_dir / "secrets"
    model_key = "lesson22-synthetic-provider-key-not-a-live-credential"
    (private / "model-local.json").write_text(
        json.dumps({"host": "https://dashscope.aliyuncs.com", "api_key": model_key}),
        encoding="utf-8",
    )
    # Files exist only in this test's D-drive directory. The loaders are replaced
    # here because ACL/password validation belongs to runtime-resource tests.
    passwords = {name: ("unit-runtime-" + name + "-" + "a" * 48) for name, _ in RUNTIME_FILES}
    for name, path in RUNTIME_FILES:
        (private / path).write_text(passwords[name], encoding="ascii")
    password_loader = Mock(side_effect=lambda settings, *, role: passwords[role])
    key_loader = Mock(return_value=passwords["key"].encode("ascii"))
    monkeypatch.setattr("datapilot.runtime_resources.load_password", password_loader)
    monkeypatch.setattr("datapilot.runtime_resources.load_cache_key", key_loader)
    secret = passwords[role]

    ledger = Mock()
    monkeypatch.setattr("datapilot.model.provider.BudgetLedger", Mock(return_value=ledger))
    model = ModelService(api.settings, object())
    transport = AsyncMock(side_effect=AssertionError("credential reached HTTP transport"))
    monkeypatch.setattr(model, "_request", transport)
    with pytest.raises(ModelError) as error:
        model.plan(
            "净销售额",
            api.scope,
            date(2026, 10, 23),
            context={"observations": [{"nested": {secret: "value"}}]},
        )
    assert error.value.code == "model_sensitive_input"
    assert secret not in str(error.value)
    transport.assert_not_awaited()
    ledger.reserve.assert_not_called()
    ledger.settle.assert_not_called()

    with pytest.raises(SemanticError) as error:
        guard_input({"nested": [{"answer": "前缀" + secret + "后缀"}]}, api.settings)
    assert error.value.code == "recovery_sensitive_input"
    assert secret not in str(error.value)

    store = Mock()
    service = DurablePlanningService(api.settings, api.app.state.db_engine, store=store)
    binding = Mock(side_effect=AssertionError("credential reached binding/persistence"))
    monkeypatch.setattr(service, "_binding", binding)
    monkeypatch.setattr("datapilot.api.recovery.DurablePlanningService", Mock(return_value=service))
    vault = Mock()
    vault_factory = Mock(return_value=vault)
    monkeypatch.setattr("datapilot.recovery.service.Vault", vault_factory)
    payload = BODY | {"question": "净销售额 " + secret}
    response = api.client.post(
        "/api/v1/analysis-jobs",
        headers=api.headers | {"Idempotency-Key": QUERY_ID},
        json=payload,
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "recovery_sensitive_input"
    assert secret not in response.text
    store.create_or_get.assert_not_called()
    store.data_version.assert_not_called()
    vault_factory.assert_not_called()
    binding.assert_not_called()

    # Existing encrypted input is checked again before any resumed graph or
    # outbox mutation. Only decryption and the scope-bound store read are faked.
    body = TaskInput.model_validate(payload)
    store.get.return_value = {
        "status": "suspended",
        "encrypted_body": "synthetic-ciphertext",
        "idem_sha256": "a" * 64,
        "request_sha256": digest(body),
        "binding": {},
    }
    vault.open.return_value = body.model_dump(mode="json")
    monkeypatch.setattr("datapilot.recovery.service.input_binding", Mock(return_value={}))
    drive = AsyncMock(side_effect=AssertionError("credential reached resumed graph"))
    monkeypatch.setattr(service, "_drive", drive)
    response = api.client.post(
        f"/api/v1/analysis-jobs/{QUERY_ID}/resume", headers=api.headers, json={}
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "recovery_sensitive_input"
    assert secret not in response.text
    store.get.assert_called_once_with(QUERY_ID, api.scope)
    vault_factory.assert_called_once_with(api.settings.data_dir)
    store.enqueue_existing.assert_not_called()
    store.create_or_get.assert_not_called()
    binding.assert_not_called()
    drive.assert_not_awaited()
    ledger.reserve.assert_not_called()
    assert api.limiter.check.call_count == 2
    assert all(call.args == (api.scope,) for call in api.limiter.check.call_args_list)
    assert {call.kwargs["role"] for call in password_loader.call_args_list} == {
        "cache",
        "governance",
        "ops",
    }
    key_loader.assert_called_with(api.settings)
