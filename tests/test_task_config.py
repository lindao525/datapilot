"""Queue credential boundaries and refusal to send local Redis secrets to a model."""

from types import SimpleNamespace

import pytest
from test_model_provider import REFERENCE_DATE
from test_model_provider import service_factory as service_factory

from datapilot.model.errors import ModelError
from datapilot.recovery.crypto import guard_input
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.config import load_password

FAKE_PASSWORD = "fake-queue-password-" + "r" * 48


@pytest.mark.parametrize(
    "operations,name", [(False, "redis-password.txt"), (True, "redis-ops-password.txt")]
)
def test_private_queue_credentials_refused_in_input_keys_and_values(tmp_path, operations, name):
    directory = tmp_path / "secrets"
    directory.mkdir()
    (directory / name).write_text(FAKE_PASSWORD, encoding="ascii")
    settings = SimpleNamespace(data_dir=tmp_path)
    assert load_password(settings, operations=operations) == FAKE_PASSWORD
    for value in ({"question": FAKE_PASSWORD}, {FAKE_PASSWORD: "分析净销售额"}):
        with pytest.raises(SemanticError) as error:
            guard_input(value, settings)
        assert error.value.code == "recovery_sensitive_input"
        assert FAKE_PASSWORD not in str(error.value.public())


@pytest.mark.parametrize("password", ["", "short", "x" * 129, "x" * 50 + "\n", "x" * 50 + ":"])
def test_invalid_private_queue_passwords_fail_closed(tmp_path, password):
    directory = tmp_path / "secrets"
    directory.mkdir()
    (directory / "redis-password.txt").write_text(password, encoding="ascii")
    settings = SimpleNamespace(data_dir=tmp_path)
    with pytest.raises(SemanticError) as error:
        load_password(settings)
    assert error.value.code == "queue_credentials_unavailable"
    with pytest.raises(SemanticError) as error:
        guard_input({"question": "经营分析"}, settings)
    assert error.value.code == "recovery_guard_unavailable"


@pytest.mark.parametrize("name", ["redis-password.txt", "redis-ops-password.txt"])
def test_provider_never_sends_queue_secret_or_reserves_budget(
    service_factory, gateway_scope, tmp_path, name
):
    calls = []
    service = service_factory(lambda request: calls.append(request))
    (tmp_path / "secrets" / name).write_text(FAKE_PASSWORD, encoding="ascii")
    with pytest.raises(ModelError) as error:
        service.propose(FAKE_PASSWORD, gateway_scope, REFERENCE_DATE, "intent")
    assert error.value.code == "model_sensitive_input"
    assert not calls and not service.ledger.reservations
