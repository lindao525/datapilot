"""Model financial recovery uses mock HTTP and local transactional SQL only; no PostgreSQL."""

import json
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, date, datetime
from types import SimpleNamespace
from uuid import uuid4

import httpx2
import pytest
import sqlalchemy as sa
from cryptography.fernet import Fernet

from datapilot.model.budget import BudgetLedger
from datapilot.model.contracts import INPUT_RESERVATION, MAX_OUTPUT_TOKENS, cost_micro
from datapilot.model.errors import ModelError
from datapilot.model.provider import ModelService
from datapilot.persistence.schema_model import model_calls
from datapilot.recovery.crypto import Vault
from datapilot.recovery.model import RecoveryModelReceipt
from datapilot.recovery.store import LeaseToken
from datapilot.semantic.catalog import digest

REFERENCE = date(2026, 10, 23)
KEY = "mock-financial-key-never-a-provider-secret"
INPUT_SHA = "a" * 64


class LocalLedger(BudgetLedger):
    """Exercise real reserve/settle callbacks and rollback, replacing only PG setup/lock."""

    @contextmanager
    def _transaction(self):
        with self.engine.begin() as connection:
            yield connection, datetime(2026, 10, 23, tzinfo=UTC), REFERENCE


class Rows:
    def __init__(self, row):
        self.row = row

    def mappings(self):
        return self

    def one_or_none(self):
        return self.row


class LocalStore:
    """Transactional binding/receipt spy. It intentionally refuses stale business reads."""

    def __init__(self, engine, token):
        self.engine, self.current = engine, token
        self.fail_receipt = False
        self.connections = []
        self.metadata = sa.MetaData()
        self.table = sa.Table(
            "test_recovery_facts",
            self.metadata,
            sa.Column("op_key", sa.String, primary_key=True),
            sa.Column("callid", sa.String),
            sa.Column("ciphertext", sa.String),
            sa.Column("status", sa.String),
            sa.Column("actual", sa.Integer),
        )
        self.metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(sa.insert(self.table).values(op_key="model:1"))

    @contextmanager
    def tx(self, token):
        if token != self.current:
            raise ModelError("recovery_lease_lost", "执行租约已失效")
        with self.engine.begin() as connection:
            row = connection.execute(sa.select(self.table)).mappings().one()

        def execute(statement):
            if statement.get_final_froms()[0].name == "analysis_operations":
                return Rows(
                    {"kind": "model", "input_sha256": INPUT_SHA, "model_call_id": row["callid"]}
                )
            if not row["ciphertext"]:
                return Rows(None)
            return Rows(
                {
                    "encrypted_result": row["ciphertext"],
                    "status": row["status"],
                    "actual_micro": row["actual"],
                }
            )

        yield SimpleNamespace(execute=execute)

    def bind_model_call_tx(self, connection, token, op_key, callid):
        assert token == self.current
        assert connection.scalar(sa.select(model_calls.c.call_id)) == callid
        self.connections.append(("reserve", connection))
        connection.execute(sa.update(self.table).values(callid=str(callid)))

    def append_model_receipt_tx(
        self, connection, callid, query_id, op_key, encrypted, status, actual
    ):
        self.connections.append(("settle", connection))
        call = connection.execute(sa.select(model_calls)).mappings().one()
        assert str(call["call_id"]) == str(callid)
        assert call["actual_micro"] == actual
        assert call["state"] == ("settled" if actual is not None else "uncertain")
        if self.fail_receipt:
            raise RuntimeError("mock-storage-failure-" + KEY)
        connection.execute(
            sa.update(self.table).values(ciphertext=encrypted, status=status, actual=actual)
        )

    def fact(self):
        with self.engine.begin() as connection:
            return dict(connection.execute(sa.select(self.table)).mappings().one())


def response(content=None, *, usage=True):
    result = {
        "request_id": "mock-call-1",
        "output": {
            "choices": [
                {
                    "finish_reason": "stop",
                    "message": {
                        "role": "assistant",
                        "content": json.dumps(
                            content
                            or {
                                "outcome": "clarify",
                                "steps": [],
                                "clarification": "请明确分析指标",
                            }
                        ),
                    },
                }
            ]
        },
    }
    if usage:
        result["usage"] = {"input_tokens": 100, "output_tokens": 50}
    return result


@pytest.fixture
def rig(tmp_path, gateway_scope):
    private = tmp_path / "secrets"
    private.mkdir()
    (private / "model-local.json").write_text(
        json.dumps({"host": "https://dashscope.aliyuncs.com", "api_key": KEY}), encoding="utf-8"
    )
    vault = Vault.prepare(tmp_path)
    engine = sa.create_engine("sqlite://").execution_options(
        schema_translate_map={"platform": None}
    )
    model_calls.create(engine)
    token = LeaseToken(
        uuid4(),
        gateway_scope.principal_id,
        gateway_scope.org_id,
        digest(gateway_scope),
        uuid4(),
        1,
        "b" * 64,
        1,
    )
    store = LocalStore(engine, token)
    adapter = RecoveryModelReceipt(store, token, vault, "model:1", INPUT_SHA)
    calls, supplied = [], {"response": response()}

    def handler(request):
        calls.append(request)
        if supplied.get("lose_lease"):
            store.current = replace(token, attempt_id=uuid4(), fence=2)
        return httpx2.Response(200, json=supplied["response"])

    service = ModelService(
        SimpleNamespace(data_dir=tmp_path), engine, transport=httpx2.MockTransport(handler)
    )
    service.ledger = LocalLedger(engine)
    yield SimpleNamespace(
        service=service,
        adapter=adapter,
        store=store,
        vault=vault,
        scope=gateway_scope,
        calls=calls,
        supplied=supplied,
        engine=engine,
        tmp_path=tmp_path,
    )
    engine.dispose()


def plan(rig, adapter=None, question="经营数据分析"):
    return rig.service.plan(
        question,
        rig.scope,
        REFERENCE,
        context={"phase": "initial"},
        recovery=adapter or rig.adapter,
    )


def test_one_http_request_atomic_finance_and_exact_authenticated_cached_result(rig):
    assert rig.adapter.read_receipt() is None
    assert rig.adapter.read_payload() is None
    result = plan(rig)
    assert plan(rig) == result
    assert len(rig.calls) == 1
    fact = rig.store.fact()
    assert KEY not in fact["ciphertext"]
    payload = rig.vault.open(fact["ciphertext"], binding=rig.adapter.binding())
    assert payload == {"result": result}
    recovered = rig.adapter.read_receipt()
    assert recovered["encrypted_result"] == fact["ciphertext"]
    assert recovered["payload"] == payload == rig.adapter.read_payload()
    assert recovered["status"] == "succeeded"
    assert recovered["actual_micro"] == 180
    assert result["receipt"]["cost_micro_cny"] == 180
    assert [kind for kind, _ in rig.store.connections] == ["reserve", "settle"]


@pytest.mark.parametrize("bad_usage", [False, True])
def test_invalid_structure_charges_known_usage_and_unknown_usage_freezes(rig, bad_usage):
    rig.supplied["response"] = response({"unexpected": KEY}, usage=not bad_usage)
    with pytest.raises(ModelError) as error:
        plan(rig)
    expected = "model_invalid_response" if bad_usage else "model_invalid_plan"
    assert error.value.code == expected
    fact = rig.store.fact()
    assert fact["status"] == ("uncertain" if bad_usage else "failed")
    assert fact["actual"] == (None if bad_usage else 180)
    with pytest.raises(ModelError) as cached:
        plan(rig)
    assert cached.value.code == expected
    assert cached.value.public() == error.value.public()
    assert KEY not in str(cached.value.public())
    assert len(rig.calls) == 1
    payload = rig.vault.open(fact["ciphertext"], binding=rig.adapter.binding())
    recovered = rig.adapter.read_receipt()
    assert recovered["encrypted_result"] == fact["ciphertext"]
    assert recovered["payload"] == payload == rig.adapter.read_payload()
    assert KEY not in json.dumps(payload)
    if bad_usage:
        assert rig.service.ledger.snapshot()["blocked"]


def test_lost_business_lease_does_not_rollback_real_financial_fact(rig):
    rig.supplied["lose_lease"] = True
    result = plan(rig)
    assert rig.store.fact()["actual"] == 180
    with pytest.raises(ModelError, match="租约"):
        plan(rig)
    current = RecoveryModelReceipt(rig.store, rig.store.current, rig.vault, "model:1", INPUT_SHA)
    assert current.binding() == rig.adapter.binding()
    assert plan(rig, current) == result
    assert len(rig.calls) == 1


def test_receipt_failure_rolls_back_settlement_and_never_sends_second_http(rig):
    rig.store.fail_receipt = True
    with pytest.raises(ModelError) as error:
        plan(rig)
    assert error.value.code == "model_budget_unavailable"
    assert error.value.details["execution_uncertain"] is True
    callid = error.value.details["model_call_id"]
    with rig.engine.begin() as connection:
        row = connection.execute(sa.select(model_calls)).mappings().one()
    assert row["state"] == "reserved" and row["actual_micro"] is None
    assert rig.store.fact()["callid"] == callid
    assert rig.store.fact()["ciphertext"] is None
    with pytest.raises(ModelError) as blocked:
        plan(rig)
    assert blocked.value.code == "model_execution_uncertain"
    assert blocked.value.details["model_call_id"] == callid
    assert len(rig.calls) == 1


def test_reservation_callback_failure_rolls_back_global_reservation(rig):
    def fail(connection, identifier):
        rig.adapter.on_reserved(connection, identifier)
        raise RuntimeError("mock-interruption")

    with pytest.raises(RuntimeError):
        rig.service.ledger.reserve(
            rig.scope,
            request_sha256=INPUT_SHA,
            estimated_micro=cost_micro(INPUT_RESERVATION, MAX_OUTPUT_TOKENS),
            profile_sha256="d" * 64,
            on_reserved=fail,
        )
    with rig.engine.begin() as connection:
        assert connection.scalar(sa.select(sa.func.count()).select_from(model_calls)) == 0
    assert rig.store.fact()["callid"] is None
    assert not rig.calls


@pytest.mark.parametrize("location", ["question", "context", "key"])
def test_recovery_key_cannot_leave_in_any_provider_input_leaf(rig, location):
    secret = (rig.tmp_path / "secrets/recovery.key").read_text(encoding="ascii")
    question, context = "经营分析", {"phase": "initial"}
    if location == "question":
        question += secret
    elif location == "context":
        context["note"] = secret
    else:
        context[secret] = "private"
    with pytest.raises(ModelError) as error:
        rig.service.plan(question, rig.scope, REFERENCE, context=context, recovery=rig.adapter)
    assert error.value.code == "model_sensitive_input"
    assert secret not in str(error.value.public())
    assert not rig.calls
    assert rig.store.fact()["callid"] is None


def test_tampered_or_swapped_receipt_fails_authentication(rig):
    plan(rig)
    other = RecoveryModelReceipt(rig.store, rig.store.current, rig.vault, "model:1", "c" * 64)
    with pytest.raises(ModelError) as error:
        plan(rig, other)
    assert error.value.code == "recovery_operation_conflict"
    wrong_vault = Vault.__new__(Vault)
    wrong_vault._fernet, wrong_vault.key_id = Fernet(Fernet.generate_key()), rig.vault.key_id
    swapped = RecoveryModelReceipt(rig.store, rig.store.current, wrong_vault, "model:1", INPUT_SHA)
    with pytest.raises(ValueError) as error:
        plan(rig, swapped)
    assert error.value.code == "recovery_invalid_token"
    assert len(rig.calls) == 1
