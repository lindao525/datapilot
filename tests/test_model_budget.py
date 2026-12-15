"""Input contracts and reusable acceptance checks for the real isolated PG fixture."""

from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from threading import Barrier
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError, SQLAlchemyError

from datapilot.model.budget import DAILY_LIMIT_MICRO, TOTAL_LIMIT_MICRO, BudgetLedger
from datapilot.model.errors import ModelError
from datapilot.persistence.schema_model import model_calls
from datapilot.semantic.models import TrustedScope


def _scope(principal="budget-reference"):
    return TrustedScope(
        principal_id=principal,
        label="预算集成测试",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )


def _reserve(ledger, amount=100_000, scope=None):
    return ledger.reserve(
        scope or _scope(),
        request_sha256="a" * 64,
        estimated_micro=amount,
        profile_sha256="b" * 64,
    )


@pytest.mark.parametrize("amount", [-1, 0, True, False, "100", 1.5, None, 2**63])
def test_reservation_rejects_invalid_amount_before_connecting(amount):
    with pytest.raises(ModelError) as error:
        _reserve(BudgetLedger(None), amount)
    assert error.value.code == "model_budget_invalid_input"


@pytest.mark.parametrize(
    "field,value",
    [
        ("request_sha256", " "),
        ("request_sha256", "a" * 63),
        ("profile_sha256", "X" * 64),
        ("profile_sha256", None),
    ],
)
def test_reservation_hashes_are_strict_before_connecting(field, value):
    values = {"request_sha256": "a" * 64, "profile_sha256": "b" * 64, "estimated_micro": 1}
    values[field] = value
    with pytest.raises(ModelError) as error:
        BudgetLedger(None).reserve(_scope(), **values)
    assert error.value.code == "model_budget_invalid_input"


@pytest.mark.parametrize("scope", [None, {}, _scope(" ")])
def test_reservation_requires_a_nonblank_trusted_identity(scope):
    with pytest.raises(ModelError) as error:
        BudgetLedger(None).reserve(
            scope, request_sha256="a" * 64, profile_sha256="b" * 64, estimated_micro=1
        )
    assert error.value.code == "model_budget_invalid_input"


@pytest.mark.parametrize(
    "changes",
    [
        {"id": "invalid"},
        {"actual_micro": -1},
        {"actual_micro": True},
        {"input_tokens": -1},
        {"output_tokens": 1.2},
        {"input_tokens": 1_000_000_001},
        {"code": " "},
        {"code": "provider secret error text"},
        {"provider_request_id": ""},
        {"provider_request_id": "secret\nline"},
    ],
)
def test_settlement_rejects_invalid_metadata_before_connecting(changes):
    values = {"id": uuid4(), "actual_micro": 10, "input_tokens": 10, "output_tokens": 1}
    values.update(changes)
    with pytest.raises(ModelError) as error:
        BudgetLedger(None).settle(**values)
    assert error.value.code == "model_budget_invalid_input"


def test_database_failure_is_sanitized_and_never_returns_a_reservation():
    class UnavailableEngine:
        def begin(self):
            raise SQLAlchemyError("untrusted connection detail with credential")

    ledger = BudgetLedger(UnavailableEngine())
    for action in (ledger.snapshot, lambda: _reserve(ledger)):
        with pytest.raises(ModelError) as error:
            action()
        assert error.value.code == "model_budget_unavailable"
        assert "credential" not in str(error.value.public())


def verify_budget_integration(postgres):
    """Called once from test_postgres.py, so its module fixture is never re-imported/reset."""
    owner = postgres["engines"]["owner"]
    app = postgres["engines"]["app"]
    ledger = BudgetLedger(app)

    def clear():
        with owner.begin() as connection:
            assert connection.scalar(sa.text("SELECT current_database()")) == "datapilot_test"
            connection.execute(sa.delete(model_calls))

    clear()
    try:
        initial = ledger.snapshot()
        assert initial["total_limit_micro"] == TOTAL_LIMIT_MICRO
        assert initial["daily_limit_micro"] == DAILY_LIMIT_MICRO
        assert initial["total_committed_micro"] == 0
        assert not initial["blocked"]

        # One advisory lock and READ COMMITTED make the read/check/write atomic across sessions.
        barrier = Barrier(3)

        def concurrent(index):
            barrier.wait(timeout=10)
            try:
                return _reserve(ledger, 4_000_000, _scope(f"budget-{index}"))
            except ModelError as exc:
                return exc.code

        with ThreadPoolExecutor(max_workers=3) as pool:
            attempts = list(pool.map(concurrent, range(3)))
        successful = [value for value in attempts if not isinstance(value, str)]
        assert len(successful) == 2
        assert attempts.count("model_budget_exhausted") == 1
        assert ledger.snapshot()["reserved_micro"] == 8_000_000
        for call_id in successful:
            ledger.settle(call_id, actual_micro=1_000_000, input_tokens=100, output_tokens=20)
        assert ledger.snapshot()["total_actual_micro"] == 2_000_000
        assert ledger.snapshot()["reserved_micro"] == 0
        with pytest.raises(ModelError, match="重复结算"):
            ledger.settle(successful[0], actual_micro=0)

        # Failure before content validation still bills known usage; code is independently stored.
        call_id = _reserve(ledger)
        ledger.settle(
            call_id, actual_micro=5, input_tokens=8, output_tokens=2, code="invalid_output"
        )
        assert ledger.snapshot()["total_actual_micro"] == 2_000_005

        # All unresolved reservations occupy today's quota even when created on an earlier day.
        call_id = _reserve(ledger)
        with owner.begin() as connection:
            connection.execute(
                sa.update(model_calls)
                .where(model_calls.c.call_id == call_id)
                .values(
                    business_day=sa.text("(CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Shanghai')::date-1")
                )
            )
        assert ledger.snapshot()["daily_committed_micro"] == 2_100_005
        result = ledger.settle(call_id, code="provider_timeout")
        assert result["state"] == "uncertain"
        assert result["budget"]["reserved_micro"] == 100_000
        with pytest.raises(ModelError) as exc:
            _reserve(ledger)
        assert exc.value.code == "model_budget_uncertain"
        ledger.settle(call_id, actual_micro=3, code="usage_reconciled")
        assert not ledger.snapshot()["blocked"]

        # Crash/orphan reservations are never auto-released; stale ones halt new dispatches.
        call_id = _reserve(ledger)
        with owner.begin() as connection:
            connection.execute(
                sa.update(model_calls)
                .where(model_calls.c.call_id == call_id)
                .values(created_at=sa.func.now() - timedelta(seconds=301))
            )
        assert ledger.snapshot()["stale_reserved_count"] == 1
        with pytest.raises(ModelError) as exc:
            _reserve(ledger)
        assert exc.value.code == "model_budget_uncertain"
        ledger.settle(call_id, actual_micro=0, code="usage_reconciled")

        # Both monetary overrun and provider usage envelope breach permanently stop new calls.
        for amount, actual, code in ((10, 11, "ok"), (10, 1, "usage_overrun")):
            clear()
            call_id = _reserve(ledger, amount)
            result = ledger.settle(call_id, actual_micro=actual, code=code)
            assert result["overrun"]
            assert result["budget"]["total_actual_micro"] == actual
            with pytest.raises(ModelError) as exc:
                _reserve(ledger)
            assert exc.value.code == "model_budget_overrun"

        # Cumulative spend from prior days still blocks even with a completely fresh daily budget.
        clear()
        call_id = _reserve(ledger, 1)
        ledger.settle(call_id, actual_micro=1)
        with owner.begin() as connection:
            connection.execute(
                sa.update(model_calls)
                .where(model_calls.c.call_id == call_id)
                .values(
                    actual_micro=TOTAL_LIMIT_MICRO - 1,
                    overrun=False,
                    settled_day=sa.text("(CURRENT_TIMESTAMP AT TIME ZONE 'Asia/Shanghai')::date-1"),
                )
            )
        assert ledger.snapshot()["daily_actual_micro"] == 0
        with pytest.raises(ModelError) as exc:
            _reserve(ledger, 2)
        assert exc.value.code == "model_budget_exhausted"

        # Only the platform role can access the ledger; its immutable reservation fields stay fixed.
        for sql in (
            "DELETE FROM platform.model_calls WHERE false",
            "UPDATE platform.model_calls SET estimated_micro=1 WHERE false",
            "UPDATE platform.model_calls SET principal_id='wrong' WHERE false",
        ):
            with pytest.raises(DBAPIError):
                with app.begin() as connection:
                    connection.execute(sa.text(sql))
        with pytest.raises(DBAPIError):
            with postgres["engines"]["reader"].begin() as connection:
                connection.execute(sa.text("SELECT * FROM platform.model_calls"))
        with pytest.raises(ModelError) as exc:
            BudgetLedger(owner).snapshot()
        assert exc.value.code == "model_budget_unavailable"
        return {
            "concurrent_reservations": 2,
            "racing_denials": 1,
            "unknown_usage_blocks": True,
            "stale_reservation_blocks": True,
            "overrun_blocks": True,
            "cross_day_conservative": True,
            "role_boundaries": True,
        }
    finally:
        clear()
