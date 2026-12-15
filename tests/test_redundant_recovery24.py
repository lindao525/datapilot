"""Real DurableRuntime proposal/adoption; in-memory operation/receipt peers, no DB/HTTP.

These tests prove deterministic operation keys, correction state and receipt
reuse. They do not claim PostgreSQL fencing or supplier financial integration.
"""

from copy import deepcopy
from types import SimpleNamespace
from uuid import uuid4

import anyio
import pytest
from test_planning import decision, state_for, task
from test_redundant_plan24 import pair

from datapilot.analysis.plans import PlanState, TaskInput, TaskLimits, TaskStep
from datapilot.recovery import runtime as recovery
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError


class ReceiptPeer:
    def __init__(self, store, token, vault, key, signature):
        self.store, self.op_key = store, key

    def read_receipt(self):
        response = self.store.receipts.get(self.op_key)
        if response is None:
            return None
        return {
            "status": "succeeded",
            "encrypted_result": "local-receipt-marker",
            "model_call_id": response["receipt"]["model_call_id"],
            "actual_micro": 180,
            "payload": deepcopy(response),
        }

    @staticmethod
    def _restore(payload, callid, row):
        return payload


class OperationPeer:
    def __init__(self):
        self.operations, self.receipts, self.adoptions = {}, {}, []

    def begin_operation(self, token, key, kind, signature, reservation):
        if key in self.operations:
            assert self.operations[key]["input_sha256"] == signature, "replay signature changed"
            return self.operations[key] | {"created": False}
        self.operations[key] = {
            "op_key": key,
            "input_sha256": signature,
            "encrypted_result": None,
            "model_call_id": None,
            "created": True,
        }
        return dict(self.operations[key])

    def finish_operation(self, token, key, encrypted, **metadata):
        self.adoptions.append(key)
        self.operations[key].update(
            encrypted_result=encrypted, model_call_id=metadata["metadata"]["model_call_id"]
        )


class ModelPeer:
    def __init__(self, responses, store):
        self.responses, self.store, self.calls = list(responses), store, []

    def plan(self, question, scope, reference, *, context, recovery):
        self.calls.append(deepcopy(context))
        self.store.receipts[recovery.op_key] = {
            "proposal": self.responses.pop(0),
            "receipt": {
                "model_call_id": str(uuid4()),
                "model": "local-model-peer",
                "price_version": "local-price",
                "profile_sha256": "c" * 64,
                "input_tokens": 100,
                "output_tokens": 50,
                "cost_micro_cny": 180,
            },
        }


class Runtime(recovery.DurableRuntime):
    async def _authorize(self):
        pass

    async def _event(self, *args, **kwargs):
        pass

    async def refresh(self):
        self.model_attempts = len(self.store.operations)
        self.model_calls = [response["receipt"] for response in self.store.receipts.values()]
        self.model_call_refs = [row["model_call_id"] for row in self.model_calls]
        self.committed_micro = sum(row["cost_micro_cny"] for row in self.model_calls)


def runtime(scope, store, model, state, *, limits=None, hook=None):
    return Runtime(
        TaskInput(
            question="本地恢复单元测试", reference_date="2026-10-23", limits=limits or TaskLimits()
        ),
        scope,
        SimpleNamespace(),
        object(),
        object(),
        load_catalog(),
        state.query_id,
        lambda *_: model,
        None,
        state,
        store=store,
        token=SimpleNamespace(),
        vault=SimpleNamespace(),
        hook=hook,
    )


def test_corrected_receipt_before_checkpoint_replays_both_receipts_without_redispatch(
    monkeypatch, gateway_scope
):
    monkeypatch.setattr(recovery, "RecoveryModelReceipt", ReceiptPeer)
    store = OperationPeer()
    grouped, total = pair()
    model = ModelPeer([decision(grouped, total), decision(grouped)], store)
    initial = state_for(gateway_scope)

    def crash(name, metadata):
        if name == "model_receipt_saved" and ":correction:" in metadata["op_key"]:
            raise recovery.RecoveryInterrupted("local-checkpoint-gap")

    first = runtime(gateway_scope, store, model, initial, hook=crash)

    async def interrupted():
        return await first.propose(initial, initial=True)

    with pytest.raises(recovery.RecoveryInterrupted):
        anyio.run(interrupted)
    assert len(model.calls) == 2
    assert set(store.operations) == {"model:initial", "model:initial:correction:1"}
    restored = PlanState.model_validate(initial.model_dump(mode="json"))
    replacement = runtime(gateway_scope, store, model, restored)

    async def resume():
        return await replacement.propose(restored, initial=True)

    patch = anyio.run(resume)
    assert len(model.calls) == 2 and len(store.operations) == 2
    assert patch["revisions"] == 1 and [step.step_id for step in patch["steps"]] == ["s1"]
    assert [event["accepted"] for event in patch["planning_events"]] == [False, True]
    assert replacement.model_attempts == 2 and replacement.committed_micro == 360
    assert len(replacement.model_calls) == 2
    assert "validation_feedback" not in model.calls[0]
    assert model.calls[1]["validation_feedback"]["code"] == "plan_redundant_total"


@pytest.mark.parametrize("outcome", ["continue", "complete"])
def test_durable_review_correction_preserves_revision_and_then_refuses_at_limit(
    monkeypatch, gateway_scope, outcome
):
    monkeypatch.setattr(recovery, "RecoveryModelReceipt", ReceiptPeer)
    store = OperationPeer()
    grouped, total = pair(deps=("s1",))
    state = state_for(gateway_scope).model_copy(
        update={
            "steps": (TaskStep.model_validate(grouped),),
            "done": ("s1",),
            "results": {"s1": {}},
        }
    )
    pending = task("s3", metric="paid_amount", deps=("s1",))
    if outcome == "continue":
        state = state.model_copy(update={"steps": (*state.steps, TaskStep.model_validate(pending))})
    model = ModelPeer([decision(total), decision(outcome=outcome)], store)
    current = runtime(gateway_scope, store, model, state, limits=TaskLimits(max_replans=1))
    # Leave aggregate production context construction to the graph tests; this
    # peer isolates the actual durable proposal/adoption path around a saved state.
    current.model_context = lambda state, initial: {"phase": "review", "done": list(state.done)}

    async def propose():
        return await current.propose(state, initial=False)

    patch = anyio.run(propose)
    assert patch["revisions"] == 1 and patch["decision"] == outcome
    assert "steps" not in patch and "results" not in patch and "done" not in patch
    assert len(model.calls) == 2 and len(current.model_calls) == 2
    assert current.committed_micro == 360
    at_limit = PlanState.model_validate(state.model_dump() | patch)
    model.responses.append(decision(total))

    async def exhausted():
        return await current.propose(at_limit, initial=False)

    with pytest.raises(SemanticError) as caught:
        anyio.run(exhausted)
    assert caught.value.code == "plan_revision_limit"
    assert len(model.calls) == 3 and len(current.model_calls) == 3


@pytest.mark.parametrize("limit,calls", [(0, 1), (2, 3)])
def test_durable_initial_correction_is_also_bounded(monkeypatch, gateway_scope, limit, calls):
    monkeypatch.setattr(recovery, "RecoveryModelReceipt", ReceiptPeer)
    store = OperationPeer()
    grouped, total = pair()
    model = ModelPeer([decision(grouped, total)] * calls, store)
    state = state_for(gateway_scope)
    current = runtime(gateway_scope, store, model, state, limits=TaskLimits(max_replans=limit))

    async def propose():
        return await current.propose(state, initial=True)

    with pytest.raises(SemanticError) as caught:
        anyio.run(propose)
    assert caught.value.code == "plan_revision_limit"
    assert len(model.calls) == len(store.operations) == calls
    assert current.latest.revisions == limit and current.committed_micro == calls * 180
