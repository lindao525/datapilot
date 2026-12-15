"""Synthetic adapter tests: real Vault authentication, no DB/provider/service IO."""

import hashlib
import importlib.util
import json
import sys
from contextlib import contextmanager
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest
from cryptography.fernet import Fernet

from datapilot.acceptance.ledger import ADAPTER, LOCAL_REFUSAL, verify_operation_ledger
from datapilot.acceptance.manifest import _verify_case_receipts
from datapilot.model.contracts import cost_micro
from datapilot.recovery.crypto import Vault
from datapilot.recovery.runtime import DurableRuntime
from datapilot.semantic.catalog import digest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location(
    "predispatch_runner24", ROOT / "scripts/verify_stage24.py"
)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


@pytest.fixture
def facts():
    """Three attempts, two settled supplier bills, one authenticated local 422."""
    query_id = "0321f543-6f2a-43b0-8456-2e729f7f9a20"
    owner = {"principal_id": "unit-owner", "org_id": "unit-org", "scope_sha256": "a" * 64}
    ids = ["d6ad9a7f-c701-441b-8dd8-a3ac30775a27", "61fc1e95-b25a-4e1b-a047-76ee745ed718"]
    result = {
        "query_id": query_id,
        "status": "failed",
        "evidence": {"model_call_refs": ids},
        "error": {"code": "model_input_limit", "execution_uncertain": False},
    }
    job = {
        **owner,
        "query_id": query_id,
        "binding_sha256": "b" * 64,
        "data_version": 0,
        "status": "failed",
        "result_sha256": digest(result),
        "cost_micro": 8795,
        "reserved_micro": 0,
        "model_count": 3,
    }
    operations, calls, receipts = [], [], []
    for index, (input_tokens, output_tokens) in enumerate(((4073, 417), (5845, 13))):
        actual = cost_micro(input_tokens, output_tokens)
        key = ["model:initial", "model:review:1:0"][index]
        operations.append(
            {
                "op_key": key,
                "input_sha256": str(index) * 64,
                "kind": "model",
                "status": "succeeded",
                "model_call_id": ids[index],
                "client_call_id": None,
                "server_call_id": None,
                "reservation_micro": 106496,
                "cost_micro": actual,
                "created_at": "2026-10-31 13:13:42+00:00",
                "finished_at": "2026-10-31 13:13:52+00:00",
                "encrypted_result": "unit-provider-payload-never-export",
            }
        )
        calls.append(
            {
                **owner,
                "call_id": ids[index],
                "state": "settled",
                "code": "ok",
                "overrun": False,
                "estimated_micro": 106496,
                "actual_micro": actual,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
                "profile_sha256": "unit-approved",
                "provider_request_id": f"unit-provider-{index}",
                "settled_at": "2026-10-31 13:13:52+00:00",
            }
        )
        receipts.append(
            {
                "model_call_id": ids[index],
                "op_key": key,
                "status": "succeeded",
                "actual_micro": actual,
                "encrypted_result_present": True,
            }
        )
    local = {
        **operations[-1],
        "op_key": "model:review:2:0",
        "input_sha256": "c" * 64,
        "status": "failed",
        "cost_micro": 0,
        "model_call_id": None,
    }
    vault = object.__new__(Vault)
    key = Fernet.generate_key()
    vault._fernet, vault.key_id = Fernet(key), hashlib.sha256(key).hexdigest()
    runtime = SimpleNamespace(identifier=query_id, token=SimpleNamespace(**job), vault=vault)
    binding = DurableRuntime.operation_binding(runtime, local)
    local["encrypted_result"] = vault.seal(LOCAL_REFUSAL, binding=binding)
    operations.append(local)
    audit = {
        "query_id": query_id,
        "model_calls": [{"call_id": callid} for callid in ids],
        "summary": {
            "model_cost": {"calls": 2, "unknown_actual_calls": 0, "known_actual_micro": 8795}
        },
    }
    return SimpleNamespace(
        job=job,
        operations=operations,
        calls=calls,
        receipts=receipts,
        result=result,
        audit=audit,
        owner=owner,
        vault=vault,
        binding=binding,
    )


def observed(facts):
    return {
        "adapter": ADAPTER,
        "job": deepcopy(facts.job),
        "operations": runner.authenticate_operation_facts(facts.operations, facts.job, facts.vault),
        "model_calls": deepcopy(facts.calls),
        "receipts": deepcopy(facts.receipts),
        "actual_micro": 8795,
        "attempt_counts": {
            "durable_model_attempts": 3,
            "bound_provider_calls": 2,
            "authenticated_local_refusals": 1,
        },
    }


def test_authenticated_local_refusal_closes_billing_without_erasing_failed_business(facts):
    ledger = observed(facts)
    counts = verify_operation_ledger(
        ledger, result=facts.result, audit=facts.audit, owner=facts.owner
    )
    assert counts == ledger["attempt_counts"]
    assert ledger["actual_micro"] == 8795 and facts.result["status"] == "failed"
    assert all("encrypted_result" not in row for row in ledger["operations"])
    assert facts.operations[-1]["encrypted_result"] not in json.dumps(ledger)
    assert "unit-provider-payload-never-export" not in json.dumps(ledger)


@pytest.mark.parametrize(
    "field",
    ["query_id", "principal_id", "org_id", "scope_sha256", "binding_sha256", "data_version"],
)
def test_local_payload_cannot_be_borrowed_from_other_task_or_scope(facts, field):
    wrong = deepcopy(facts.job)
    wrong[field] = 1 if field == "data_version" else "different"
    with pytest.raises(RuntimeError, match="local_model_refusal_authentication_failed"):
        runner.authenticate_operation_facts(facts.operations, wrong, facts.vault)


@pytest.mark.parametrize("field", ["op_key", "input_sha256", "encrypted_result"])
def test_local_payload_binding_and_ciphertext_are_authenticated(facts, field):
    operations = deepcopy(facts.operations)
    operations[-1][field] = "tampered"
    with pytest.raises(RuntimeError, match="local_model_refusal_authentication_failed"):
        runner.authenticate_operation_facts(operations, facts.job, facts.vault)


@pytest.mark.parametrize(
    "payload",
    [
        {"code": "model_timeout", "status": 503},
        {"code": "model_input_limit", "status": 503},
        {"code": "model_input_limit", "status": 422, "dispatched": False},
    ],
)
def test_zero_cost_null_uuid_and_unknown_local_errors_do_not_prove_no_dispatch(facts, payload):
    facts.operations[-1]["encrypted_result"] = facts.vault.seal(payload, binding=facts.binding)
    with pytest.raises(RuntimeError, match="local_model_refusal_unproven"):
        observed(facts)


@pytest.mark.parametrize(
    "target,key,value,code",
    [
        ("job", "reserved_micro", 1, "job_reservation_pending"),
        ("job", "model_count", 2, "model_attempt_count_mismatch"),
        ("job", "status", "running", "job_not_finalized"),
        ("job", "result_sha256", None, "job_not_finalized"),
        ("local", "status", "dispatching", "operation_not_finalized"),
        ("local", "status", "uncertain", "operation_not_finalized"),
        ("local", "finished_at", None, "operation_not_finalized"),
        ("local", "authenticated_local_failure", None, "local_model_refusal_unproven"),
        ("call", "state", "uncertain", "unsettled_model_no_retry"),
        ("call", "provider_request_id", None, "unsettled_model_no_retry"),
        ("call", "actual_micro", None, "unsettled_model_no_retry"),
        ("receipt", "op_key", "wrong-operation", "receipt_operation_mismatch"),
        ("receipt", "actual_micro", 0, "receipt_operation_mismatch"),
        ("receipt", "status", "failed", "receipt_operation_mismatch"),
    ],
)
def test_adapter_unknown_reservation_receipt_or_attempt_mismatch_fails_closed(
    facts, target, key, value, code
):
    ledger = observed(facts)
    targets = {
        "job": ledger["job"],
        "local": ledger["operations"][-1],
        "call": ledger["model_calls"][0],
        "receipt": ledger["receipts"][0],
    }
    targets[target][key] = value
    with pytest.raises(ValueError, match=code):
        verify_operation_ledger(ledger, result=facts.result, audit=facts.audit, owner=facts.owner)


def test_current_db_snapshot_not_pause_diagnostic_drives_adapter(facts, monkeypatch):
    import verify_stage20

    import datapilot.recovery.crypto as crypto

    statements = []

    class Connection:
        def execute(self, sql, params):
            text = str(sql)
            statements.append(text)
            assert params == {"q": UUID(facts.job["query_id"])} and text.startswith("SELECT ")
            rows = (
                facts.calls
                if "FROM platform.model_calls m" in text
                else facts.receipts
                if "FROM platform.analysis_model_receipts" in text
                else facts.operations
                if "FROM platform.analysis_operations" in text
                else [facts.job]
            )
            return SimpleNamespace(mappings=lambda: rows)

    @contextmanager
    def readonly(_engine):
        yield Connection()

    monkeypatch.setattr(verify_stage20, "readonly", readonly)
    monkeypatch.setattr(crypto, "Vault", lambda _path: facts.vault)
    ledger = runner.ledger_facts(
        object(),
        facts.job["query_id"],
        facts.owner,
        facts.result,
        facts.audit,
        data_dir=ROOT / "data",
    )
    assert ledger["attempt_counts"]["durable_model_attempts"] == 3 and len(statements) == 4
    facts.job["reserved_micro"] = 1
    with pytest.raises(RuntimeError, match="job_reservation_pending"):
        runner.ledger_facts(
            object(),
            facts.job["query_id"],
            facts.owner,
            facts.result,
            facts.audit,
            data_dir=ROOT / "data",
        )


def test_file_collector_rechecks_new_adapter_and_legacy_script_bytes_stay_frozen(facts):
    ledger = observed(facts)
    case = {
        "ledger": ledger,
        "provider_receipts": deepcopy(facts.calls),
        "task": {"result": facts.result},
        "audit": facts.audit,
    }
    assert len(_verify_case_receipts(case, ["unit-approved"])) == 2
    ledger["attempt_counts"]["authenticated_local_refusals"] = 0
    with pytest.raises(ValueError, match="ledger_attempt_summary_mismatch"):
        _verify_case_receipts(case, ["unit-approved"])
    assert hashlib.sha256((ROOT / "scripts/verify_stage21.py").read_bytes()).hexdigest() == (
        "b1dac3baec444d906c0975e2efec47be4bc421a8a5f5c46cc5abe9b6880b96d4"
    )


@pytest.mark.parametrize("status", ["clarification_required", "unsupported"])
def test_finalized_clarification_and_unsupported_keep_original_job_status_mapping(facts, status):
    ledger = observed(facts)
    result = deepcopy(facts.result)
    result["status"] = status
    ledger["job"].update(status="completed", result_sha256=digest(result))
    verify_operation_ledger(ledger, result=result, audit=facts.audit)
    result["status"] = "unknown"
    ledger["job"]["result_sha256"] = digest(result)
    with pytest.raises(ValueError, match="job_result_binding_mismatch"):
        verify_operation_ledger(ledger, result=result)


def test_free_failed_case_collector_uses_24_adapter_without_mutating_legacy_globals(
    facts, tmp_path, monkeypatch
):
    import verify_stage21

    original = verify_stage21.ledger_facts
    monkeypatch.setattr(runner, "ledger_facts", lambda *args: observed(facts))
    monkeypatch.setattr(verify_stage21, "validate_bindings", lambda *args: None)
    monkeypatch.setattr(verify_stage21, "classify_open_spans", lambda *args: ([], []))
    facts.audit["coverage"] = {"kind": "new_spans"}
    case = {
        "case_id": "unit-failure",
        "owner": "unit",
        "query_id": facts.job["query_id"],
        "body": {"limits": {"max_cost_micro_cny": 250_000}},
    }
    journal = runner.Journal(
        tmp_path,
        {
            "cases": [case],
            "data_batch": {},
            "dataset_batch_id": "unit-data",
            "files": [],
        },
    )
    routes = []

    def get(route, headers):
        routes.append(route)
        foreign = headers["Authorization"] == "Bearer other"
        payload = (
            facts.audit
            if route.endswith("/audit")
            else {
                "status": "failed",
                "result": facts.result,
            }
        )
        return SimpleNamespace(
            status_code=404 if foreign else 200, json=lambda: payload, text="not-found"
        )

    runner.collect_case(
        journal,
        case,
        SimpleNamespace(get=get),
        {"unit": "own", "other": "other"},
        {"unit": facts.owner | {"scope": {"unit": "synthetic-scope"}}},
        object(),
        publish=False,
    )
    assert verify_stage21.ledger_facts is original
    assert case["state"] == "collected" and case["envelope"]["result"]["status"] == "failed"
    assert case["ledger"]["actual_micro"] == 8795 and len(routes) == 7


def test_missing_raw_failure_ledger_is_observed_separately_and_all_paid_cost_stays_counted(
    facts, tmp_path, monkeypatch
):
    import datapilot.acceptance.manifest as manifest

    raw_path = tmp_path / "raw-source/run.json"
    task = {"status": "failed", "result": facts.result, "result_sha256": digest(facts.result)}
    prior = {
        "case_id": "unit-failure",
        "owner": "unit",
        "query_id": facts.job["query_id"],
        "state": "terminal",
        "task": task,
        "audit": facts.audit,
    }
    source = {
        "cases": [prior],
        "before": {"model_calls": 0, "actual_micro": 0},
        "status": "interrupted",
        "users": {"unit": facts.owner},
        "model_profile_sha256": ["unit-approved"],
    }
    runner.write(raw_path, source, exclusive=True)
    old_bytes = raw_path.read_bytes()
    anchor = runner.proof(raw_path)
    raw = SimpleNamespace(folder=raw_path.parent, value=source)
    monkeypatch.setattr(runner.Journal, "read", lambda _path: raw)
    monkeypatch.setattr(runner, "frozen_files", lambda _journal: None)
    monkeypatch.setattr(runner, "ledger_facts", lambda *args: observed(facts))
    monkeypatch.setattr(runner, "provider_receipts", lambda *args: deepcopy(facts.calls))
    monkeypatch.setattr(
        runner,
        "budget_facts",
        lambda *args: {
            "calls": 2,
            "actual": 8795,
            "daily": 8795,
            "unsettled": 0,
        },
    )
    journal = runner.Journal(
        tmp_path / "current-observer",
        {
            "files": [],
            "fresh_cap_micro": 250_000,
            "cohort_adoption": {
                "source_run": anchor,
                "billing_course_baseline_source": anchor,
                "course_cap_micro": 3_005_539,
            },
        },
    )
    billing = runner.capture_known_attempt_billing(journal, object(), [raw_path.parent])
    assert raw_path.read_bytes() == old_bytes and "ledger" not in prior
    assert billing["failed_attempt_actual_micro"] == 8795 and billing["model_calls"] == 2
    assert billing["attempts"][0]["ledger_observation"] == {
        "kind": "read_only_current_db_for_original_missing_ledger",
        "original_task_result_sha256": task["result_sha256"],
    }
    files = manifest.EvidenceFiles(tmp_path)
    monkeypatch.setattr(manifest, "verify_run_proofs", lambda *args, **kwargs: None)
    verified = manifest.verify_known_attempt_billing(
        files,
        billing,
        {"model_calls": 2, "actual_micro": 8795},
        expected_group_sources=[anchor],
        expected_course_baseline_source=anchor,
    )
    assert len(verified) == 2
    missing = deepcopy(billing)
    missing["attempts"][0].pop("ledger_observation")
    with pytest.raises(ValueError, match="saved ledger differs"):
        manifest.verify_known_attempt_billing(
            files, missing, {"model_calls": 2, "actual_micro": 8795}
        )
    source["cases"][0]["ledger"] = observed(facts)
    runner.write(raw_path, source)
    changed = deepcopy(billing)
    new_anchor = runner.proof(raw_path)
    changed["source_runs"] = [new_anchor]
    changed["billing_course_baseline_source"] = new_anchor
    changed["attempts"][0]["source_run"] = new_anchor
    with pytest.raises(ValueError, match="cannot replace a saved ledger"):
        manifest.verify_known_attempt_billing(
            files, changed, {"model_calls": 2, "actual_micro": 8795}
        )


def test_uncollected_failure_keeps_its_original_result_without_inventing_a_prior_envelope(facts):
    from datapilot.acceptance.manifest import _original_result_for_closure

    prior = {
        "state": "terminal",
        "task": {"status": "failed", "result": facts.result, "result_sha256": digest(facts.result)},
    }
    assert _original_result_for_closure(prior) == facts.result
    assert "envelope" not in prior and "ledger" not in prior
    for change in (
        {"state": "collected"},
        {"ledger": {}},
        {"validation_seal_sha256": "unproven-seal"},
    ):
        with pytest.raises(ValueError, match="not an uncollected failure"):
            _original_result_for_closure(prior | change)
    prior["task"]["result_sha256"] = "different"
    with pytest.raises(ValueError, match="not an uncollected failure"):
        _original_result_for_closure(prior)
