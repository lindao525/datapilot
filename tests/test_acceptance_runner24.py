"""No providers, sockets, DBs or service lifecycles in these runner contract checks."""

import builtins
import importlib.util
import json
from pathlib import Path
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("verify_stage24", ROOT / "scripts/verify_stage24.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


@pytest.fixture
def journal(tmp_path, monkeypatch):
    from datapilot.acceptance import load_suite

    monkeypatch.setattr(runner, "source_hashes", lambda: {})
    suite = load_suite()
    return runner.Journal.create(
        tmp_path / "24-test", suite.model_dump(mode="json"), runner.bodies_for(suite)
    )


def test_fsynced_exclusive_intent_precedes_admission(journal):
    case = journal.value["cases"][0]
    journal.begin(case)
    saved = json.loads((journal.folder / "run.json").read_text("utf-8"))
    assert saved["cases"][0]["state"] == "post_intent"
    assert runner.proof(case["admission_intent"]["path"]) == case["admission_intent"]
    with pytest.raises(RuntimeError, match="duplicate_admission"):
        journal.begin(case)


def test_http_timeout_stays_unknown_and_cannot_be_readmitted(journal):
    class FailingClient:
        def post(self, route, **kwargs):
            assert journal.value["operations"][-1]["response"] == "unknown"
            assert Path(journal.value["operations"][-1]["intent"]["path"]).is_file()
            raise TimeoutError()

    case = journal.value["cases"][0]
    journal.begin(case)
    client = runner.IntentClient(FailingClient(), journal)
    with pytest.raises(TimeoutError):
        client.post(
            "/api/v1/tasks", json=case["body"], headers={"Idempotency-Key": case["idempotency_key"]}
        )
    loaded = runner.Journal.read(journal.folder)
    assert loaded.value["cases"][0]["state"] == "post_intent"
    assert loaded.value["operations"][0]["response"] == "unknown"
    with pytest.raises(RuntimeError, match="duplicate_admission"):
        loaded.begin(loaded.value["cases"][0])


def test_admission_uuid_is_frozen(journal):
    case = journal.value["cases"][0]
    journal.begin(case)
    identifier = str(uuid4())
    journal.accepted(case, identifier)
    assert runner.Journal.read(journal.folder).value["cases"][0]["query_id"] == identifier
    case["idempotency_key"] = str(uuid4())
    journal.save()
    with pytest.raises(RuntimeError, match="admission_intent_changed"):
        runner.Journal.read(journal.folder)


def test_post_intent_contains_only_body_hash_never_credentials(journal):
    secret = "private-fixture-only-never-provider"
    row = journal.post_intent("/api/v1/auth/login", {"password": secret}, None)
    assert secret not in Path(row["intent"]["path"]).read_text("utf-8")
    assert secret not in (journal.folder / "run.json").read_text("utf-8")


def test_changed_observations_preserve_original_bytes(journal):
    journal.put("case/task.json", {"status": "failed"})
    original = runner.proof(journal.folder / "case/task.json")
    journal.put("case/task.json", {"status": "completed"})
    archives = list((journal.folder / "history").glob("*.json"))
    assert len(archives) == 1
    assert runner.proof(archives[0])["sha256"] == original["sha256"]
    assert json.loads(archives[0].read_text("utf-8")) == {"status": "failed"}


def test_dynamic_baseline_not_historical_constants():
    runner.validate_budget(
        {"calls": 987, "actual": 9_500_000, "daily": 300_000, "unsettled": 0}, 3_000_000
    )
    for facts in (
        {"actual": 99_000_000, "daily": 0, "unsettled": 0},
        {"actual": 0, "daily": 9_000_000, "unsettled": 0},
        {"actual": 0, "daily": 0, "unsettled": 1},
    ):
        with pytest.raises(RuntimeError):
            runner.validate_budget(facts, 3_000_000)


def test_limits_keep_existing_caps(journal):
    for case in journal.value["cases"]:
        assert case["body"]["limits"] == {
            "max_steps": 6,
            "max_replans": 2,
            "max_model_calls": 8,
            "max_tool_calls": 12,
            "max_cost_micro_cny": 250_000,
            "admission_seconds": 240,
        }


def test_membership_scope_checked_before_paid_admission():
    from datapilot.acceptance import load_suite
    from datapilot.semantic.catalog import digest
    from datapilot.semantic.models import TrustedScope

    suite = load_suite()
    users = {}
    for spec in suite.cases:
        scope = TrustedScope(
            principal_id=spec.principal_id,
            org_id=spec.org_id,
            label="fixture",
            metric_ids=frozenset(),
            dimension_ids=frozenset(),
            mandatory_filters=spec.mandatory_filters,
        )
        users[spec.principal_id] = {
            "principal_id": spec.principal_id,
            "org_id": spec.org_id,
            "scope": scope.model_dump(mode="json"),
            "scope_sha256": digest(scope),
        }
    runner.validate_memberships(suite, users)
    users[suite.cases[0].principal_id]["org_id"] = "wrong-org"
    with pytest.raises(RuntimeError, match="case_membership_changed"):
        runner.validate_memberships(suite, users)


@pytest.mark.parametrize("change", ["open", "unknown", "no_end", "no_duration", "legacy"])
def test_new_trace_must_be_closed_without_repair(change):
    audit = {
        "coverage": {"kind": "new_spans"},
        "spans": [{"status": "success", "ended_at": "2026-10-31T00:00:00Z", "duration_ms": 1}],
    }
    if change in {"open", "unknown"}:
        audit["spans"][0]["status"] = change
    elif change == "no_end":
        audit["spans"][0]["ended_at"] = None
    elif change == "no_duration":
        audit["spans"][0]["duration_ms"] = None
    else:
        audit["coverage"]["kind"] = "legacy"
    original = json.dumps(audit)
    with pytest.raises(RuntimeError):
        runner.verify_trace(audit)
    assert json.dumps(audit) == original


def test_disk_resume_uses_saved_oracle_without_runtime_imports(journal, monkeypatch, capsys):
    from datapilot.acceptance import load_reference, load_suite

    suite = load_suite()
    journal.put("suite.json", suite.model_dump(mode="json"))
    journal.put("reference.json", load_reference(suite))
    real_import = builtins.__import__

    def guarded(name, *args, **kwargs):
        assert name not in {
            "datapilot.config",
            "datapilot.model.provider",
            "httpx2",
            "sqlalchemy",
            "datapilot.persistence.local",
        }, name
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", guarded)
    monkeypatch.setattr(runner, "online", lambda _: pytest.fail("online reached in resume"))
    assert runner.main(["--resume", "--run", str(journal.folder)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "disk_only"
    assert result["score"]["passed"] == 0
    assert result["score"]["total"] == 12
    assert result["score"]["actual_micro"] == 0


def test_disk_score_rejects_saved_byte_tampering(journal):
    from datapilot.acceptance import load_reference, load_suite

    journal.put("suite.json", load_suite().model_dump(mode="json"))
    journal.put("reference.json", load_reference())
    (journal.folder / "reference.json").write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="saved_evidence_changed"):
        runner.disk_score(journal)


def test_observer_adoption_requires_exact_named_zero_http_fix(journal, monkeypatch):
    journal.value["status"] = "interrupted"
    monkeypatch.setattr(runner, "source_hashes", lambda: {"src/datapilot/model/provider.py": "x"})
    with pytest.raises(RuntimeError, match="explicit_observer_paths_required"):
        runner.adopt_sources(journal, ["src/datapilot/model/provider.py"])
    monkeypatch.setattr(runner, "source_hashes", lambda: {"scripts/verify_stage24.py": "x"})
    journal.post_intent("/api/v1/auth/login", {}, None)
    with pytest.raises(RuntimeError, match="source_adoption_only_zero_http_failure"):
        runner.adopt_sources(journal, ["scripts/verify_stage24.py"])


def test_parser_exposes_separate_read_only_collection():
    args = runner.parser().parse_args(["--collect", "--run", "D:/run", "--case", "monthly_core"])
    assert args.collect and not getattr(args, "continue")
    assert args.case == "monthly_core"


@pytest.mark.parametrize("fault", ["receipt", "profile"])
def test_collection_validation_failure_blocks_every_later_paid_post(journal, fault):
    """Lesson21 collected state alone must never authorize a second model task."""
    case, following = journal.value["cases"][:2]
    call_id = str(uuid4())
    journal.value["model_profile_sha256"] = ["approved-profile"]
    case.update(
        state="collected",
        query_id=str(uuid4()),
        task={"status": "completed"},
        audit={
            "coverage": {"kind": "new_spans"},
            "spans": [{"status": "success", "ended_at": "2026-10-31T00:00:00Z", "duration_ms": 1}],
        },
        ledger={"model_calls": [{"call_id": call_id, "profile_sha256": "approved-profile"}]},
        provider_receipts=[
            {"call_id": call_id, "provider_request_id": "real-id-fixture", "state": "settled"}
        ],
        envelope={"result": {"status": "completed"}},
        score={"passed": True},
    )
    if fault == "receipt":
        case.pop("provider_receipts")
    else:
        case["ledger"]["model_calls"][0]["profile_sha256"] = "wrong-profile"
    journal.save()
    with pytest.raises(RuntimeError, match="real_provider_receipt_missing|model_profile_changed"):
        runner.seal_case(journal, case)
    assert not runner.case_is_sealed(case)
    post_calls = []

    class RecordingClient:
        def post(self, route, **kwargs):
            post_calls.append(route)
            pytest.fail("new paid task admitted after an unsealed collection failure")

    client = runner.IntentClient(RecordingClient(), journal)
    # The exact centralized gate is used both before online authentication and
    # inside Journal.begin immediately before the exclusive admission intent.
    with pytest.raises(RuntimeError, match="previous_case_validation_unsealed"):
        journal.begin(following)
        client.post("/api/v1/tasks", json=following["body"])
    assert post_calls == []
    assert following["state"] == "planned"
    assert "admission_intent" not in following
    assert journal.value["operations"] == []
    # A later free collection may seal this SAME UUID after evidence is obtained.
    case["ledger"]["model_calls"][0]["profile_sha256"] = "approved-profile"
    case["provider_receipts"] = [
        {"call_id": call_id, "provider_request_id": "real-id-fixture", "state": "settled"}
    ]
    original_query = case["query_id"]
    runner.seal_case(journal, case)
    assert runner.case_is_sealed(case) and case["query_id"] == original_query
    runner.require_admission_seals(journal.value)
