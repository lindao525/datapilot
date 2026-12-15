"""Once-only journal and free replay contracts; no database or provider IO."""

import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/verify_stage21.py"
spec = importlib.util.spec_from_file_location("evaluation_runner21", SCRIPT)
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


@pytest.fixture
def journal(tmp_path):
    return runner.Journal.create(
        tmp_path / "data/evaluations/21-run",
        [
            {
                "case_id": "one",
                "owner": "local-reference",
                "body": {"question": "fixed"},
                "request_sha256": "a" * 64,
            }
        ],
        "b" * 64,
    )


def test_admission_intent_persists_before_post_and_forbids_duplicates(journal):
    case = journal.value["cases"][0]
    journal.begin(case)
    saved = runner.Journal.read(journal.folder)
    assert saved.value["cases"][0]["state"] == "post_intent"
    assert "query_id" not in saved.value["cases"][0]
    with pytest.raises(RuntimeError, match="duplicate_admission"):
        saved.begin(saved.value["cases"][0])


def test_live_creation_is_exclusive_and_keeps_original_intent(journal):
    raw = (journal.folder / "intent.json").read_bytes()
    with pytest.raises(FileExistsError):
        runner.Journal.create(journal.folder, [], "b" * 64)
    assert (journal.folder / "intent.json").read_bytes() == raw


def test_acceptance_keeps_original_key_and_is_not_a_new_admission(journal):
    case = journal.value["cases"][0]
    key = case["idempotency_key"]
    journal.begin(case)
    query = "00000000-0000-0000-0000-000000000001"
    journal.accepted(case, query)
    loaded = runner.Journal.read(journal.folder).value["cases"][0]
    assert loaded["idempotency_key"] == key
    assert loaded["query_id"] == query and loaded["state"] == "accepted"
    with pytest.raises(RuntimeError, match="duplicate_admission"):
        journal.begin(case)


def test_public_artifacts_reject_credentials_and_path_escape(journal):
    journal.sensitive = ["private-example-token"]
    with pytest.raises(RuntimeError, match="secret_in_public_evidence"):
        journal.put("bad.json", {"value": "private-example-token"})
    with pytest.raises(RuntimeError, match="output_path_escaped"):
        journal.put("../outside.json", {})
    assert not (journal.folder / "bad.json").exists()


def install_score_stub(monkeypatch, score_calls):
    def score_suite(suite, envelope):
        score_calls.append(envelope)
        return {"passed": 0, "total": 8, "missing": 8}

    monkeypatch.setitem(
        sys.modules,
        "datapilot.evaluation",
        SimpleNamespace(
            load_suite=lambda path: {},
            suite_sha256=lambda suite: "b" * 64,
            score_suite=score_suite,
        ),
    )


def test_resume_is_disk_only_before_runtime_imports(journal, monkeypatch, capsys):
    calls = []
    install_score_stub(monkeypatch, calls)
    monkeypatch.setattr(runner, "online", lambda args: pytest.fail("online path entered"))
    journal.value["data_signature"] = "c" * 64
    journal.save()
    before = runner.proof(journal.folder / "run.json")
    runner.main(["--resume", "--run", str(journal.folder)])
    assert len(calls) == 1
    assert calls[0]["cases"] == []
    assert "disk_only_scored" in capsys.readouterr().out
    assert runner.proof(journal.folder / "run.json") == before


def test_resume_rejects_mutated_frozen_files_before_scoring(journal, monkeypatch):
    calls = []
    install_score_stub(monkeypatch, calls)
    journal.value["data_signature"] = "c" * 64
    journal.put("one/task.json", {"value": 1})
    (journal.folder / "one/task.json").write_text('{"value":2}', "utf-8")
    with pytest.raises(RuntimeError, match="saved_file_sha_mismatch"):
        runner.disk_score(journal)
    assert calls == []


def test_resume_rejects_changed_embedded_envelope(journal, monkeypatch):
    calls = []
    install_score_stub(monkeypatch, calls)
    journal.value["data_signature"] = "c" * 64
    journal.put("one/envelope.json", {"case_id": "one", "result": None})
    journal.value["cases"][0]["envelope"] = {"case_id": "one", "result": {"forged": True}}
    with pytest.raises(RuntimeError, match="saved_envelope_changed"):
        runner.disk_score(journal)
    assert not calls


def test_saved_unknown_admission_is_never_converted_to_planned(journal):
    journal.begin(journal.value["cases"][0])
    reloaded = runner.Journal.read(journal.folder)
    assert reloaded.value["cases"][0]["state"] == "post_intent"
    assert (
        json.loads((journal.folder / "intent.json").read_text("utf-8"))["cases"][0][
            "idempotency_key"
        ]
        == reloaded.value["cases"][0]["idempotency_key"]
    )


def test_cli_collect_requires_run_and_private_file():
    with pytest.raises(RuntimeError, match="password_file_required"):
        runner.main(["--collect"])
    with pytest.raises(RuntimeError, match="run_required"):
        runner.main(["--collect", "--password-file", "private-placeholder.json"])


def test_download_digest_mismatch_is_rejected_before_disk_write(journal):
    client = SimpleNamespace(
        get=lambda *args, **kwargs: SimpleNamespace(status_code=200, content=b"changed")
    )
    case = {"query_id": "query", "case_id": "one"}
    dto = {
        "report_id": "report",
        "files": [
            {
                "download_url": "/api/v1/tasks/query/reports/report/files/html",
                "size": 7,
                "sha256": "0" * 64,
                "file_id": "html",
            }
        ],
    }
    with pytest.raises(RuntimeError, match="download_sha_mismatch"):
        runner.artifact_bytes(journal, case, client, "memory-token", dto)
    assert not (journal.folder / "one/downloads").exists()


@pytest.mark.parametrize(
    "change,code",
    [
        ({"active": [{"query_id": "foreign"}]}, "unrelated_eligible_work"),
        ({"unsettled": 1}, "global_budget_unsettled_or_overrun"),
        ({"daily": 9_999_999}, "suite_budget_not_available"),
        ({"actual": 99_999_999}, "suite_budget_not_available"),
    ],
)
def test_preflight_blocks_unrelated_work_and_unavailable_budget(change, code):
    values = {
        "active": [],
        "known": {"owned"},
        "unsettled": 0,
        "actual": 100,
        "daily": 10,
        "remaining": 2,
    }
    with pytest.raises(RuntimeError, match=code):
        runner.preflight(**(values | change))


def test_previous_worker_cleanup_failure_never_allows_new_worker():
    entry = {"worker": {"launcher_pid": 123, "gracefully_stopped": False, "exit_code": None}}
    with pytest.raises(RuntimeError, match="previous_owned_process_cleanup_requires_inspection"):
        runner.prior_processes_stopped([entry])
    runner.prior_processes_stopped(
        [{"worker": {"launcher_pid": 123, "gracefully_stopped": True, "exit_code": 0}}]
    )
    with pytest.raises(RuntimeError, match="previous_owned_process_cleanup_requires_inspection"):
        runner.prior_processes_stopped([{"worker": {"intent": "start", "component": "worker"}}])


def test_journal_rejects_changed_stable_idempotency_key(journal):
    path = journal.folder / "run.json"
    altered = json.loads(path.read_text("utf-8"))
    altered["cases"][0]["idempotency_key"] = "00000000-0000-0000-0000-000000000099"
    path.write_text(json.dumps(altered), "utf-8")
    with pytest.raises(RuntimeError, match="original_admission_intent_changed"):
        runner.Journal.read(journal.folder)


def test_online_journal_excludes_concurrent_continuation(journal):
    lock = runner.acquire_run(journal.folder)
    with pytest.raises(FileExistsError):
        runner.acquire_run(journal.folder)
    runner.release_run(lock)
    second = runner.acquire_run(journal.folder)
    runner.release_run(second)


@pytest.mark.parametrize(
    "mutation,code",
    [
        ({"query_id": "00000000-0000-0000-0000-000000000002"}, "task_audit_query_binding_mismatch"),
        ({"trace_id": "f" * 32}, "audit_trace_binding_mismatch"),
        ({"integrity": {"ok": False, "codes": ["conflict"]}}, "audit_integrity_failure"),
        ({"coverage": {"truncated": {"events": True}}}, "audit_truncated"),
    ],
)
def test_collection_rejects_foreign_or_incomplete_audit(mutation, code):
    query = "00000000-0000-0000-0000-000000000001"
    task = {"query_id": query, "result": None}
    audit = {
        "query_id": query,
        "trace_id": query.replace("-", ""),
        "integrity": {"ok": True, "codes": []},
        "coverage": {"truncated": {}},
    }
    with pytest.raises(RuntimeError, match=code):
        runner.validate_bindings(task, audit | mutation, query, {})


def test_resume_refuses_a_changed_grader_without_rewriting_historical_score(journal, monkeypatch):
    calls = []
    install_score_stub(monkeypatch, calls)
    journal.value["grading_source_sha256"] = {"source.py": "a" * 64}
    journal.save()
    before = runner.proof(journal.folder / "run.json")
    monkeypatch.setattr(runner, "grading_sources", lambda: {"source.py": "b" * 64})
    with pytest.raises(RuntimeError, match="grading_source_changed"):
        runner.disk_score(journal)
    assert not calls and runner.proof(journal.folder / "run.json") == before


@pytest.fixture
def report_gap(journal):
    query = "00000000-0000-0000-0000-000000000001"
    report = "00000000-0000-0000-0000-000000000002"
    span_id = "00000000-0000-0000-0000-000000000003"
    span = {
        "span_id": span_id,
        "kind": "report",
        "name": "report_publish",
        "status": "open",
        "report_id": report,
        "ended_at": None,
        "duration_ms": None,
    }
    case = journal.value["cases"][0]
    case.update(
        {
            "query_id": query,
            "report_id": report,
            "task": {"status": "completed"},
            "audit": {"query_id": query, "trace_id": query.replace("-", ""), "spans": [span]},
        }
    )
    journal.value["grading_source_sha256"] = {"source": "a" * 64}
    directory = journal.folder.parent.parent / "verification/frozen"
    directory.mkdir(parents=True)
    archived = directory / "run.json"
    runner.atomic(archived, copy.deepcopy(journal.value))
    path = directory / "proof.json"
    runner.atomic(
        path,
        {
            "status": "preserved_collection_guard_failure",
            "safe_error_code": "collected_audit_still_open",
            "files": [runner.proof(archived)],
        },
    )
    return journal, path, case, span


def test_report_gap_requires_exact_frozen_failure_and_ready_report(report_gap):
    journal, path, case, span = report_gap
    runner.record_report_gaps(journal, [span["span_id"]], path)
    decisions = journal.value["telemetry_gap_decisions"]
    unknown, gaps = runner.classify_open_spans(case["audit"], case, decisions, {case["report_id"]})
    assert not unknown and len(gaps) == 1 and gaps[0]["timing_complete"] is False
    assert gaps[0]["frozen_run"]["sha256"] == runner.sha((path.parent / "run.json").read_bytes())
    assert span["status"] == "open" and span["duration_ms"] is None
    runner.record_report_gaps(journal, [span["span_id"]], path)
    assert len(journal.value["telemetry_gap_decisions"]) == 1


@pytest.mark.parametrize(
    "change",
    [
        {"kind": "model"},
        {"name": "another_operation"},
        {"ended_at": "2026-10-29T00:00:00Z"},
        {"duration_ms": 1},
        {"report_id": "00000000-0000-0000-0000-000000000099"},
    ],
)
def test_recorded_report_gap_never_exempts_other_kinds_or_changed_timing(report_gap, change):
    journal, path, case, span = report_gap
    runner.record_report_gaps(journal, [span["span_id"]], path)
    modified = copy.deepcopy(case["audit"])
    modified["spans"][0].update(change)
    with pytest.raises(RuntimeError, match="recorded_report_gap_binding_invalid"):
        runner.classify_open_spans(
            modified, case, journal.value["telemetry_gap_decisions"], {case["report_id"]}
        )


def test_default_open_spans_and_new_unacknowledged_report_still_block(report_gap):
    journal, path, case, span = report_gap
    unknown, gaps = runner.classify_open_spans(case["audit"], case, [], {case["report_id"]})
    assert unknown == [span["span_id"]] and not gaps
    runner.record_report_gaps(journal, [span["span_id"]], path)
    new_span = dict(span, span_id="00000000-0000-0000-0000-000000000004")
    audit = dict(case["audit"], spans=[span, new_span])
    unknown, gaps = runner.classify_open_spans(
        audit, case, journal.value["telemetry_gap_decisions"], {case["report_id"]}
    )
    assert unknown == [new_span["span_id"]] and len(gaps) == 1


def test_recorded_report_gap_requires_live_ready_proof(report_gap):
    journal, path, case, span = report_gap
    runner.record_report_gaps(journal, [span["span_id"]], path)
    with pytest.raises(RuntimeError, match="recorded_report_gap_binding_invalid"):
        runner.classify_open_spans(
            case["audit"], case, journal.value["telemetry_gap_decisions"], set()
        )


def test_report_gap_rejects_changed_archive_and_unknown_uuid(report_gap):
    journal, path, case, span = report_gap
    with pytest.raises(RuntimeError, match="report_gap_not_in_frozen_failure"):
        runner.record_report_gaps(journal, ["00000000-0000-0000-0000-000000000099"], path)
    (path.parent / "run.json").write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="report_gap_frozen_run_changed"):
        runner.record_report_gaps(journal, [span["span_id"]], path)


def test_report_gap_publication_separates_quality_from_telemetry_and_replays_read_only(
    report_gap, monkeypatch
):
    journal, path, case, span = report_gap
    calls = []
    install_score_stub(monkeypatch, calls)
    monkeypatch.setattr(runner, "grading_sources", lambda: journal.value["grading_source_sha256"])
    runner.record_report_gaps(journal, [span["span_id"]], path)
    journal.value.update(
        {
            "data_signature": "c" * 64,
            "telemetry_complete": False,
            "telemetry_gaps": journal.value["telemetry_gap_decisions"],
            "database_delta": {"new_calls": 2, "actual_micro": 5132},
            "after": {"actual_micro": 105132},
        }
    )
    runner.disk_score(journal, persist=True)
    published = json.loads((journal.folder / "evaluation.json").read_text("utf-8"))
    assert published["assessment_scope"] == "business_quality"
    assert published["telemetry_complete"] is False and len(published["telemetry_gaps"]) == 1
    assert published["billing"] == {
        "new_calls": 2,
        "actual_micro": 5132,
        "cumulative_actual_micro": 105132,
    }
    markdown = (journal.folder / "evaluation.md").read_text("utf-8")
    assert "观测完整性：不完整" in markdown and "0.005132 元" in markdown
    before = runner.proof(journal.folder / "run.json")
    runner.disk_score(journal)
    assert runner.proof(journal.folder / "run.json") == before
