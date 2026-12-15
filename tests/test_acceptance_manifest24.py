"""Only the new file collector: no service, provider, SQL or old regression runs."""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from datapilot.acceptance.manifest import (
    EvidenceFiles,
    canonical_question,
    digest,
    official_cost,
    pointer,
    reference_context,
    verify_business,
    verify_official_completion,
    verify_partial_collection,
    verify_run_proofs,
    verify_xml_case,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    "path,expected",
    [
        ("", {"a/b": {"~x": [0, False, None]}}),
        ("/a~1b/~0x/0", 0),
        ("/a~1b/~0x/1", False),
        ("/a~1b/~0x/2", None),
    ],
)
def test_pointer_keeps_false_zero_null(path, expected):
    assert pointer({"a/b": {"~x": [0, False, None]}}, path) == expected


@pytest.mark.parametrize("path", ["x", "/~2", "/items/01", "/items/-"])
def test_pointer_rejects_invalid_path(path):
    with pytest.raises((ValueError, KeyError)):
        pointer({"items": [1]}, path)


def test_scope_and_full_sequence_are_identity():
    scope = {"principal_id": "a", "org_id": "o", "mandatory_filters": []}
    request = {"metrics": ["a", "b"], "group_by": ["x", "y"], "filters": []}
    swapped = deepcopy(request)
    swapped["metrics"].reverse()
    assert canonical_question(scope, [request]) == canonical_question(scope, [swapped])
    assert digest(canonical_question(scope, [request])) != digest(
        canonical_question(scope, [request, request])
    )
    assert canonical_question(scope, [request]) != canonical_question(
        dict(scope, org_id="other"), [request]
    )


def test_file_missing_changed_sha_and_false_are_not_pass(tmp_path):
    (tmp_path / "source.json").write_text('{"value": false}', encoding="utf-8")
    files = EvidenceFiles(tmp_path)
    common = dict(
        pointer_path="/value",
        expected=False,
        category="security",
        classification="offline",
        scope="test",
        limitation="test",
    )
    assert files.claim(source="source.json", **common)["status"] == "passed"
    assert files.claim(source="absent.json", **common)["status"] == "pending"
    assert files.claim(source="source.json", source_sha256="0" * 64, **common)["status"] == "failed"
    assert files.claim(source="source.json", **dict(common, expected=0))["status"] == "failed"
    with pytest.raises(ValueError, match="outside workspace"):
        files.read("../outside.json")


@pytest.fixture(scope="module")
def historical_context():
    files = EvidenceFiles(ROOT)
    inventory = files.read("data/verification/24-historical-inventory.json")
    for name, spec in inventory["sources"].items():
        files.read(name, spec["sha256"])
    events, proof = reference_context(ROOT)
    return files, inventory, events, proof


def test_historical_18_real_frozen_questions_all_independent_cells(historical_context):
    files, inventory, events, proof = historical_context
    results = [
        verify_business(
            files,
            identifier=case["inventory_id"],
            source=case["source"],
            result_pointer=case["result_pointer"],
            requests=case["request_sequence"],
            scope=case["scope"],
            events=events,
            classification="historical_legacy_adoption",
            expected_sha256=case["source_sha256"],
            inventory=case,
        )
        for case in inventory["cases"]
    ]
    assert all(r["status"] == "passed" for r in results), [
        (r["id"], r.get("reason")) for r in results if r["status"] != "passed"
    ]
    assert len({r["fingerprint_sha256"] for r in results}) == 18
    assert sum(r["multistep"] for r in results) == 6
    assert (
        proof["manifest_sha256"]
        == hashlib.sha256(Path(proof["manifest_source"]).read_bytes()).hexdigest()
    )


def test_inventory_numeric_pointer_corruption_is_detected(historical_context):
    files, inventory, events, _ = historical_context
    case = deepcopy(inventory["cases"][0])
    case["actual_numeric_values"][0]["value"] += 1
    result = verify_business(
        files,
        identifier="bad",
        source=case["source"],
        result_pointer=case["result_pointer"],
        requests=case["request_sequence"],
        scope=case["scope"],
        events=events,
        classification="test",
        inventory=case,
    )
    assert result["status"] == "failed"
    assert "numeric pointer mismatch" in result["reason"]


def test_oracle_rejects_modified_answer_even_without_inventory(tmp_path, historical_context):
    files, inventory, events, _ = historical_context
    case = inventory["cases"][0]
    source = deepcopy(files.read(case["source"]))
    answer = pointer(source, case["result_pointer"] + "/answer")
    answer["totals"]["net_sales"]["value"] += 1
    (tmp_path / "bad.json").write_text(json.dumps(source), encoding="utf-8")
    result = verify_business(
        EvidenceFiles(tmp_path),
        identifier="bad",
        source="bad.json",
        result_pointer=case["result_pointer"],
        requests=case["request_sequence"],
        scope=case["scope"],
        events=events,
        classification="test",
    )
    assert result["status"] == "failed"
    assert "independent Python oracle" in result["reason"]


def test_xml_index_requires_original_unique_passing_case(tmp_path):
    raw = (
        b'<testsuite><testcase name="a" classname="x"/>'
        b'<testcase name="b"><skipped/></testcase></testsuite>'
    )
    (tmp_path / "proof.xml").write_bytes(raw)
    spec = {
        "raw_xml_source": "proof.xml",
        "raw_xml_sha256": hashlib.sha256(raw).hexdigest(),
        "raw_xml_name": "a",
        "raw_xml_classname": "x",
    }
    assert verify_xml_case(EvidenceFiles(tmp_path), spec)["raw_xml_name"] == "a"
    with pytest.raises(ValueError, match="failed or skipped"):
        verify_xml_case(
            EvidenceFiles(tmp_path), dict(spec, raw_xml_name="b", raw_xml_classname=None)
        )
    with pytest.raises(ValueError, match="SHA mismatch"):
        verify_xml_case(EvidenceFiles(tmp_path), dict(spec, raw_xml_sha256="0" * 64))


def test_e2e_cost_counts_settled_rows_and_reconciles_batch():
    def case(index):
        row = {
            "call_id": str(index),
            "state": "settled",
            "overrun": False,
            "actual_micro": 7,
            "input_tokens": 20,
            "output_tokens": 5,
        }
        return {"ledger": {"model_calls": [row], "actual_micro": 7}}

    run = {
        "cases": [case(i) for i in range(12)],
        "before": {"actual_micro": 100},
        "after": {"actual_micro": 184},
    }
    result = official_cost(run)
    assert result["status"] == "passed"
    assert result["model_calls"] == 12
    assert result["actual_micro_cny"] == 84
    run["cases"][0]["ledger"]["model_calls"][0]["state"] = "reserved"
    assert official_cost(run)["status"] == "failed"


def test_adopted_claims_match_all_original_bytes_and_xml_nodes():
    files = EvidenceFiles(ROOT)
    adopted = files.read("data/verification/24-adopted-evidence.json")
    for spec in adopted["claims"]:
        assert files.read(spec["source"], spec["source_sha256"]) is not None
        observed = pointer(files.documents[spec["source"]], spec["pointer"])
        assert type(observed) is type(spec["expected"])
        assert observed == spec["expected"], spec["id"]
        if "raw_xml_source" in spec:
            verify_xml_case(files, spec)


def test_run_proofs_detect_changed_current_source(tmp_path):
    folder = tmp_path / "run"
    folder.mkdir()
    (tmp_path / "source.py").write_bytes(b"original")
    intent = {
        "run_id": "run",
        "suite": {},
        "suite_sha256": "s",
        "cases": [],
        "source_sha256": {"source.py": hashlib.sha256(b"original").hexdigest()},
    }
    raw = json.dumps(intent).encode()
    (folder / "intent.json").write_bytes(raw)
    run = dict(
        intent,
        source_archives=[],
        files=[],
        intent_proof={
            "path": str(folder / "intent.json"),
            "bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
    )
    assert verify_run_proofs(EvidenceFiles(tmp_path), run, "run") == 1
    (tmp_path / "source.py").write_bytes(b"changed")
    with pytest.raises(ValueError, match="current source differs"):
        verify_run_proofs(EvidenceFiles(tmp_path), run, "run")


def _completed_official_documents():
    """Runner-shaped final disk observations, including provider and MCP receipts."""
    cases, events = [], []
    for index in range(12):
        call = {
            "call_id": str(index),
            "state": "settled",
            "overrun": False,
            "profile_sha256": "approved",
            "input_tokens": 20,
            "output_tokens": 5,
            "actual_micro": 7,
        }
        case = {
            "case_id": f"q{index}",
            "query_id": f"query{index}",
            "state": "collected",
            "task": {"status": "completed"},
            "envelope": {"result": {"status": "completed"}},
            "audit": {
                "tool_calls": [
                    {"client_call_id": f"client{index}", "server_call_id": f"server{index}"}
                ]
            },
            "ledger": {"model_calls": [call], "actual_micro": 7},
            "provider_receipts": [dict(call, provider_request_id=f"provider{index}")],
            "score": {"case_id": f"q{index}", "passed": True},
        }
        payload = {
            k: case[k]
            for k in (
                "query_id",
                "task",
                "audit",
                "ledger",
                "provider_receipts",
                "envelope",
                "score",
            )
        }
        case["validation_seal_sha256"] = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode()
        ).hexdigest()
        cases.append(case)
        events.extend(
            [
                {"client_call_id": f"client{index}", "event": "started"},
                {
                    "client_call_id": f"client{index}",
                    "event": "finished",
                    "call_id": f"server{index}",
                },
            ]
        )
    run = {
        "status": "verified",
        "old_rows_preserved": True,
        "logout_errors": [],
        "sessions": ["revoked_session"],
        "cases": cases,
        "model_profile_sha256": ["approved"],
        "before": {"actual_micro": 100, "tables": {"platform.model_calls": {}}},
        "after": {"actual_micro": 184, "tables": {"platform.model_calls": {}}},
        "database_delta": {
            "new_calls": 12,
            "actual_micro": 84,
            "tables": {"platform.model_calls": {"new_rows": 12}},
        },
        "quality": {
            "total": 12,
            "passed": 12,
            "old_rows_preserved": True,
            "sessions_revoked": True,
            "model_calls": 12,
            "actual_micro": 84,
            "cases": [
                {"case_id": c["case_id"], "passed": True, "validation_sealed": True} for c in cases
            ],
        },
        "final_validation": {
            key: True
            for key in (
                "database_delta_verified",
                "mcp_audit_verified",
                "old_artifacts_preserved",
                "old_rows_preserved",
                "provider_receipts_verified",
                "sessions_revoked",
            )
        },
    }
    return run, {"client_calls": 12, "server_events": events, "log_files": []}


def test_official_completion_accepts_full_verified_runner_documents():
    run, receipts = _completed_official_documents()
    assert verify_official_completion(run, receipts)["status"] == "passed"


def test_official_completion_rejects_interrupted_or_incomplete_even_if_all_scores_true():
    run, receipts = _completed_official_documents()
    for status in ("interrupted", "partial_collected"):
        interrupted = dict(run, status=status)
        assert all(c["score"]["passed"] is True for c in interrupted["cases"])
        with pytest.raises(ValueError, match="verified terminal state"):
            verify_official_completion(interrupted, receipts)
    for key in ("database_delta", "quality", "logout_errors", "final_validation"):
        incomplete = deepcopy(run)
        incomplete.pop(key)
        with pytest.raises(ValueError):
            verify_official_completion(incomplete, receipts)
    unsealed = deepcopy(run)
    unsealed["cases"][0].pop("validation_seal_sha256")
    with pytest.raises(ValueError, match="validation seal"):
        verify_official_completion(unsealed, receipts)


PARTIAL_COLLECTION = (
    "data/acceptance24/partial-report/verification/"
    "partial-report24-collected-6ee1f1c273484deeba7fd990b957d36b.json"
)


def test_partial_collection_adopts_actual_same_query_without_rewriting_failed_original():
    files = EvidenceFiles(ROOT)
    result = verify_partial_collection(files, PARTIAL_COLLECTION)
    assert result["status"] == "passed"
    assert result["query_id"] == "078927f3-225e-4909-8ff8-f3e6ef4ed7af"
    assert result["original_status"] == "failed"
    assert result["original_delta_available"] is False
    assert result["immutable_workflow_verified"] is True
    assert (
        files.read(result["original_source"], result["original_source_sha256"])["status"]
        == "failed"
    )


def test_partial_collection_rejects_wrong_query_or_invented_original_delta(monkeypatch):
    files = EvidenceFiles(ROOT)
    original_read = files.read
    actual = original_read(PARTIAL_COLLECTION)
    for path, bad_value in (("wrong_query", "wrong-query"), ("invented_baseline", True)):
        changed = deepcopy(actual)
        if path == "wrong_query":
            changed["query_history"]["query_id"] = bad_value
        else:
            changed["original_delta_available"] = bad_value
        monkeypatch.setattr(
            files,
            "read",
            lambda name, expected_sha256=None, frozen=changed: (
                frozen if name == PARTIAL_COLLECTION else original_read(name, expected_sha256)
            ),
        )
        with pytest.raises(ValueError, match="query identity|missing original baseline"):
            verify_partial_collection(files, PARTIAL_COLLECTION)
