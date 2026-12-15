"""Cross-source adoption and UUID accounting; no database, provider or old tests."""

import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

import datapilot.acceptance.manifest as manifest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def actual_closure():
    files = manifest.EvidenceFiles(ROOT)
    name = "data/verification/24-partial-finalize-source-supplement-20261031/manifest.json"
    supplement = files.read(name)
    proof = {"path": str(ROOT / name), **files.sources[name]}
    closure, adopted = manifest.verify_adoption_closure(files, supplement["closure"], proof)
    return files, supplement["closure"], proof, closure, adopted


def test_original_three_seals_profiles_and_current_independent_cells(actual_closure):
    files, _, _, closure, adopted = actual_closure
    assert len(adopted) == 3
    assert closure["partial_finalization"]["failed_case_ids"] == ["sep_east_category_core"]
    original = files.read(closure["original_run"]["path"], closure["original_run"]["sha256"])
    suite = files.read("evals/retail-acceptance-v24.json")
    events, _ = manifest.reference_context(ROOT)
    for case_id in adopted:
        index = next(i for i, case in enumerate(original["cases"]) if case["case_id"] == case_id)
        spec = next(case for case in suite["cases"] if case["id"] == case_id)
        scope = {key: spec[key] for key in ("principal_id", "org_id", "mandatory_filters")}
        result = manifest.verify_business(
            files,
            identifier=case_id,
            source=closure["original_run"]["path"],
            expected_sha256=closure["original_run"]["sha256"],
            result_pointer=f"/cases/{index}/envelope/result",
            requests=spec["expected_requests"],
            scope=scope,
            events=events,
            classification="adopted_old_source_not_fresh",
        )
        assert result["status"] == "passed", result
        with pytest.raises(ValueError, match="source-approved profile"):
            manifest._verify_case_receipts(adopted[case_id], ["a-foreign-new-profile"])


def test_source_failed_case_cannot_enter_adopted_set(actual_closure, monkeypatch):
    files, closure_proof, supplement_proof, closure, approved = actual_closure
    monkeypatch.setattr(manifest, "verify_adoption_closure", lambda *args: (closure, approved))
    cases = [dict(case, state="adopted") for case in closure["cases"]]
    run = {
        "cases": cases,
        "cohort_adoption": {
            "format": "stage24.cohort-adoption.v1",
            "fresh_case_count": 9,
            "fresh_cap_micro": 2_250_000,
            "course_cap_micro": 3_005_539,
            "proofs": [],
            "closure": closure_proof,
            "observer_source_supplement": supplement_proof,
            "source_run": closure["original_run"],
            "adopted_case_ids": list(approved),
        },
    }
    with pytest.raises(ValueError, match="failed or unapproved"):
        manifest.verify_cohort_adoption(files, run, "unused-unit-fixture")


def cohort_documents():
    cases, known_rows, events = [], [], []
    for index in range(12):
        old = index < 3
        rows = [
            {
                "call_id": f"{'old' if old else 'new'}-{index}-{n}",
                "state": "settled",
                "overrun": False,
                "profile_sha256": "old-profile" if old else "new-profile",
                "input_tokens": 20,
                "output_tokens": 5,
                "actual_micro": 7 if old else 5,
            }
            for n in range(2)
        ]
        case = {
            "case_id": f"case{index}",
            "query_id": f"query{index}",
            "state": "adopted" if old else "collected",
            "task": {"status": "completed"},
            "envelope": {"result": {"status": "completed"}},
            "score": {"passed": True},
            "ledger": {"model_calls": rows, "actual_micro": sum(r["actual_micro"] for r in rows)},
            "provider_receipts": [
                dict(row, provider_request_id=f"test-provider-{row['call_id']}") for row in rows
            ],
            "audit": {
                "coverage": {"kind": "new_spans"},
                "spans": [{"status": "success", "ended_at": "unit-fixture", "duration_ms": 1}],
                "tool_calls": [
                    {"client_call_id": f"client{index}", "server_call_id": f"server{index}"}
                ],
            },
        }
        if old:
            case["adopted_from"] = {"source_profile_sha256": ["old-profile"]}
            known_rows.append({"ledger": deepcopy(case["ledger"])})
        else:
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
        case["validation_seal_sha256"] = manifest._case_seal(case)
        cases.append(case)
    failed_rows = [
        {
            "call_id": f"known-failure-{index}",
            "state": "settled",
            "overrun": False,
            "profile_sha256": "old-profile",
            "input_tokens": 20,
            "output_tokens": 5,
            "actual_micro": 11,
        }
        for index in range(4)
    ]
    known_rows.append({"ledger": {"model_calls": failed_rows, "actual_micro": 44}})
    ids = [r["call_id"] for a in known_rows for r in a["ledger"]["model_calls"]]
    run = {
        "status": "verified",
        "cases": cases,
        "model_profile_sha256": ["new-profile"],
        "cohort_adoption": {"course_cap_micro": 3_005_539},
        "fresh_cap_micro": 2_250_000,
        "known_attempt_billing": {
            "attempts": known_rows,
            "model_calls": 10,
            "actual_micro": 86,
            "call_ids": ids,
            "failed_attempt_call_ids": [r["call_id"] for r in failed_rows],
            "failed_attempt_actual_micro": 44,
        },
        "before": {
            "model_calls": 100,
            "actual_micro": 1000,
            "tables": {"platform.model_calls": {}},
        },
        "after": {"model_calls": 118, "actual_micro": 1090, "tables": {"platform.model_calls": {}}},
        "database_delta": {
            "new_calls": 18,
            "actual_micro": 90,
            "tables": {"platform.model_calls": {}},
        },
        "old_rows_preserved": True,
        "logout_errors": [],
        "sessions": ["revoked-unit-session"],
        "final_validation": {
            k: True
            for k in (
                "database_delta_verified",
                "mcp_audit_verified",
                "old_artifacts_preserved",
                "old_rows_preserved",
                "provider_receipts_verified",
                "sessions_revoked",
            )
        },
        "quality": {
            "total": 12,
            "passed": 12,
            "model_calls": 24,
            "actual_micro": 132,
            "old_rows_preserved": True,
            "sessions_revoked": True,
            "fresh_case_count": 9,
            "adopted_case_count": 3,
            "fresh_model_calls": 18,
            "fresh_actual_micro": 90,
            "adopted_model_calls": 6,
            "adopted_actual_micro": 42,
            "course_actual_micro": 176,
            "cases": [
                {"case_id": c["case_id"], "passed": True, "validation_sealed": True} for c in cases
            ],
        },
    }
    return run, {"client_calls": 9, "server_events": events}


def test_cohort_cost_deduplicates_adoption_and_keeps_failed_attempts():
    run, _ = cohort_documents()
    cost = manifest.official_cost(run)
    assert cost["status"] == "passed"
    assert cost["actual_micro_cny"] == 132
    assert cost["course_actual_micro_cny"] == 176
    assert cost["known_failed_actual_micro_cny"] == 44
    assert cost["fresh_model_calls"] == 18
    assert cost["course_distinct_model_calls"] == 28
    changed = deepcopy(run)
    changed["after"]["actual_micro"] += 42
    assert manifest.official_cost(changed)["status"] == "failed"
    changed = deepcopy(run)
    changed["known_attempt_billing"]["attempts"].append(
        changed["known_attempt_billing"]["attempts"][0]
    )
    assert manifest.official_cost(changed)["status"] == "failed"


def test_cohort_completion_requires_cross_source_proof_and_fresh_only_mcp():
    run, receipts = cohort_documents()
    proof = {"status": "passed"}
    complete = manifest.verify_official_completion(run, receipts, proof)
    assert complete["status"] == "passed"
    assert complete["adopted_cases"] == 3 and complete["fresh_cases"] == 9
    with pytest.raises(ValueError, match="cross-source adoption proofs"):
        manifest.verify_official_completion(run, receipts)
    changed = deepcopy(run)
    changed["status"] = "interrupted"
    with pytest.raises(ValueError, match="verified terminal state"):
        manifest.verify_official_completion(changed, receipts, proof)
    changed = deepcopy(run)
    changed["cases"][0]["provider_receipts"][0]["profile_sha256"] = "new-profile"
    with pytest.raises(ValueError, match="seal incomplete"):
        manifest.verify_official_completion(changed, receipts, proof)


def flat_two_group_documents():
    run, receipts = cohort_documents()
    known = run["known_attempt_billing"]
    for index in (3, 4, 5):
        case = run["cases"][index]
        case["state"] = "adopted"
        case["adopted_from"] = {"source_profile_sha256": ["middle-profile"]}
        for row in case["ledger"]["model_calls"]:
            row.update(profile_sha256="middle-profile", actual_micro=9)
        for row in case["provider_receipts"]:
            row.update(profile_sha256="middle-profile", actual_micro=9)
        case["ledger"]["actual_micro"] = 18
        case["validation_seal_sha256"] = manifest._case_seal(case)
        known["attempts"].append({"ledger": deepcopy(case["ledger"])})
    failed = [
        {
            "call_id": f"second-failure-{n}",
            "state": "settled",
            "overrun": False,
            "profile_sha256": "middle-profile",
            "input_tokens": 20,
            "output_tokens": 5,
            "actual_micro": 13,
        }
        for n in range(3)
    ]
    known["attempts"].append({"ledger": {"model_calls": failed, "actual_micro": 39}})
    known.update(
        model_calls=19,
        actual_micro=179,
        call_ids=[row["call_id"] for a in known["attempts"] for row in a["ledger"]["model_calls"]],
        failed_attempt_call_ids=known["failed_attempt_call_ids"] + [r["call_id"] for r in failed],
        failed_attempt_actual_micro=83,
    )
    run["cohort_adoption"]["source_groups"] = [{}, {}]
    run["fresh_cap_micro"] = 1_500_000
    run["before"].update(model_calls=200, actual_micro=2000)
    run["after"].update(model_calls=212, actual_micro=2060)
    run["database_delta"].update(new_calls=12, actual_micro=60)
    run["quality"].update(
        fresh_case_count=6,
        adopted_case_count=6,
        model_calls=24,
        actual_micro=156,
        fresh_model_calls=12,
        fresh_actual_micro=60,
        adopted_model_calls=12,
        adopted_actual_micro=96,
        course_actual_micro=239,
    )
    events = [
        e for e in receipts["server_events"] if int(e["client_call_id"].removeprefix("client")) >= 6
    ]
    return run, {"client_calls": 6, "server_events": events}


def test_flat_two_group_accounting_and_strict_final_closure():
    run, receipts = flat_two_group_documents()
    cost = manifest.official_cost(run)
    assert cost["status"] == "passed"
    assert (cost["adopted_case_count"], cost["fresh_case_count"]) == (6, 6)
    assert cost["known_prior_model_calls"] == 19
    assert cost["known_failed_model_calls"] == 7
    assert cost["known_failed_actual_micro_cny"] == 83
    assert cost["actual_micro_cny"] == 156
    assert cost["course_actual_micro_cny"] == 239
    proof = {"status": "passed", "adopted_cases": 6, "fresh_cases": 6}
    assert manifest.verify_official_completion(run, receipts, proof)["sealed_cases"] == 12
    changed = deepcopy(run)
    changed["after"]["actual_micro"] += 96
    assert manifest.official_cost(changed)["status"] == "failed"
    changed = deepcopy(run)
    changed["status"] = "partial_collected"
    with pytest.raises(ValueError, match="verified terminal state"):
        manifest.verify_official_completion(changed, receipts, proof)


def test_flat_layout_rejects_unbounded_recursive_duplicate_or_copied_sources(
    actual_closure, monkeypatch
):
    files, closure_proof, supplement_proof, closure, approved = actual_closure
    monkeypatch.setattr(manifest, "verify_adoption_closure", lambda *args: (closure, approved))
    group = {
        "closure": closure_proof,
        "observer_source_supplement": supplement_proof,
        "source_run": closure["original_run"],
        "adopted_case_ids": list(approved),
        "proofs": [],
    }
    adoption = {
        "format": "stage24.cohort-adoption.v1",
        "source_groups": [group, group],
        "fresh_case_count": 6,
        "fresh_cap_micro": 1_500_000,
        "course_cap_micro": 3_005_539,
        "adopted_case_ids": list(approved) + ["unit-extra-1", "unit-extra-2", "unit-extra-3"],
        "proofs": [],
    }
    run = {"cohort_adoption": adoption, "cases": []}
    with pytest.raises(ValueError, match="duplicate case"):
        manifest.verify_cohort_adoption(files, run, "unused-unit-fixture")
    bad = deepcopy(run)
    bad["cohort_adoption"]["source_groups"] = [group] * 13
    with pytest.raises(ValueError, match="one to twelve flat"):
        manifest.verify_cohort_adoption(files, bad, "unused-unit-fixture")
    bad = deepcopy(run)
    bad["cohort_adoption"]["source_groups"][0]["source_groups"] = []
    with pytest.raises(ValueError, match="recursive adoption"):
        manifest.verify_cohort_adoption(files, bad, "unused-unit-fixture")
    original_read = files.read
    original = deepcopy(original_read(group["source_run"]["path"]))
    for case in original["cases"]:
        if case["case_id"] in approved:
            case["state"] = "adopted"
    monkeypatch.setattr(
        files,
        "read",
        lambda name, expected_sha256=None: (
            original
            if name == group["source_run"]["path"]
            else original_read(name, expected_sha256)
        ),
    )
    with pytest.raises(ValueError, match="direct execution"):
        manifest.verify_cohort_adoption(files, run, "unused-unit-fixture")


def write_json_proof(path, value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True).encode()
    path.write_bytes(raw)
    return {"path": str(path), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def test_dynamic_single_adoptable_closure_preserves_unsealed_but_numeric_pass(
    tmp_path, monkeypatch
):
    prototype, _ = cohort_documents()
    prior = deepcopy(prototype["cases"][:2])
    for case in prior:
        case["state"] = "collected"
        case["task"]["result"] = deepcopy(case["envelope"]["result"])
        case["validation_seal_sha256"] = manifest._case_seal(case)
    prior[1].pop("score")
    prior[1].pop("validation_seal_sha256")
    original = {"cases": prior, "model_profile_sha256": ["old-profile"]}
    source = write_json_proof(tmp_path / "original.json", original)
    observed = deepcopy(prior)
    for index, case in enumerate(observed):
        case["score"] = {"passed": True}
        case["adoptable"] = index == 0
        case["original_validation_seal_sha256"] = prior[index].get("validation_seal_sha256")
        if index == 0:
            case["validation_seal_sha256"] = manifest._case_seal(case)
    events = [
        {
            "client_call_id": f"client{i}",
            "event": phase,
            **({"call_id": f"server{i}"} if phase == "finished" else {}),
        }
        for i in range(2)
        for phase in ("started", "finished")
    ]
    receipt = write_json_proof(
        tmp_path / "mcp-receipts.json", {"client_calls": 2, "server_events": events}
    )
    observer = write_json_proof(tmp_path / "observer.json", {"purpose": "unit fixture"})
    closure = {
        "format": "stage24.partial-finalization.v1",
        "status": "partial_finalized",
        "original_run": source,
        "original_files": [],
        "files": [receipt],
        "closure_observer_source": {"observer.json": observer["sha256"]},
        "logout_errors": [],
        "sessions": ["revoked-unit-session"],
        "old_rows_preserved": True,
        "final_validation": {
            k: True
            for k in (
                "database_delta_verified",
                "mcp_audit_verified",
                "old_artifacts_preserved",
                "old_rows_preserved",
                "provider_receipts_verified",
                "sessions_revoked",
            )
        },
        "cases": observed,
        "original_case_seals": {c["case_id"]: c.get("validation_seal_sha256") for c in prior},
        "before": {"actual_micro": 100},
        "after": {"actual_micro": 128},
        "database_delta": {"new_calls": 4, "actual_micro": 28},
        "partial_finalization": {
            "status": "passed",
            "task_posts": 0,
            "report_posts": 0,
            "original_run_unchanged": True,
            "admitted_cases": 2,
            "adoptable_case_ids": [prior[0]["case_id"]],
            "failed_case_ids": [],
            "new_calls": 4,
            "actual_micro": 28,
        },
    }
    closure_proof = write_json_proof(tmp_path / "closure.json", closure)
    supplement = write_json_proof(
        tmp_path / "supplement.json",
        {
            "closure": closure_proof,
            "missing": [],
            "matched": [dict(observer, relative_path="observer.json")],
        },
    )
    monkeypatch.setattr(manifest, "verify_run_proofs", lambda *args, **kwargs: 1)
    actual, adopted = manifest.verify_adoption_closure(
        manifest.EvidenceFiles(tmp_path), closure_proof, supplement
    )
    assert list(adopted) == [prior[0]["case_id"]]
    assert actual["partial_finalization"]["admitted_cases"] == 2
    assert actual["cases"][1]["score"]["passed"] is True
    assert actual["cases"][1]["adoptable"] is False


def test_dynamic_three_groups_seven_adopted_five_fresh_cost_and_closure():
    run, receipts = flat_two_group_documents()
    case = run["cases"][6]
    case["state"] = "adopted"
    case["adopted_from"] = {"source_profile_sha256": ["third-source-profile"]}
    for row in [*case["ledger"]["model_calls"], *case["provider_receipts"]]:
        row["profile_sha256"] = "third-source-profile"
    case["validation_seal_sha256"] = manifest._case_seal(case)
    known = run["known_attempt_billing"]
    known["attempts"].append({"ledger": deepcopy(case["ledger"])})
    failed = [
        {
            "call_id": f"third-failure-{i}",
            "state": "settled",
            "overrun": False,
            "profile_sha256": "third-source-profile",
            "input_tokens": 20,
            "output_tokens": 5,
            "actual_micro": 13,
        }
        for i in range(4)
    ]
    known["attempts"].append({"ledger": {"model_calls": failed, "actual_micro": 52}})
    known.update(
        model_calls=25,
        actual_micro=241,
        call_ids=[r["call_id"] for a in known["attempts"] for r in a["ledger"]["model_calls"]],
        failed_attempt_call_ids=known["failed_attempt_call_ids"] + [r["call_id"] for r in failed],
        failed_attempt_actual_micro=135,
    )
    run["cohort_adoption"]["source_groups"] = [
        {"adopted_case_ids": [f"case{i}" for i in (0, 1, 2)]},
        {"adopted_case_ids": [f"case{i}" for i in (3, 4, 5)]},
        {"adopted_case_ids": ["case6"]},
    ]
    run["fresh_cap_micro"] = 1_250_000
    run["before"].update(model_calls=300, actual_micro=3000)
    run["after"].update(model_calls=310, actual_micro=3050)
    run["database_delta"].update(new_calls=10, actual_micro=50)
    run["quality"].update(
        adopted_case_count=7,
        fresh_case_count=5,
        adopted_model_calls=14,
        adopted_actual_micro=106,
        fresh_model_calls=10,
        fresh_actual_micro=50,
        course_actual_micro=291,
    )
    events = [e for e in receipts["server_events"] if e["client_call_id"] != "client6"]
    proof = {"status": "passed", "adopted_cases": 7, "fresh_cases": 5}
    cost = manifest.official_cost(run)
    assert cost["status"] == "passed"
    assert (cost["source_group_count"], cost["adopted_case_count"], cost["fresh_case_count"]) == (
        3,
        7,
        5,
    )
    assert (cost["known_prior_model_calls"], cost["known_failed_model_calls"]) == (25, 11)
    assert cost["course_actual_micro_cny"] == 291
    assert (
        manifest.verify_official_completion(
            run, {"client_calls": 5, "server_events": events}, proof
        )["sealed_cases"]
        == 12
    )


def test_dynamic_billing_explicit_failure_sources_and_immutable_course_floor(tmp_path, monkeypatch):
    prototype, _ = cohort_documents()
    sources, attempts = [], []
    baseline = {"model_calls": 152, "actual_micro": 390642}
    running = dict(baseline)
    for index, amount in enumerate((11, 7, 13)):
        case = deepcopy(prototype["cases"][0])
        case.update(case_id=f"unit-case-{index}", query_id=f"unit-query-{index}", state="collected")
        row = dict(
            case["ledger"]["model_calls"][0], call_id=f"unit-call-{index}", actual_micro=amount
        )
        case["ledger"] = {"model_calls": [row], "actual_micro": amount}
        case["provider_receipts"] = [dict(row, provider_request_id=f"unit-provider-{index}")]
        case["score"] = {"passed": index == 1}
        case.pop("validation_seal_sha256", None)
        if index == 1:
            case["validation_seal_sha256"] = manifest._case_seal(case)
        source = write_json_proof(
            tmp_path / f"source-{index}.json",
            {
                "status": "interrupted",
                "before": dict(running),
                "cases": [case],
                "model_profile_sha256": ["old-profile"],
            },
        )
        sources.append(source)
        attempts.append(
            {
                "source_run": source,
                "case_id": case["case_id"],
                "query_id": case["query_id"],
                "ledger": case["ledger"],
                "provider_receipts": case["provider_receipts"],
                "original_trace_state": "new_spans",
                "original_validation_sealed": index == 1,
                "failure_attempt": index != 1,
                "original_safety_closure_verified": False,
            }
        )
        running["model_calls"] += 1
        running["actual_micro"] += amount
    billing = {
        "format": "stage24.known-attempt-billing.v1",
        "snapshot_kind": "read_only_snapshot_now_not_original_receipt",
        "settled_cost_verified": True,
        "old_missing_trace_not_repaired": True,
        "source_runs": sources,
        "attempts": attempts,
        "billing_course_baseline_source": sources[0],
        "earliest_baseline": baseline,
        "current_baseline": {"calls": 155, "actual": 390673},
        "model_calls": 3,
        "actual_micro": 31,
        "call_ids": [f"unit-call-{i}" for i in range(3)],
        "failed_attempt_call_ids": ["unit-call-0", "unit-call-2"],
        "failed_attempt_actual_micro": 24,
    }
    monkeypatch.setattr(manifest, "verify_run_proofs", lambda *args, **kwargs: 1)
    files = manifest.EvidenceFiles(tmp_path)
    assert (
        len(
            manifest.verify_known_attempt_billing(files, billing, running, [sources[1]], sources[0])
        )
        == 3
    )
    omitted = deepcopy(billing)
    omitted["attempts"].pop()
    with pytest.raises(ValueError, match="reconcile"):
        manifest.verify_known_attempt_billing(files, omitted, running, [sources[1]], sources[0])
    omitted = deepcopy(billing)
    omitted["source_runs"].pop(0)
    omitted["attempts"].pop(0)
    omitted["billing_course_baseline_source"] = sources[1]
    omitted["earliest_baseline"] = {"model_calls": 153, "actual_micro": 390653}
    with pytest.raises(ValueError, match="course baseline anchor"):
        manifest.verify_known_attempt_billing(files, omitted, running, [sources[1]], sources[0])
