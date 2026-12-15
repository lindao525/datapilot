"""Cohort recovery boundaries; no provider, HTTP connection, DB or Docker."""

import importlib.util
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cohort24", ROOT / "scripts/verify_stage24.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def test_partial_collection_client_refuses_every_business_mutation_before_intent(tmp_path):
    journal = runner.Journal(tmp_path, {"operations": []})
    called = []
    real = SimpleNamespace(
        post=lambda route, **kw: called.append(route) or SimpleNamespace(status_code=200)
    )
    client = runner.CollectionClient(real, journal)
    for route in ("/api/v1/tasks", "/api/v1/tasks/known/reports", "/api/v1/tasks/known/resume"):
        with pytest.raises(RuntimeError, match="partial_finalize_business_post_forbidden"):
            client.post(route)
    assert called == [] and journal.value["operations"] == []
    client.post("/api/v1/auth/login", json={"username": "fixture"})
    assert called == ["/api/v1/auth/login"]


def test_old_cohort_file_verification_does_not_relabel_current_production_source(
    tmp_path, monkeypatch
):
    from datapilot.acceptance import load_suite

    monkeypatch.setattr(runner, "source_hashes", lambda: {})
    suite = load_suite()
    journal = runner.Journal.create(
        tmp_path / "24-old", suite.model_dump(mode="json"), runner.bodies_for(suite)
    )
    original = (journal.folder / "intent.json").read_bytes()
    journal.put("frozen-result.json", {"status": "completed"})
    monkeypatch.setattr(runner, "source_hashes", lambda: {"src/new-production.py": "new"})
    runner.frozen_files(journal)
    assert journal.value["source_sha256"] == {}
    assert (journal.folder / "intent.json").read_bytes() == original
    (journal.folder / "frozen-result.json").write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="cohort_frozen_file_changed"):
        runner.frozen_files(journal)


def test_three_real_frozen_seals_adopt_without_readmitting_or_recharging(tmp_path, monkeypatch):
    """Read only prior genuine evidence; this test never creates a real model task."""
    from datapilot.acceptance import load_suite

    closure = ROOT / "data/verification/24-partial-finalize-traced-20261031/run.json"
    supplement = (
        ROOT / "data/verification/24-partial-finalize-source-supplement-20261031/manifest.json"
    )
    assert closure.is_file() and supplement.is_file()
    suite = load_suite()
    cohort = runner.build_cohort(closure, supplement, suite)
    assert len(cohort["cases"]) == 3
    assert all(c["state"] == "adopted" and runner.case_is_sealed(c) for c in cohort["cases"])
    assert "sep_east_category_core" not in cohort["adopted_case_ids"]
    monkeypatch.setattr(runner, "source_hashes", lambda: {})
    journal = runner.Journal.create(
        tmp_path / "24-new-cohort", suite.model_dump(mode="json"), runner.bodies_for(suite), cohort
    )
    assert journal.value["fresh_cap_micro"] == 2_250_000
    assert sum(c["state"] == "planned" for c in journal.value["cases"]) == 9
    for case in journal.value["cases"][:3]:
        with pytest.raises(RuntimeError, match="duplicate_admission"):
            journal.begin(case)
    fresh = journal.value["cases"][3]
    assert fresh["case_id"] == "sep_east_category_core"
    journal.begin(fresh)
    assert fresh["state"] == "post_intent"
    assert journal.value["operations"] == []
    assert (
        runner.Journal.read(journal.folder).value["cohort_adoption"]
        == journal.value["cohort_adoption"]
    )


def test_adopted_proof_tampering_fails_before_any_charge(tmp_path):
    source = tmp_path / "frozen.json"
    runner.write(source, {"status": "original"}, exclusive=True)
    cohort = {"proofs": [runner.proof(source)]}
    runner.verify_cohort_proofs(cohort)
    source.write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="adopted_cohort_evidence_changed"):
        runner.verify_cohort_proofs(cohort)


def test_fresh_delta_excludes_old_adopted_cost_and_still_rejects_old_row_changes(
    tmp_path, monkeypatch
):
    import copy
    import sys

    sys.path.insert(0, str(ROOT / "scripts"))
    import verify_stage20
    import verify_stage21

    owner = {"principal_id": "p", "org_id": "o", "scope_sha256": "s", "user_id": "u"}
    old_call = {"call_id": "old-call", "actual_micro": 11, **owner}
    new_call = {"call_id": "new-call", "actual_micro": 7, **owner}
    old_row = {"query_id": "old-query", "result": "immutable-original"}
    new_row = {"query_id": "new-query", "result": "fresh"}
    before_raw = {
        "platform.model_calls": [old_call],
        "platform.query_runs": [old_row],
        "platform.runtime_events": [],
    }
    raw = {
        "platform.model_calls": [old_call, new_call],
        "platform.query_runs": [old_row, new_row],
        "platform.runtime_events": [],
    }

    def snapshot(rows):
        return {
            "tables": {
                name: {
                    "row_sha256": sorted(
                        runner.sha(runner.canonical(row).encode()) for row in table
                    )
                }
                for name, table in rows.items()
            },
            "model_calls": len(rows["platform.model_calls"]),
            "actual_micro": sum(row["actual_micro"] for row in rows["platform.model_calls"]),
        }

    def case(identifier, state, call):
        value = {
            "case_id": identifier,
            "query_id": identifier,
            "owner": "fixture",
            "state": state,
            "score": {"passed": True},
            "ledger": {"model_calls": [call], "actual_micro": call["actual_micro"]},
        }
        value["validation_seal_sha256"] = runner.sha(
            runner.canonical(runner.validation_payload(value)).encode()
        )
        return value

    value = {
        "cases": [case("old-query", "adopted", old_call), case("new-query", "collected", new_call)],
        "users": {"fixture": owner},
        "files": [],
        "sessions": ["new-session"],
        "processes": [],
        "before": snapshot(before_raw),
        "old_artifacts": [],
        "logout_errors": [],
        "cohort_adoption": {"proofs": []},
    }
    journal = runner.Journal(tmp_path, value)
    monkeypatch.setattr(verify_stage20, "snapshot", lambda *a: (snapshot(raw), raw))
    mcp_cases = []
    monkeypatch.setattr(
        verify_stage21,
        "verify_mcp",
        lambda settings, j, rows: mcp_cases.append([c["case_id"] for c in j.value["cases"]]),
    )
    runner.observe_final(journal, object(), object())
    assert value["database_delta"]["new_calls"] == 1
    assert value["database_delta"]["actual_micro"] == 7  # old 11 is already in baseline
    assert mcp_cases == [["new-query"]]
    altered = copy.deepcopy(raw)
    altered["platform.query_runs"][0]["result"] = "illegally-rewritten-adopted-result"
    monkeypatch.setattr(verify_stage20, "snapshot", lambda *a: (snapshot(altered), altered))
    with pytest.raises(RuntimeError, match="old_row_changed_platform_query_runs"):
        runner.observe_final(journal, object(), object())


def test_second_closure_and_billing_select_only_direct_fresh_admissions():
    adopted = {"case_id": "copied-old", "state": "adopted", "query_id": "old-id"}
    passed = {"case_id": "fresh-good", "state": "collected", "query_id": "fresh-good-id"}
    failed = {
        "case_id": "fresh-failed",
        "state": "collected",
        "query_id": "fresh-failed-id",
        "score": {"passed": False},
    }
    planned = {"case_id": "never-posted", "state": "planned"}
    assert runner.fresh_admitted_cases([adopted, passed, failed, planned]) == [passed, failed]
    assert adopted["state"] == "adopted"  # the first cohort's original proof remains authoritative


def test_two_flat_sources_adopt_six_and_only_seventh_case_can_be_newly_admitted(
    tmp_path, monkeypatch
):
    from datapilot.acceptance import load_suite

    suite = load_suite()
    bodies = runner.bodies_for(suite)
    groups = []
    for index in range(2):
        source = tmp_path / f"source{index}.json"
        runner.write(source, {"synthetic_unit_source": index}, exclusive=True)
        cases = []
        for body in bodies[index * 3 : (index + 1) * 3]:
            case = body | {
                "state": "adopted",
                "query_id": body["case_id"] + "-unit-id",
                "idempotency_key": "unit-old-key",
                "report_key": "unit-report-key",
                "score": {"passed": True},
                "envelope": {},
                "adopted_from": {"source_profile_sha256": [f"profile-{index}"]},
            }
            case["validation_seal_sha256"] = runner.sha(
                runner.canonical(runner.validation_payload(case)).encode()
            )
            cases.append(case)
        groups.append(
            {
                "format": "stage24.cohort-adoption.v1",
                "cases": cases,
                "source_run": runner.proof(source),
                "closure": runner.proof(source),
                "observer_source_supplement": runner.proof(source),
                "adopted_case_ids": [c["case_id"] for c in cases],
                "proofs": [runner.proof(source)],
                "fresh_case_count": 9,
                "fresh_cap_micro": 2_250_000,
                "course_cap_micro": 3_005_539,
            }
        )
    assert runner.combine_cohorts([groups[0]]) is groups[0]  # previous 3+9 input stays compatible
    merged = runner.combine_cohorts(groups)
    assert len(merged["source_groups"]) == 2 and merged["fresh_cap_micro"] == 1_500_000
    assert len(merged["proofs"]) == 2
    monkeypatch.setattr(runner, "source_hashes", lambda: {})
    journal = runner.Journal.create(
        tmp_path / "24-flat", suite.model_dump(mode="json"), bodies, merged
    )
    assert len([c for c in journal.value["cases"] if c["state"] == "adopted"]) == 6
    assert len([c for c in journal.value["cases"] if c["state"] == "planned"]) == 6
    assert journal.value["fresh_cap_micro"] == 1_500_000
    for old in journal.value["cases"][:6]:
        with pytest.raises(RuntimeError, match="duplicate_admission"):
            journal.begin(old)
    first_new = journal.value["cases"][6]
    assert first_new["case_id"] == "aug_sep_distinct_aov"
    journal.begin(first_new)
    assert first_new["state"] == "post_intent" and journal.value["operations"] == []
    with pytest.raises(RuntimeError, match="source_group_count_outside_twelve"):
        runner.combine_cohorts([groups[0]] * 13)
    with pytest.raises(RuntimeError, match="duplicate_case_or_query"):
        runner.combine_cohorts([groups[0], groups[0]])


def test_old_source_profile_cannot_be_relabelled_as_new_and_closure_archives_bind_bytes(tmp_path):
    old_calls = [{"call_id": "unit-call", "profile_sha256": "old-source-profile"}]
    runner.require_source_profiles(old_calls, ["old-source-profile"], "wrong_profile")
    with pytest.raises(RuntimeError, match="wrong_profile"):
        runner.require_source_profiles(old_calls, ["new-source-profile"], "wrong_profile")
    target = tmp_path / "observer-source/scripts/verify_stage24.py"
    target.parent.mkdir(parents=True)
    target.write_bytes(b"archived observer bytes\n")
    item = runner.proof(target)
    journal = runner.Journal(
        tmp_path,
        {
            "status": "partial_finalized",
            "closure_observer_source": {"scripts/verify_stage24.py": item["sha256"]},
            "closure_observer_source_archives": [item],
        },
    )
    journal.save()
    before = runner.proof(tmp_path / "run.json")
    supplement = runner.archive_closure_manifest(journal)
    import json

    saved = json.loads(supplement.read_text("utf-8"))
    assert saved["closure"] == before == runner.proof(tmp_path / "run.json")
    assert saved["missing"] == [] and saved["matched"][0]["sha256"] == item["sha256"]


def direct_unit_groups(tmp_path, counts):
    from datapilot.acceptance import load_suite

    bodies = runner.bodies_for(load_suite())
    groups, offset = [], 0
    for index, count in enumerate(counts):
        path = tmp_path / f"direct-{index}/run.json"
        runner.write(path, {"synthetic_unit_source": index}, exclusive=True)
        cases = []
        for body in bodies[offset : offset + count]:
            identifier = body["case_id"]
            cases.append(
                body
                | {
                    "query_id": "unit-query-" + identifier,
                    "state": "adopted",
                    "ledger": {
                        "model_calls": [
                            {
                                "call_id": "unit-model-" + identifier,
                                "profile_sha256": f"source-{index}",
                            }
                        ]
                    },
                }
            )
        offset += count
        groups.append(
            {
                "cases": cases,
                "source_run": runner.proof(path),
                "closure": runner.proof(path),
                "observer_source_supplement": runner.proof(path),
                "adopted_case_ids": [c["case_id"] for c in cases],
                "proofs": [runner.proof(path)],
                "fresh_case_count": 12 - count,
                "fresh_cap_micro": (12 - count) * 250_000,
                "course_cap_micro": 3_005_539,
            }
        )
    return groups


@pytest.mark.parametrize("counts", [[1], [3, 3, 1], [2, 1, 4, 1, 1], [11]])
def test_dynamic_direct_groups_use_fixed_twelve_denominator_without_per_source_good_count(
    tmp_path,
    counts,
):
    groups = direct_unit_groups(tmp_path, counts)
    result = runner.combine_cohorts(groups)
    adopted = sum(counts)
    assert len(result["cases"]) == adopted
    assert result["fresh_case_count"] == 12 - adopted
    assert result["fresh_cap_micro"] == (12 - adopted) * 250_000
    assert len(runner.cohort_source_runs(result)) == len(counts)
    assert len({r["query_id"] for r in result["cases"]}) == adopted
    if counts == [3, 3, 1]:
        assert result["fresh_cap_micro"] == 1_250_000


def test_dynamic_groups_reject_all_adopted_recursive_sources_and_shared_model_uuid(tmp_path):
    import copy

    with pytest.raises(RuntimeError, match="must_leave_fresh_case"):
        runner.combine_cohorts(direct_unit_groups(tmp_path / "all", [12]))
    groups = direct_unit_groups(tmp_path / "shared", [3, 3, 1])
    altered = copy.deepcopy(groups)
    altered[2]["cases"][0]["ledger"]["model_calls"][0]["call_id"] = altered[0]["cases"][0][
        "ledger"
    ]["model_calls"][0]["call_id"]
    with pytest.raises(RuntimeError, match="duplicate_model_call_uuid"):
        runner.combine_cohorts(altered)
    combined = runner.combine_cohorts(groups[:2])
    with pytest.raises(RuntimeError, match="nonempty_direct_source_group"):
        runner.combine_cohorts([combined, groups[2]])


def test_explicit_failure_only_billing_sources_cannot_be_omitted_or_shift_course_baseline(
    tmp_path,
    monkeypatch,
):
    import copy

    directories = [tmp_path / name for name in ("initial-failed", "passed-source", "later-failed")]
    rows = {}
    for index, path in enumerate(directories):
        runner.write(path / "run.json", {"synthetic_billing_source": index}, exclusive=True)
        case = {
            "case_id": f"case-{index}",
            "state": "collected",
            "query_id": f"q-{index}",
            "ledger": {
                "actual_micro": 10,
                "model_calls": [{"call_id": f"call-{index}", "actual_micro": 10}],
            },
            "score": {"passed": index == 1},
        }
        if index == 1:
            case["validation_seal_sha256"] = runner.sha(
                runner.canonical(runner.validation_payload(case)).encode()
            )
        rows[path] = SimpleNamespace(
            folder=path,
            value={
                "cases": [case],
                "before": {"model_calls": index, "actual_micro": index * 10},
                "status": "interrupted",
            },
        )
    anchor = runner.proof(directories[0] / "run.json")
    cohort = {
        "source_run": runner.proof(directories[1] / "run.json"),
        "billing_course_baseline_source": anchor,
        "course_cap_micro": 3_005_539,
    }
    paths = runner.billing_source_paths(cohort, [directories[0], directories[2]])
    assert (
        len(paths) == 3
    )  # one good execution source plus TWO explicitly declared failed-only runs
    with pytest.raises(RuntimeError, match="baseline_run_must_be_explicit"):
        runner.billing_source_paths(cohort, [directories[2]])
    monkeypatch.setattr(runner.Journal, "read", lambda path: rows[Path(path).resolve()])
    monkeypatch.setattr(runner, "frozen_files", lambda journal: None)
    monkeypatch.setattr(
        runner,
        "provider_receipts",
        lambda engine, case: [
            {
                "call_id": case["ledger"]["model_calls"][0]["call_id"],
                "provider_request_id": "unit-receipt",
                "state": "settled",
            }
        ],
    )
    monkeypatch.setattr(
        runner,
        "budget_facts",
        lambda engine: {"calls": 3, "actual": 30, "daily": 30, "unsettled": 0},
    )
    journal = runner.Journal(
        tmp_path / "closure", {"files": [], "cohort_adoption": cohort, "fresh_cap_micro": 1_250_000}
    )
    value = runner.capture_known_attempt_billing(journal, object(), paths)
    assert value["model_calls"] == 3 and value["actual_micro"] == 30
    assert value["failed_attempt_actual_micro"] == 20
    assert value["earliest_baseline"] == {"model_calls": 0, "actual_micro": 0}
    assert value["billing_course_baseline_source"] == anchor
    with pytest.raises(RuntimeError, match="global_ledger_not_reconciled"):
        runner.capture_known_attempt_billing(journal, object(), paths[:2])
    # Keeping the first failure file while trying to slide its accounting floor is also rejected.
    changed = copy.deepcopy(rows[directories[0]].value)
    changed["before"] = {"model_calls": 9, "actual_micro": 90}
    rows[directories[0]] = SimpleNamespace(folder=directories[0], value=changed)
    with pytest.raises(RuntimeError, match="course_baseline_shifted"):
        runner.capture_known_attempt_billing(journal, object(), paths)
