"""Stage 24 once-only real acceptance against the existing main deployment.

--preflight freezes a zero-HTTP journal. --continue admits planned cases once.
--collect only observes admitted tasks (authentication aside); --resume is disk-only.
This module never starts a service, resumes a task, or retries an uncertain POST.
"""

import argparse
import hashlib
import json
import os
import re
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
OWNER, OTHER = "local-reference", "local-east"
TERMINAL = {"completed", "failed", "cancelled", "blocked", "suspended"}
CASE_CAP = 250_000
SUITE_CAP = 3_000_000
# A bookkeeping input bound, not authorization to retry or spend. The fixed
# suite has twelve questions and each task already has at most eight model calls.
MAX_BILLING_SOURCE_RUNS = 12 * 8
PASSWORD_NAME = "temporary-passwords-2772e269-8d1b-402d-b27a-3bc188df3084.json"


def require(value, code):
    if not value:
        raise RuntimeError(code)


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def proof(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw)}


def write(path, value, *, exclusive=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    target = path if exclusive else path.with_name(path.name + ".pending")
    with target.open("x" if exclusive else "w", encoding="utf-8", newline="\n") as stream:
        stream.write(json.dumps(value, ensure_ascii=False, indent=2) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    if not exclusive:
        target.replace(path)


def source_hashes():
    paths = [
        ROOT / name
        for name in (
            "scripts/verify_stage24.py",
            "scripts/verify_stage20.py",
            "scripts/verify_stage21.py",
            "scripts/verify_stage23.py",
            "tests/test_acceptance_runner24.py",
            "tests/test_acceptance_predispatch24.py",
            "tests/test_acceptance_sideeffects24.py",
            "compose.yaml",
            "uv.lock",
            "pyproject.toml",
        )
    ]
    paths += [
        p
        for p in (ROOT / "src/datapilot").rglob("*")
        if p.suffix in {".py", ".json", ".html", ".css", ".js"}
    ]
    paths += list((ROOT / "migrations").rglob("*.py"))
    return {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in sorted(paths)}


class Journal:
    def __init__(self, folder, value):
        self.folder, self.value, self.sensitive = Path(folder).resolve(), value, []

    @classmethod
    def create(cls, folder, suite, bodies, cohort=None):
        folder = Path(folder).resolve()
        folder.mkdir(parents=True, exist_ok=False)
        value = {
            "lesson": 24,
            "format": "stage24.real-acceptance.v1",
            "run_id": folder.name,
            "started_at": datetime.now(UTC).isoformat(),
            "status": "preflight_pending",
            "source_sha256": source_hashes(),
            "suite_sha256": sha(canonical(suite).encode()),
            "suite": suite,
            "files": [],
            "sessions": [],
            "processes": [],
            "operations": [],
            "cases": [
                body
                | {"idempotency_key": str(uuid4()), "report_key": str(uuid4()), "state": "planned"}
                for body in bodies
            ],
        }
        if cohort:
            import copy

            adopted = {c["case_id"]: c for c in cohort["cases"]}
            value["cases"] = [
                copy.deepcopy(adopted[c["case_id"]]) if c["case_id"] in adopted else c
                for c in value["cases"]
            ]
            value["cohort_adoption"] = {k: v for k, v in cohort.items() if k != "cases"}
            value["fresh_cap_micro"] = sum(
                c["body"]["limits"]["max_cost_micro_cny"]
                for c in value["cases"]
                if c["state"] == "planned"
            )
        write(folder / "intent.json", value, exclusive=True)
        journal = cls(folder, value)
        value["intent_proof"] = proof(folder / "intent.json")
        value["source_archives"] = []
        for name, fingerprint in value["source_sha256"].items():
            source = ROOT / name
            target = folder / "source" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("xb") as stream:
                stream.write(source.read_bytes())
                stream.flush()
                os.fsync(stream.fileno())
            require(proof(target)["sha256"] == fingerprint, "source_changed_during_freeze")
            value["source_archives"].append(proof(target))
        journal.save()
        if cohort:
            for case in value["cases"]:
                if case["state"] == "adopted":
                    journal.put(case["case_id"] + "/envelope.json", case["envelope"])
        return journal

    @classmethod
    def read(cls, folder):
        folder = Path(folder).resolve()
        value = json.loads((folder / "run.json").read_text("utf-8"))
        require(value.get("lesson") == 24, "wrong_lesson")
        require(proof(folder / "intent.json") == value["intent_proof"], "intent_changed")
        original = json.loads((folder / "intent.json").read_text("utf-8"))
        for key in ("run_id", "suite", "suite_sha256", "source_sha256"):
            require(original[key] == value[key], "frozen_intent_changed")
        require(
            original.get("cohort_adoption") == value.get("cohort_adoption"),
            "cohort_adoption_intent_changed",
        )
        keys = ("case_id", "owner", "body", "request_sha256", "idempotency_key", "report_key")
        require(
            [{k: c[k] for k in keys} for c in original["cases"]]
            == [{k: c[k] for k in keys} for c in value["cases"]],
            "admission_intent_changed",
        )
        journal = cls(folder, value)
        for operation in value["operations"]:
            item = operation["intent"]
            require(
                Path(item["path"]).resolve().is_relative_to(folder) and proof(item["path"]) == item,
                "http_intent_changed",
            )
        return journal

    def save(self):
        require(not any(s in canonical(self.value) for s in self.sensitive), "secret_in_evidence")
        write(self.folder / "run.json", self.value)

    def put(self, name, value):
        path = (self.folder / name).resolve()
        require(path.is_relative_to(self.folder), "evidence_path_escaped")
        require(not any(s in canonical(value) for s in self.sensitive), "secret_in_evidence")
        # Preserve every superseded observation; failures never erase earlier bytes.
        if path.exists() and json.loads(path.read_text("utf-8")) != value:
            old = self.folder / "history" / (uuid4().hex + ".json")
            write(old, json.loads(path.read_text("utf-8")), exclusive=True)
            self.value["files"].append(proof(old))
        write(path, value)
        self.value["files"] = [f for f in self.value["files"] if f["path"] != str(path)]
        self.value["files"].append(proof(path))
        self.save()
        return value

    def begin(self, case):
        require(case["state"] == "planned" and not case.get("query_id"), "duplicate_admission")
        require_admission_seals(self.value)
        name = "admissions/" + case["case_id"] + ".json"
        write(
            self.folder / name,
            {k: case[k] for k in ("case_id", "body", "request_sha256", "idempotency_key")},
            exclusive=True,
        )
        case.update(state="post_intent", admission_intent=proof(self.folder / name))
        self.save()

    def accepted(self, case, query_id):
        require(case["state"] == "post_intent", "invalid_admission_state")
        case.update(state="accepted", query_id=str(UUID(query_id)))
        self.save()

    def post_intent(self, route, payload, key):
        operation = {
            "route": route,
            "body_sha256": sha(canonical(payload).encode()),
            "idempotency_key": key,
            "at": datetime.now(UTC).isoformat(),
        }
        path = self.folder / "http-intents" / (uuid4().hex + ".json")
        write(path, operation, exclusive=True)
        row = {"intent": proof(path), "route": route, "response": "unknown"}
        self.value["operations"].append(row)
        self.save()
        return row


class IntentClient:
    """Every POST, including auth, has an exclusive fsynced, secret-free intent."""

    def __init__(self, client, journal):
        self.client, self.journal = client, journal

    def get(self, *args, **kwargs):
        return self.client.get(*args, **kwargs)

    def post(self, route, **kwargs):
        # Login bodies contain passwords; journal only their hash.
        row = self.journal.post_intent(
            route, kwargs.get("json"), kwargs.get("headers", {}).get("Idempotency-Key")
        )
        response = self.client.post(route, **kwargs)
        row["response"] = response.status_code
        self.journal.save()
        return response


class CollectionClient(IntentClient):
    """A free closure can authenticate; all business/report mutation routes fail closed."""

    def post(self, route, **kwargs):
        require(
            route in {"/api/v1/auth/login", "/api/v1/auth/logout"},
            "partial_finalize_business_post_forbidden",
        )
        return super().post(route, **kwargs)


def bodies_for(suite):
    from datapilot.analysis.plans import TaskInput
    from datapilot.semantic.catalog import digest

    result = []
    for case in suite.cases:
        body = TaskInput(
            question=case.question,
            reference_date=suite.reference_date,
            limits={
                "max_steps": 6,
                "max_replans": 2,
                "max_model_calls": 8,
                "max_tool_calls": 12,
                "max_cost_micro_cny": CASE_CAP,
                "admission_seconds": 240,
            },
        ).model_dump(mode="json")
        result.append(
            {
                "case_id": case.id,
                "owner": case.principal_id,
                "body": body,
                "request_sha256": digest(body),
            }
        )
    require(len(result) == 12 and len(result) * CASE_CAP == SUITE_CAP, "fixed_12_case_budget")
    return result


def adopt_sources(journal, named_paths):
    """Only explicit finite observer fixes before any HTTP can amend a failed preflight."""
    value = journal.value
    current = source_hashes()
    previous = value.get("adopted_source_sha256", value["source_sha256"])
    changed = {p for p in previous.keys() | current.keys() if previous.get(p) != current.get(p)}
    if not named_paths:
        require(not changed, "source_changed_requires_explicit_review")
        return
    pending_identity_fix = value["status"] == "preflight_pending"
    require(
        not value["operations"]
        and "before" not in value
        and all(c["state"] == "planned" and not c.get("query_id") for c in value["cases"])
        and value["status"] in {"interrupted", "preflight_pending"},
        "source_adoption_only_zero_http_failure",
    )
    allowed = {"scripts/verify_stage24.py", "tests/test_acceptance_runner24.py"}
    require(changed == set(named_paths) and changed <= allowed, "explicit_observer_paths_required")
    if pending_identity_fix:
        require(changed == {"scripts/verify_stage24.py"}, "pending_identity_fix_runner_only")
    for item in value["source_archives"]:
        require(proof(item["path"]) == item, "archived_source_changed")
    value.setdefault("source_adoptions", []).append(
        {
            "previous": previous,
            "current": current,
            "changed_paths": sorted(changed),
            "at": datetime.now(UTC).isoformat(),
            "reason": "explicit_zero_http_pending_identity_path_fix"
            if pending_identity_fix
            else "explicit_zero_http_observer_fix",
        }
    )
    value["adopted_source_sha256"] = current
    journal.save()


def verify_trace(audit):
    require(audit["coverage"]["kind"] == "new_spans", "new_trace_required")
    spans = audit["spans"]
    require(bool(spans), "trace_missing")
    require(
        all(
            s["status"] in {"success", "failed", "cancelled", "suspended", "blocked"}
            and s.get("ended_at") is not None
            and s.get("duration_ms") is not None
            for s in spans
        ),
        "new_trace_incomplete",
    )


def validation_payload(case):
    return {
        k: case.get(k)
        for k in ("query_id", "task", "audit", "ledger", "provider_receipts", "envelope", "score")
    }


def case_is_sealed(case):
    return (
        case.get("state") in {"collected", "adopted"}
        and case.get("score", {}).get("passed") is True
        and case.get("validation_seal_sha256") == sha(canonical(validation_payload(case)).encode())
    )


def verify_cohort_proofs(cohort):
    for item in cohort["proofs"]:
        require(proof(item["path"]) == item, "adopted_cohort_evidence_changed")


def require_source_profiles(calls, approved, code):
    require(bool(calls) and all(r["profile_sha256"] in approved for r in calls), code)


def build_cohort(closure_path, supplement_path, suite):
    """Three separately sealed old-source observations; never replacements for execution."""
    import copy

    from datapilot.acceptance import load_reference, score_acceptance_case

    closure_path, supplement_path = Path(closure_path).resolve(), Path(supplement_path).resolve()
    closure = json.loads(closure_path.read_text("utf-8"))
    require(
        closure["status"] == "partial_finalized"
        and closure["partial_finalization"]["status"] == "passed"
        and closure["logout_errors"] == []
        and all(closure["final_validation"].values()),
        "cohort_partial_finalization_required",
    )
    original = Journal.read(Path(closure["original_run"]["path"]).parent)
    require(
        proof(original.folder / "run.json") == closure["original_run"],
        "cohort_original_run_changed",
    )
    frozen_files(original)
    supplement = json.loads(supplement_path.read_text("utf-8"))
    require(
        supplement["closure"] == proof(closure_path) and supplement["missing"] == [],
        "closure_observer_archive_incomplete",
    )
    matched = supplement["matched"]
    require(
        {r["relative_path"]: r["sha256"] for r in matched} == closure["closure_observer_source"],
        "closure_observer_source_binding_changed",
    )
    proofs = [
        proof(closure_path),
        proof(supplement_path),
        closure["original_run"],
        original.value["intent_proof"],
        *original.value["source_archives"],
        *original.value["files"],
        *closure["files"],
        *matched,
    ]
    # matched rows include relative_path metadata; normalize to ordinary byte proofs.
    proofs = [{k: r[k] for k in ("path", "bytes", "sha256")} for r in proofs]
    require(all(proof(r["path"]) == r for r in proofs), "cohort_archived_bytes_changed")
    references = load_reference(suite)
    specs = {s.id: s for s in suite.cases}
    cases = []
    for observed in closure["cases"]:
        if not observed.get("adoptable"):
            continue
        old = next(c for c in original.value["cases"] if c["case_id"] == observed["case_id"])
        require(old["state"] == "collected", "cohort_requires_direct_execution_not_adopted_copy")
        require(case_is_sealed(old) and case_is_sealed(observed), "cohort_original_seal_required")
        envelope = old["envelope"]
        score = score_acceptance_case(
            specs[old["case_id"]],
            envelope["result"],
            reference=references[old["case_id"]],
            **{k: envelope.get(k) for k in ("scope", "audit", "report", "dataset_batch_id")},
        )
        require(score.passed, "cohort_current_oracle_incompatible")
        require_source_profiles(
            old["ledger"]["model_calls"],
            original.value["model_profile_sha256"],
            "cohort_original_profile_changed",
        )
        adopted = copy.deepcopy(old)
        adopted["state"] = "adopted"
        adopted["adopted_from"] = {
            "source_run": str(original.folder / "run.json"),
            "source_run_sha256": closure["original_run"]["sha256"],
            "source_case_id": old["case_id"],
            "source_query_id": old["query_id"],
            "source_case_seal_sha256": old["validation_seal_sha256"],
            "source_snapshot_profiles": original.value["model_profiles"],
            "source_profile_sha256": original.value["model_profile_sha256"],
            "closure_case_seal_sha256": observed["validation_seal_sha256"],
            "current_oracle_score": score.model_dump(mode="json"),
            "classification": "adopted_old_source_real_execution_not_new_execution",
        }
        cases.append(adopted)
    require(1 <= len(cases) <= len(suite.cases), "cohort_direct_sealed_case_count_invalid")
    return {
        "format": "stage24.cohort-adoption.v1",
        "cases": cases,
        "proofs": proofs,
        "closure": proof(closure_path),
        "observer_source_supplement": proof(supplement_path),
        "source_run": closure["original_run"],
        "adopted_case_ids": [c["case_id"] for c in cases],
        "fresh_case_count": len(suite.cases) - len(cases),
        "fresh_cap_micro": (len(suite.cases) - len(cases)) * CASE_CAP,
        "course_cap_micro": 3_005_539,
    }


def combine_cohorts(groups):
    """At most twelve flat direct sources, bounded by the twelve published questions."""
    require(1 <= len(groups) <= 12, "cohort_source_group_count_outside_twelve")
    for group in groups:
        require(
            1 <= len(group["cases"]) <= 12 and not group.get("source_groups"),
            "cohort_requires_nonempty_direct_source_group",
        )
    cases = [case for group in groups for case in group["cases"]]
    require(1 <= len(cases) < 12, "cohort_adopted_count_must_leave_fresh_case")
    require(
        len({c["case_id"] for c in cases}) == len(cases)
        and len({c["query_id"] for c in cases}) == len(cases),
        "cohort_duplicate_case_or_query",
    )
    require(
        len({Path(g["source_run"]["path"]).resolve() for g in groups}) == len(groups),
        "cohort_duplicate_source_run",
    )
    model_ids = [
        row["call_id"] for case in cases for row in case.get("ledger", {}).get("model_calls", [])
    ]
    require(len(set(model_ids)) == len(model_ids), "cohort_duplicate_model_call_uuid")
    if len(groups) == 1:
        return groups[0]
    sources, proofs = [], {}
    for group in groups:
        sources.append(
            {
                k: group[k]
                for k in (
                    "source_run",
                    "closure",
                    "observer_source_supplement",
                    "adopted_case_ids",
                    "proofs",
                )
            }
        )
        for record in group["proofs"]:
            previous = proofs.setdefault(record["path"], record)
            require(previous == record, "cohort_shared_proof_conflict")
    return {
        "format": "stage24.cohort-adoption.v1",
        "cases": cases,
        "source_groups": sources,
        "proofs": list(proofs.values()),
        "adopted_case_ids": [c["case_id"] for c in cases],
        "fresh_case_count": 12 - len(cases),
        "fresh_cap_micro": (12 - len(cases)) * CASE_CAP,
        "course_cap_micro": 3_005_539,
    }


def cohort_source_runs(cohort):
    groups = cohort.get("source_groups", [cohort])
    require(1 <= len(groups) <= 12, "cohort_source_group_count_outside_twelve")
    return [Path(group["source_run"]["path"]).parent for group in groups]


def billing_source_paths(cohort, explicit_failure_or_other_attempt_runs):
    paths = [
        p.resolve() for p in [*cohort_source_runs(cohort), *explicit_failure_or_other_attempt_runs]
    ]
    require(1 <= len(paths) <= MAX_BILLING_SOURCE_RUNS, "known_attempt_source_bound_exceeded")
    require(len(set(paths)) == len(paths), "known_attempt_run_duplicated")
    anchor = cohort.get("billing_course_baseline_source")
    require(
        anchor is not None and Path(anchor["path"]).resolve().parent in paths,
        "course_baseline_run_must_be_explicit_billing_source",
    )
    return paths


def fresh_admitted_cases(cases):
    return [c for c in cases if c.get("query_id") and c["state"] != "adopted"]


def require_admission_seals(value):
    require(
        all(
            c["state"] == "planned" and not c.get("query_id") or case_is_sealed(c)
            for c in value["cases"]
        ),
        "previous_case_validation_unsealed_no_new_admission",
    )


def seal_case(journal, case):
    """Collected observations authorize further charges only after every hard gate."""
    verify_trace(case["audit"])
    calls = case["ledger"]["model_calls"]
    receipts = case.get("provider_receipts", [])
    require(
        bool(calls)
        and len(receipts) == len(calls)
        and {r["call_id"] for r in receipts} == {r["call_id"] for r in calls}
        and all(r.get("provider_request_id") and r.get("state") == "settled" for r in receipts),
        "real_provider_receipt_missing",
    )
    require(
        all(r["profile_sha256"] in journal.value["model_profile_sha256"] for r in calls),
        "model_profile_changed",
    )
    require(case["task"]["status"] == "completed", "failed_task_preserved_no_retry")
    require(case.get("score", {}).get("passed") is True, "case_quality_failed_no_next_admission")
    case["state"] = "collected"
    case["validation_seal_sha256"] = sha(canonical(validation_payload(case)).encode())
    journal.save()


def disk_score(journal, *, persist=False):
    """Pure file/scorer path. No Settings, provider, HTTP, DB or Docker imports."""
    from datapilot.acceptance import (
        dependency_contract_matches,
        load_suite,
        score_acceptance_case,
    )

    value = journal.value
    if value.get("cohort_adoption"):
        verify_cohort_proofs(value["cohort_adoption"])
    require(
        value.get("adopted_source_sha256", value["source_sha256"]) == source_hashes(),
        "saved_grading_source_changed",
    )
    for item in value["source_archives"]:
        require(
            Path(item["path"]).resolve().is_relative_to(journal.folder)
            and proof(item["path"]) == item,
            "archived_source_changed",
        )
    for item in value["files"]:
        require(
            Path(item["path"]).resolve().is_relative_to(journal.folder)
            and proof(item["path"]) == item,
            "saved_evidence_changed",
        )
    suite = load_suite(journal.folder / "suite.json")
    require(
        sha(canonical(suite.model_dump(mode="json")).encode()) == value["suite_sha256"],
        "saved_suite_changed",
    )
    refs = json.loads((journal.folder / "reference.json").read_text("utf-8"))
    from datapilot.semantic.catalog import digest

    require(digest(refs) == suite.oracle_sha256, "saved_oracle_changed")
    indexed = {case["case_id"]: case for case in value["cases"]}
    scores = []
    for spec in suite.cases:
        case = indexed[spec.id]
        envelope = case.get("envelope", {})
        if envelope:
            saved = json.loads((journal.folder / spec.id / "envelope.json").read_text("utf-8"))
            require(saved == envelope, "saved_envelope_changed")
        score = score_acceptance_case(
            spec,
            envelope.get("result"),
            reference=refs[spec.id],
            **{k: envelope.get(k) for k in ("scope", "audit", "report", "dataset_batch_id")},
        ).model_dump(mode="json")
        dependencies = dependency_contract_matches(spec, envelope.get("result"))
        trace = False
        try:
            verify_trace(envelope.get("audit", {}))
            trace = True
        except (RuntimeError, KeyError, TypeError):
            pass
        score.update(dependencies=dependencies, trace_complete=trace)
        score["validation_sealed"] = case_is_sealed(case)
        score["passed"] = score["passed"] and dependencies and trace and case_is_sealed(case)
        scores.append(score)
    score = {
        "format": "stage24.business-score.v1",
        "total": len(scores),
        "passed": sum(s["passed"] for s in scores),
        "cases": scores,
        "model_calls": sum(len(c.get("ledger", {}).get("model_calls", [])) for c in value["cases"]),
        "actual_micro": sum(c.get("ledger", {}).get("actual_micro", 0) for c in value["cases"]),
        "scope": "synthetic-retail-fixed-real-model-12-new-cases",
        "old_rows_preserved": value.get("old_rows_preserved", False),
        "sessions_revoked": bool(value.get("sessions")) and not value.get("logout_errors"),
    }
    fresh = [c for c in value["cases"] if c["state"] != "adopted"]
    adopted = [c for c in value["cases"] if c["state"] == "adopted"]
    score.update(
        fresh_case_count=len(fresh),
        adopted_case_count=len(adopted),
        fresh_model_calls=sum(len(c.get("ledger", {}).get("model_calls", [])) for c in fresh),
        fresh_actual_micro=sum(c.get("ledger", {}).get("actual_micro", 0) for c in fresh),
        adopted_model_calls=sum(len(c.get("ledger", {}).get("model_calls", [])) for c in adopted),
        adopted_actual_micro=sum(c.get("ledger", {}).get("actual_micro", 0) for c in adopted),
    )
    require(
        score["fresh_actual_micro"] <= value.get("fresh_cap_micro", SUITE_CAP),
        "fresh_cohort_cost_overrun",
    )
    if adopted:
        score["scope"] = (
            f"synthetic-retail-12-case-cohort-{len(adopted)}-adopted-{len(fresh)}-fresh"
        )
        known_cost = value["known_attempt_billing"]["actual_micro"]
        score["course_actual_micro"] = known_cost + score["fresh_actual_micro"]
        require(
            score["course_actual_micro"] <= value["cohort_adoption"]["course_cap_micro"],
            "course_cost_overrun",
        )
    require(score["actual_micro"] <= SUITE_CAP, "suite_cost_overrun")
    if persist:
        journal.value["quality"] = score
        journal.put("evaluation.json", score)
    return score


def authenticate_operation_facts(operations, job, vault):
    """Read authenticated local failures without exporting ciphertext or keys."""
    from types import SimpleNamespace

    from datapilot.acceptance.ledger import LOCAL_REFUSAL
    from datapilot.recovery.runtime import DurableRuntime

    result = []
    for operation in operations:
        row = {key: value for key, value in operation.items() if key != "encrypted_result"}
        row["encrypted_result_present"] = bool(operation["encrypted_result"])
        if row["kind"] == "model" and row["model_call_id"] is None:
            require(
                row["status"] == "failed"
                and row["finished_at"] is not None
                and row["cost_micro"] == 0
                and row["encrypted_result_present"],
                "local_model_refusal_unproven",
            )
            runtime = SimpleNamespace(
                identifier=str(job["query_id"]), token=SimpleNamespace(**job), vault=vault
            )
            try:
                payload = vault.open(
                    operation["encrypted_result"],
                    binding=DurableRuntime.operation_binding(runtime, operation),
                )
            except Exception:
                raise RuntimeError("local_model_refusal_authentication_failed") from None
            require(
                type(payload) is dict
                and payload == LOCAL_REFUSAL
                and type(payload.get("status")) is int,
                "local_model_refusal_unproven",
            )
            row["authenticated_local_failure"] = payload
        result.append(row)
    return result


def ledger_facts(engine, query_id, owner, result, audit, *, data_dir=None):
    """Stage 24: durable attempts and provider charges are distinct finite facts."""
    import sqlalchemy as sa
    from verify_stage20 import readonly

    from datapilot.acceptance.ledger import ADAPTER, verify_operation_ledger
    from datapilot.recovery.crypto import Vault

    with readonly(engine) as connection:

        def rows(sql):
            return [
                dict(row)
                for row in connection.execute(sa.text(sql), {"q": UUID(query_id)}).mappings()
            ]

        operations = rows(
            "SELECT op_key,input_sha256,kind,status,model_call_id,client_call_id,"
            "server_call_id,reservation_micro,cost_micro,created_at,finished_at,encrypted_result "
            "FROM platform.analysis_operations WHERE query_id=:q ORDER BY op_key"
        )
        receipts = rows(
            "SELECT model_call_id,op_key,status,actual_micro,"
            "(encrypted_result IS NOT NULL) AS encrypted_result_present "
            "FROM platform.analysis_model_receipts WHERE query_id=:q ORDER BY op_key"
        )
        calls = rows(
            "SELECT m.call_id,m.principal_id,m.org_id,m.scope_sha256,m.state,m.code,m.overrun,"
            "m.estimated_micro,m.actual_micro,m.input_tokens,m.output_tokens,m.profile_sha256,"
            "m.provider_request_id,m.settled_at FROM platform.model_calls m "
            "JOIN platform.analysis_operations o ON o.model_call_id=m.call_id "
            "WHERE o.query_id=:q ORDER BY m.call_id"
        )
        jobs = rows(
            "SELECT query_id,principal_id,org_id,scope_sha256,binding_sha256,data_version,"
            "status,result_sha256,cost_micro,reserved_micro,model_count "
            "FROM platform.analysis_jobs WHERE query_id=:q"
        )
        require(len(jobs) == 1, "job_binding_missing")
        job = jobs[0]
        local = [
            row for row in operations if row["kind"] == "model" and row["model_call_id"] is None
        ]
        vault = None
        if local:
            if data_dir is None:
                from datapilot.config import Settings

                data_dir = Settings().data_dir
            vault = Vault(data_dir)
        operations = authenticate_operation_facts(operations, job, vault)
    value = json.loads(
        canonical(
            {
                "adapter": ADAPTER,
                "operations": operations,
                "receipts": receipts,
                "model_calls": calls,
                "job": job,
                "actual_micro": job["cost_micro"],
                "attempt_counts": {
                    "durable_model_attempts": sum(row["kind"] == "model" for row in operations),
                    "bound_provider_calls": len(calls),
                    "authenticated_local_refusals": len(local),
                },
            }
        )
    )
    try:
        verify_operation_ledger(value, result=result, audit=audit, owner=owner)
    except ValueError as exc:
        raise RuntimeError(str(exc)) from None
    return value


def collect_case(journal, case, client, tokens, users, engine, *, publish):
    """Stage-24 collector; legacy HTTP/report behavior, independent ledger adapter."""
    from verify_stage21 import (
        artifact_bytes,
        classify_open_spans,
        resolve_report,
        validate_bindings,
    )

    owner = users[case["owner"]]
    token = tokens[case["owner"]]
    other = next(value for name, value in tokens.items() if name != case["owner"])
    route = f"/api/v1/tasks/{case['query_id']}"

    def get(suffix="", foreign=False, expected=200):
        response = client.get(
            route + suffix, headers={"Authorization": "Bearer " + (other if foreign else token)}
        )
        require(response.status_code == expected, "scoped_get_failed")
        if foreign:
            require(case["query_id"] not in response.text, "foreign_query_leak")
        return response

    task = get().json()
    require(task["status"] in TERMINAL, "task_not_terminal_no_worker_in_collect")
    case["state"] = "terminal"
    case["task"] = journal.put(case["case_id"] + "/task.json", task)
    audit = get("/audit").json()
    decisions = journal.value.get("telemetry_gap_decisions", [])
    ready_reports = set()
    if any(item["case_id"] == case["case_id"] for item in decisions):
        dto = get("/reports/" + case["report_id"]).json()
        require(
            dto["status"] == "ready"
            and dto["query_id"] == case["query_id"]
            and dto["report_id"] == case["report_id"],
            "recorded_report_gap_report_not_ready",
        )
        ready_reports.add(dto["report_id"])
    until = time.monotonic() + 10
    while classify_open_spans(audit, case, decisions, ready_reports)[0]:
        require(time.monotonic() < until, "terminal_task_audit_still_open")
        time.sleep(0.1)
        audit = get("/audit").json()
    validate_bindings(task, audit, case["query_id"], journal.value["data_batch"])
    case["audit"] = journal.put(case["case_id"] + "/audit.json", audit)
    case["ledger"] = journal.put(
        case["case_id"] + "/ledger.json",
        ledger_facts(engine, case["query_id"], owner, task.get("result"), audit),
    )
    require(
        not any(
            row["overrun"] or row["code"] == "usage_overrun"
            for row in case["ledger"]["model_calls"]
        ),
        "new_model_overrun_requires_inspection",
    )
    require(
        case["ledger"]["actual_micro"] <= case["body"]["limits"]["max_cost_micro_cny"],
        "task_cost_overrun_requires_inspection",
    )
    for suffix in ("", "/audit", "/charts", "/reports"):
        get(suffix, foreign=True, expected=404)
    case["isolation"] = {"task": True, "audit": True, "chart": True, "report": True}
    result = task.get("result")
    envelope = {
        "case_id": case["case_id"],
        "result": result,
        "scope": owner["scope"],
        "audit": audit,
        "dataset_batch_id": journal.value["dataset_batch_id"],
    }
    if task["status"] == "completed" and result and result.get("status") == "completed":
        charts = get("/charts").json()
        journal.put(case["case_id"] + "/charts.json", charts)
        if publish and not case.get("report_intent"):
            case["report_intent"] = True
            journal.save()
            response = client.post(
                route + "/reports",
                headers={"Authorization": "Bearer " + token, "Idempotency-Key": case["report_key"]},
            )
            require(response.status_code in (200, 202), "report_publish_failed_no_repost")
            case["report_id"] = response.json()["report_id"]
            journal.save()
        if case.get("report_intent") and not case.get("report_id"):
            case["report_id"] = resolve_report(engine, case, owner)
            journal.save()
        if case.get("report_id"):
            dto = get("/reports/" + case["report_id"]).json()
            require(dto["status"] == "ready", "report_not_ready_no_repost")
            ready_reports.add(dto["report_id"])
            case["report_status"] = journal.put(case["case_id"] + "/report-status.json", dto)
            get("/reports/" + case["report_id"], foreign=True, expected=404)
            report = artifact_bytes(journal, case, client, token, dto)
            envelope["report"] = report
            journal.put(case["case_id"] + "/report.json", report)
            for item in dto["files"]:
                response = client.get(
                    item["download_url"], headers={"Authorization": "Bearer " + other}
                )
                require(response.status_code == 404, "foreign_report_file_access")
    case["envelope"] = envelope
    case["audit"] = get("/audit").json()
    unknown, gaps = classify_open_spans(case["audit"], case, decisions, ready_reports)
    require(not unknown, "collected_audit_still_open")
    validate_bindings(task, case["audit"], case["query_id"], journal.value["data_batch"])
    case["telemetry_gaps"] = gaps
    case["telemetry_complete"] = not gaps and case["audit"]["coverage"]["kind"] == "new_spans"
    journal.value["telemetry_gaps"] = [
        gap for item in journal.value["cases"] for gap in item.get("telemetry_gaps", [])
    ]
    journal.value["telemetry_complete"] = all(
        item.get("telemetry_complete", False) for item in journal.value["cases"]
    )
    envelope["audit"] = journal.put(case["case_id"] + "/audit.json", case["audit"])
    journal.put(case["case_id"] + "/envelope.json", envelope)
    case["state"] = "collected"
    journal.save()


def provider_receipts(engine, case):
    import sqlalchemy as sa
    from verify_stage20 import readonly

    with readonly(engine) as connection:
        rows = list(
            connection.execute(
                sa.text(
                    "SELECT m.call_id,m.request_sha256,m.profile_sha256,m.provider_request_id,"
                    "m.input_tokens,m.output_tokens,m.actual_micro,m.code,m.state,"
                    "m.created_at,m.settled_at FROM platform.model_calls m "
                    "JOIN platform.analysis_operations o ON o.model_call_id=m.call_id "
                    "WHERE o.query_id=:q ORDER BY m.call_id"
                ),
                {"q": UUID(case["query_id"])},
            ).mappings()
        )
    values = json.loads(canonical([dict(r) for r in rows]))
    require(
        {r["call_id"] for r in values} == {r["call_id"] for r in case["ledger"]["model_calls"]},
        "provider_receipt_ids_changed",
    )
    require(
        all(r["provider_request_id"] and r["state"] == "settled" for r in values),
        "real_provider_receipt_missing",
    )
    return values


def budget_facts(engine):
    import sqlalchemy as sa
    from verify_stage20 import readonly

    with readonly(engine) as connection:
        rows = (
            connection.execute(
                sa.text(
                    "SELECT count(*) calls,coalesce(sum(actual_micro),0) actual,"
                    "count(*) FILTER(WHERE state<>'settled' OR overrun) unsettled,"
                    "coalesce(sum(actual_micro) FILTER(WHERE settled_day="
                    "(clock_timestamp() AT TIME ZONE 'Asia/Shanghai')::date),0) daily "
                    "FROM platform.model_calls"
                )
            )
            .mappings()
            .one()
        )
    return {k: int(v) for k, v in rows.items()}


def validate_budget(facts, remaining):
    require(facts["unsettled"] == 0, "unsettled_or_overrun_blocks_new_admission")
    require(
        facts["actual"] + remaining <= 100_000_000 and facts["daily"] + remaining <= 10_000_000,
        "budget_unavailable",
    )


def capture_known_attempt_billing(journal, engine, paths):
    attempts, source_runs, unique, call_queries = [], [], {}, {}
    require(1 <= len(paths) <= MAX_BILLING_SOURCE_RUNS, "known_attempt_source_bound_exceeded")
    anchor = journal.value["cohort_adoption"].get("billing_course_baseline_source")
    require(
        anchor is not None
        and Path(anchor["path"]).resolve().parent in {Path(p).resolve() for p in paths},
        "course_baseline_run_must_be_explicit_billing_source",
    )
    baseline_run = Journal.read(Path(anchor["path"]).parent)
    frozen_files(baseline_run)
    require(proof(baseline_run.folder / "run.json") == anchor, "course_baseline_source_changed")
    authorized_baseline = {
        "model_calls": baseline_run.value["before"]["model_calls"],
        "actual_micro": baseline_run.value["before"]["actual_micro"],
    }
    earliest = None
    for path in paths:
        original = Journal.read(Path(path).resolve())
        frozen_files(original)
        source = proof(original.folder / "run.json")
        source_runs.append(source)
        baseline = original.value["before"]
        if earliest is None or baseline["model_calls"] < earliest["model_calls"]:
            earliest = {
                "model_calls": baseline["model_calls"],
                "actual_micro": baseline["actual_micro"],
            }
        for case in fresh_admitted_cases(original.value["cases"]):
            ledger = case.get("ledger")
            observation = None
            if ledger is None:
                task = case.get("task", {})
                require(
                    case["state"] == "terminal"
                    and task.get("status") == "failed"
                    and task.get("result")
                    and case.get("audit")
                    and not case.get("validation_seal_sha256"),
                    "known_attempt_missing_ledger_not_terminal_failure",
                )
                ledger = ledger_facts(
                    engine,
                    case["query_id"],
                    original.value["users"][case["owner"]],
                    task["result"],
                    case["audit"],
                )
                require(
                    ledger["job"]["result_sha256"] == task["result_sha256"],
                    "known_attempt_original_result_digest_mismatch",
                )
                observation = {
                    "kind": "read_only_current_db_for_original_missing_ledger",
                    "original_task_result_sha256": task["result_sha256"],
                }
            receipts = provider_receipts(engine, case | {"ledger": ledger})
            for row in ledger["model_calls"]:
                query_id = call_queries.setdefault(row["call_id"], case["query_id"])
                require(query_id == case["query_id"], "known_attempt_model_uuid_query_conflict")
                prior = unique.setdefault(row["call_id"], row)
                require(prior == row, "known_attempt_duplicate_charge_conflict")
            attempts.append(
                {
                    "source_run": source,
                    "case_id": case["case_id"],
                    "query_id": case["query_id"],
                    "ledger": ledger,
                    **({"ledger_observation": observation} if observation else {}),
                    "provider_receipts": receipts,
                    "original_trace_state": case.get("audit", {}).get("coverage", {}).get("kind"),
                    "original_validation_sealed": case_is_sealed(case),
                    "failure_attempt": not case_is_sealed(case),
                    "original_safety_closure_verified": original.value.get("status") == "verified",
                }
            )
    current = budget_facts(engine)
    actual = sum(r["actual_micro"] for r in unique.values())
    require(earliest == authorized_baseline, "known_attempt_course_baseline_shifted")
    require(
        earliest is not None
        and current["calls"] - earliest["model_calls"] == len(unique)
        and current["actual"] - earliest["actual_micro"] == actual,
        "known_attempt_global_ledger_not_reconciled",
    )
    failed_ids = {
        r["call_id"] for a in attempts if a["failure_attempt"] for r in a["ledger"]["model_calls"]
    }
    value = {
        "format": "stage24.known-attempt-billing.v1",
        "snapshot_kind": "read_only_snapshot_now_not_original_receipt",
        "source_runs": source_runs,
        "billing_course_baseline_source": anchor,
        "attempts": attempts,
        "earliest_baseline": earliest,
        "current_baseline": current,
        "model_calls": len(unique),
        "actual_micro": actual,
        "call_ids": sorted(unique),
        "failed_attempt_call_ids": sorted(failed_ids),
        "failed_attempt_actual_micro": sum(unique[k]["actual_micro"] for k in failed_ids),
        "settled_cost_verified": True,
        "old_missing_trace_not_repaired": True,
    }
    require(
        actual + journal.value["fresh_cap_micro"]
        <= journal.value["cohort_adoption"]["course_cap_micro"],
        "course_admission_cap_exceeded",
    )
    journal.value["known_attempt_billing"] = journal.put("billing-known-attempts.json", value)
    return value


def validate_memberships(suite, users):
    from datapilot.semantic.catalog import digest
    from datapilot.semantic.models import TrustedScope

    for spec in suite.cases:
        user = users[spec.principal_id]
        scope = TrustedScope.model_validate(user["scope"])
        require(
            user["principal_id"] == spec.principal_id
            and user["org_id"] == spec.org_id
            and scope.principal_id == spec.principal_id
            and scope.org_id == spec.org_id,
            "case_membership_changed",
        )
        require(
            scope.mandatory_filters == spec.mandatory_filters
            and digest(scope) == user["scope_sha256"],
            "case_scope_changed",
        )


def freeze(journal, settings, engine, users, suite):
    import sqlalchemy as sa
    from verify_stage20 import capture_log_files, no_eligible_old_work, readonly, snapshot
    from verify_stage21 import artifact_snapshot
    from verify_stage23 import inventory

    from datapilot.datasets.bundle import load_bundle
    from datapilot.evaluation.reference import build_reference
    from datapilot.evaluation.suite import data_signature, verify_dataset
    from datapilot.model.contracts import (
        INPUT_RESERVATION,
        MAX_OUTPUT_TOKENS,
        MODEL,
        PRICE_VERSION,
        PROMPT_VERSION,
    )
    from datapilot.model.planning import PLAN_PROMPT_VERSION
    from datapilot.model.settings import load_credential
    from datapilot.persistence.importer import verify_rows
    from datapilot.semantic.catalog import digest

    require(not no_eligible_old_work(engine), "unrelated_eligible_work")
    facts = budget_facts(engine)
    if journal.value.get("known_attempt_billing"):
        require(
            facts == journal.value["known_attempt_billing"]["current_baseline"],
            "cohort_billing_baseline_changed_before_freeze",
        )
    validate_budget(facts, journal.value.get("fresh_cap_micro", SUITE_CAP))
    dataset, manifest = load_bundle(settings.data_dir / "datasets" / suite.dataset.dataset_id)
    verify_dataset(suite, dataset)
    require(data_signature(manifest) == suite.dataset.signature, "dataset_signature_changed")
    with readonly(engine) as connection:
        data_proof = verify_rows(connection, dataset)
        batches = list(
            connection.execute(
                sa.text(
                    "SELECT dataset_id,manifest_sha256,imported_at FROM platform.import_batches"
                )
            ).mappings()
        )
        revision = connection.scalar(sa.text("SELECT version_num FROM platform.alembic_version"))
    require(
        len(batches) == 1 and batches[0]["dataset_id"] == suite.dataset.dataset_id,
        "pinned_import_batch_required",
    )
    batch = dict(batches[0])
    batch["imported_at"] = batch["imported_at"].isoformat()
    require(
        batch["manifest_sha256"]
        == sha(
            (
                settings.data_dir / "datasets" / suite.dataset.dataset_id / "manifest.json"
            ).read_bytes()
        ),
        "import_manifest_changed",
    )
    before, _ = snapshot(engine, {sha(n.encode()) for n in users})
    profile = {
        "model": MODEL,
        "deployment": load_credential(settings.data_dir).host.removeprefix("https://"),
        "price_version": PRICE_VERSION,
        "prompt_version": PROMPT_VERSION,
        "input_reservation_tokens": INPUT_RESERVATION,
        "max_output_tokens": MAX_OUTPUT_TOKENS,
        "thinking": False,
        "search": False,
    }
    profiles = [
        profile,
        profile | {"prompt_version": PLAN_PROMPT_VERSION, "purpose": "task_planning"},
    ]
    require(MODEL == "qwen-plus-2025-12-01", "approved_model_required")
    frozen = {
        "before": before,
        "baseline": facts,
        "data_before": data_proof,
        "old_artifacts": artifact_snapshot(settings),
        "data_batch": batch,
        "dataset_batch_id": batch["dataset_id"],
        "data_signature": suite.dataset.signature,
        "model_profiles": profiles,
        "model_profile_sha256": [digest(p) for p in profiles],
        "migration_head": revision,
        "inventory": inventory("datapilot", settings.data_dir),
        "mcp_logs_before": capture_log_files(settings, "mcp-tools-*.jsonl"),
    }
    historical = ROOT / "data/verification/24-historical-inventory.json"
    require(historical.is_file(), "historical_inventory_required")
    journal.put("historical-inventory.json", json.loads(historical.read_text("utf-8")))
    journal.put("suite.json", suite.model_dump(mode="json"))
    journal.put("reference.json", build_reference(suite, dataset))
    journal.put("preflight.json", frozen)
    journal.value.update(frozen)
    journal.value["status"] = "preflight_ready"
    journal.save()


def load_closure_sideeffects(path, original):
    """Explicit disposition of exactly three revoked sessions and one live startup.

    These are correlated current observations, never reconstructed token/process
    receipts. No time-window-only or generic revoked-session exception is used.
    """
    path = Path(path).resolve()
    require(path.is_relative_to(ROOT / "data"), "closure_sideeffects_path_invalid")
    value = json.loads(path.read_text("utf-8"))
    require(
        value.get("classification") == "inferred_attribution_not_original_receipt"
        and value["original_run"] == proof(original.folder / "run.json"),
        "closure_sideeffects_original_binding_mismatch",
    )
    sources = value["sources"]
    names = {
        "auth_observation",
        "auth_operation",
        "auth_helper",
        "auth_result",
        "auth_stdout",
        "failed_closure",
        "failed_closure_operation",
        "failed_closure_stdout",
        "lifecycle_observation",
        "deploy_operation",
        "deploy_stdout",
        "image_proof",
        "readiness_proof",
        "runtime_operation",
        "runtime_stdout",
    }
    require(set(sources) == names, "closure_sideeffects_source_set_mismatch")
    docs = {}
    for name, item in sources.items():
        source = Path(item["path"]).resolve()
        require(
            source.is_relative_to(ROOT / "data") and proof(source) == item,
            "closure_sideeffects_source_changed",
        )
        if not name.endswith("stdout") and name != "auth_helper":
            docs[name] = json.loads(source.read_text("utf-8"))

    def when(value):
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))

    def operation(name, stdout):
        record = docs[name]
        require(
            Path(record["cwd"]).resolve() == ROOT
            and record["log_path"] == sources[stdout]["path"]
            and record["log_sha256"] == sources[stdout]["sha256"]
            and when(record["started_at"]) <= when(record["finished_at"]),
            "closure_sideeffects_operation_proof_mismatch",
        )
        return record

    auth = operation("auth_operation", "auth_stdout")
    result, observed = docs["auth_result"], docs["auth_observation"]
    require(
        auth["status"] == "passed"
        and auth["exit_code"] == 0
        and len(auth["command"]) == 2
        and auth["command"][0] == ".venv/Scripts/python.exe"
        and (ROOT / auth["command"][1]).resolve() == Path(sources["auth_helper"]["path"]).resolve()
        and observed["scope"] == "read_only_current_observation_not_original_token_receipt"
        and observed["auth_operation"]["path"] == sources["auth_operation"]["path"]
        and observed["auth_operation"]["sha256"] == sources["auth_operation"]["sha256"]
        and observed["auth_operation"]["started_at"] == auth["started_at"]
        and observed["auth_operation"]["finished_at"] == auth["finished_at"]
        and result["status"] == "passed"
        and all(
            result[key] == 0
            for key in ("provider_calls", "tool_calls", "task_posts", "report_posts")
        )
        and [
            result[key]
            for key in ("login_status", "me_status", "logout_status", "revoked_me_status")
        ]
        == [200, 200, 204, 401]
        and result["private_values_printed"] is False,
        "closure_sideeffects_auth_source_mismatch",
    )
    failed = docs["failed_closure"]
    failed_op = operation("failed_closure_operation", "failed_closure_stdout")
    command = failed_op["command"]
    require(
        failed["status"] == "partial_finalization_failed"
        and failed["original_run"] == value["original_run"]
        and failed["before"] == original.value["before"]
        and failed["logout_errors"] == []
        and command[:3]
        == [".venv/Scripts/python.exe", "scripts/verify_stage24.py", "--partial-finalize"]
        and len(command) == 7
        and command[3] == "--run"
        and command[5] == "--output"
        and (ROOT / command[4]).resolve() == original.folder
        and (ROOT / command[6]).resolve()
        == Path(sources["failed_closure"]["path"]).resolve().parent
        and len(failed["operations"]) == 4
        and sorted((op["route"], op["response"]) for op in failed["operations"])
        == [("/api/v1/auth/login", 200)] * 2 + [("/api/v1/auth/logout", 204)] * 2,
        "closure_sideeffects_failed_closure_mismatch",
    )
    extra_sessions = set(failed["sessions"]) - set(original.value["sessions"])
    require(len(extra_sessions) == 2, "closure_sideeffects_failed_session_count_mismatch")
    selected = set(value["session_row_sha256"])
    require(
        len(selected) == len(value["session_row_sha256"]) == 3,
        "closure_sideeffects_session_count_mismatch",
    )
    sessions = [row for row in observed["new_sessions"] if row["row_sha256"] in selected]
    require(
        len(sessions) == 3 and {row["row_sha256"] for row in sessions} == selected,
        "closure_sideeffects_session_rows_missing",
    )
    owners = {(user["user_id"], user["org_id"]) for user in original.value["users"].values()}
    inferred = []
    for row in sessions:
        require(
            (row["user_id"], row["org_id"]) in owners
            and row["revoked_at"] is not None
            and row["double_sha256"] not in original.value["sessions"],
            "closure_sideeffects_session_owner_mismatch",
        )
        record = failed_op if row["double_sha256"] in extra_sessions else auth
        require(
            when(record["started_at"])
            <= when(row["created_at"])
            <= when(row["revoked_at"])
            <= when(record["finished_at"]),
            "closure_sideeffects_session_operation_mismatch",
        )
        if record is auth:
            inferred.append(row)
    require(
        len(inferred) == 1
        and {row["double_sha256"] for row in sessions} - {inferred[0]["double_sha256"]}
        == extra_sessions,
        "closure_sideeffects_session_receipt_mismatch",
    )
    lifecycle = docs["lifecycle_observation"]
    deploy = operation("deploy_operation", "deploy_stdout")
    runtime = operation("runtime_operation", "runtime_stdout")
    api, ready, image = lifecycle["api_container"], docs["readiness_proof"], docs["image_proof"]
    require(
        lifecycle["scope"] == "current_read_only_observation_not_original_startup_process_receipt"
        and lifecycle["original_run"] == value["original_run"]
        and all(
            lifecycle[name] == sources[name]
            for name in ("deploy_operation", "deploy_stdout", "image_proof", "readiness_proof")
        )
        and deploy["command"]
        == ["docker", "compose", "--profile", "app", "up", "-d", "--no-build", "--wait"]
        and runtime["status"] == "passed"
        and runtime["exit_code"] == 0
        and runtime["command"][:2]
        == [".venv/Scripts/python.exe", "data/tmp/24-resume1110-runtime-proof.py"]
        and ready["status"] == image["status"] == "passed"
        and image["image_id"] == ready["image_id"] == result["image_id"] == api["image"]
        and api["status"] == "running"
        and api["health"] == "healthy"
        and len(
            [
                c
                for c in ready["containers"]
                if c["service"] == "api" and c["id"] == api["id"] and c["image"] == api["image"]
            ]
        )
        == 1,
        "closure_sideeffects_deployment_binding_mismatch",
    )
    events = lifecycle["added_runtime_events"]
    require(
        len(events) == len(value["runtime_row_sha256"]) == 1
        and events[0]["row_sha256"] == value["runtime_row_sha256"][0]
        and events[0]["row"]["kind"] == "api_started"
        and when(deploy["started_at"])
        <= when(api["started_at"])
        <= when(events[0]["row"]["created_at"])
        <= when(runtime["finished_at"]),
        "closure_sideeffects_startup_binding_mismatch",
    )
    return value | {"artifact": proof(path), "session_rows": sessions, "runtime_rows": events}


def closure_database_delta(before, after, raw, journal):
    """Keep complete snapshots; remove only attributed additions in a legacy-check view."""
    import copy

    from verify_stage21 import database_delta

    sideeffects = journal.value.get("closure_sideeffects")
    if sideeffects is None:
        return database_delta(before, after, raw, journal)
    original = Journal.read(Path(sideeffects["original_run"]["path"]).parent)
    current = load_closure_sideeffects(sideeffects["artifact"]["path"], original)
    require(current == sideeffects, "closure_sideeffects_evidence_changed")
    view, rows = copy.deepcopy(after), dict(raw)
    expected = {
        "platform.identity_sessions": current["session_rows"],
        "platform.runtime_events": current["runtime_rows"],
    }
    for table, additions in expected.items():
        fingerprints = {item["row_sha256"] for item in additions}
        require(
            not fingerprints.intersection(before["tables"][table]["row_sha256"]),
            "closure_sideeffects_cannot_hide_original_row",
        )
        matched = [row for row in raw[table] if sha(canonical(row).encode()) in fingerprints]
        require(len(matched) == len(fingerprints), "closure_sideeffects_current_rows_changed")
        for row in matched:
            item = next(
                item for item in additions if item["row_sha256"] == sha(canonical(row).encode())
            )
            if table == "platform.identity_sessions":
                require(
                    sha(row["token_sha256"].encode()) == item["double_sha256"]
                    and row["revoked_at"] is not None
                    and all(str(row[key]) == str(item[key]) for key in ("user_id", "org_id")),
                    "closure_sideeffects_current_session_mismatch",
                )
                require(
                    row["user_epoch"] == item["user_epoch"]
                    and all(
                        datetime.fromisoformat(str(row[key]).replace("Z", "+00:00"))
                        == datetime.fromisoformat(str(item[key]).replace("Z", "+00:00"))
                        for key in ("created_at", "expires_at", "revoked_at")
                    ),
                    "closure_sideeffects_current_session_mismatch",
                )
            else:
                require(
                    set(row) == set(item["row"]) == {"id", "kind", "details", "created_at"}
                    and str(row["id"]) == item["row"]["id"]
                    and row["kind"] == item["row"]["kind"] == "api_started"
                    and row["details"] == item["row"]["details"]
                    and datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
                    == datetime.fromisoformat(item["row"]["created_at"].replace("Z", "+00:00")),
                    "closure_sideeffects_current_event_mismatch",
                )
        rows[table] = [
            row for row in raw[table] if sha(canonical(row).encode()) not in fingerprints
        ]
        hashes = view["tables"][table]["row_sha256"]
        for fingerprint in fingerprints:
            require(hashes.count(fingerprint) == 1, "closure_sideeffects_snapshot_mismatch")
            hashes.remove(fingerprint)
        view["tables"][table]["rows"] -= len(fingerprints)
        view["tables"][table]["sha256"] = sha(canonical(hashes).encode())
    delta = database_delta(before, view, rows, journal)
    for table, additions in expected.items():
        item = delta["tables"][table]
        item["new_row_sha256"] = sorted(
            item["new_row_sha256"] + [row["row_sha256"] for row in additions]
        )
        item["new_rows"] = len(item["new_row_sha256"])
    delta["sideeffect_attribution"] = {
        "classification": current["classification"],
        "artifact": current["artifact"],
        "session_rows": current["session_rows"],
        "runtime_rows": current["runtime_rows"],
        "full_before_after_preserved": True,
        "business_and_model_delta_unchanged": True,
    }
    return delta


def observe_final(journal, settings, engine):
    from verify_stage20 import snapshot
    from verify_stage21 import verify_mcp

    value = journal.value
    flags = dict.fromkeys(
        (
            "database_delta_verified",
            "mcp_audit_verified",
            "old_artifacts_preserved",
            "old_rows_preserved",
            "provider_receipts_verified",
            "sessions_revoked",
        ),
        False,
    )
    value["final_validation"] = flags
    value["old_rows_preserved"] = False
    journal.save()
    value["after"], raw = snapshot(engine, {sha(n.encode()) for n in value["users"]})
    journal.put("after.json", value["after"])
    if not value.get("logout_errors"):
        # Adopted observations already exist in the new cohort's baseline.
        # Delta/side-effect ownership must include only this run's fresh admissions.
        delta_value = value | {"cases": [c for c in value["cases"] if c["state"] != "adopted"]}
        delta_journal = Journal(journal.folder, delta_value)
        value["database_delta"] = closure_database_delta(
            value["before"], value["after"], raw, delta_journal
        )
        flags["database_delta_verified"] = True
        flags["sessions_revoked"] = bool(value["sessions"])
        if value.get("cohort_adoption"):

            class FreshMCPJournal:
                def __init__(self):
                    self.value = delta_value

                def put(self, name, payload):
                    return journal.put(name, payload)

            verify_mcp(settings, FreshMCPJournal(), raw)
        else:
            verify_mcp(settings, journal, raw)
        flags["mcp_audit_verified"] = True
        for item in value["old_artifacts"]:
            require(proof(item["path"]) == item, "old_artifact_changed")
        flags["old_artifacts_preserved"] = True
        flags["provider_receipts_verified"] = all(case_is_sealed(c) for c in value["cases"])
        flags["old_rows_preserved"] = True
        value["old_rows_preserved"] = True
    journal.save()


def frozen_files(journal):
    """Verify an older cohort's actual archived bytes without adopting current code."""
    for item in [
        journal.value["intent_proof"],
        *journal.value["source_archives"],
        *journal.value["files"],
    ]:
        require(
            Path(item["path"]).resolve().is_relative_to(journal.folder)
            and proof(item["path"]) == item,
            "cohort_frozen_file_changed",
        )


def archive_closure_manifest(journal):
    """Written after the final run save, so its closure proof has no circular reference."""
    matched = []
    for item in journal.value["closure_observer_source_archives"]:
        relative = Path(item["path"]).relative_to(journal.folder / "observer-source").as_posix()
        require(
            item["sha256"] == journal.value["closure_observer_source"][relative]
            and proof(item["path"]) == item,
            "closure_archived_observer_changed",
        )
        matched.append(item | {"relative_path": relative})
    value = {
        "format": "stage24.closure-source-supplement.v1",
        "closure": proof(journal.folder / "run.json"),
        "recorded_at": datetime.now(UTC).isoformat(),
        "matched": matched,
        "missing": [],
    }
    path = journal.folder / "observer-source-manifest.json"
    write(path, value, exclusive=True)
    return path


def partial_finalize(args):
    """Free read-only collection in a NEW closure folder; original run stays byte-identical."""
    import copy

    import httpx2
    from verify_stage20 import no_eligible_old_work, select_users
    from verify_stage21 import acquire_run, release_run

    from datapilot.acceptance import load_suite, score_acceptance_case
    from datapilot.config import Settings
    from datapilot.model.settings import load_credential
    from datapilot.persistence.local import engine_for, local_url

    require(args.run is not None, "partial_finalize_original_run_required")
    original = Journal.read(args.run)
    frozen_files(original)
    original_proof = proof(original.folder / "run.json")
    known = fresh_admitted_cases(original.value["cases"])
    require(
        bool(known) and all(c["state"] != "post_intent" for c in original.value["cases"]),
        "partial_finalize_known_queries_only",
    )
    sideeffects_path = getattr(args, "closure_sideeffects", None)
    sideeffects = load_closure_sideeffects(sideeffects_path, original) if sideeffects_path else None
    settings = Settings()
    require(settings.data_dir.resolve() == (ROOT / "data").resolve(), "main_data_root_required")
    output_root = (settings.data_dir / "verification").resolve()
    folder = (args.output or output_root / ("24-partial-finalize-" + uuid4().hex)).resolve()
    require(
        folder.parent == output_root and folder.name.startswith("24-partial-finalize-"),
        "partial_finalize_output_invalid",
    )
    folder.mkdir(exist_ok=False)
    value = copy.deepcopy(original.value)
    value.update(
        format="stage24.partial-finalization.v1",
        status="partial_finalization_running",
        files=[],
        cases=copy.deepcopy(known),
        closure_observer_source=source_hashes(),
        original_run=original_proof,
        original_intent=original.value["intent_proof"],
        original_status=original.value["status"],
        original_case_seals={c["case_id"]: c.get("validation_seal_sha256") for c in known},
        original_files=[
            original.value["intent_proof"],
            *original.value["source_archives"],
            *original.value["files"],
        ],
        operations=[],
        closure_started_at=datetime.now(UTC).isoformat(),
    )
    if sideeffects is not None:
        value["closure_sideeffects"] = sideeffects
    write(
        folder / "closure-intent.json",
        {
            "format": "stage24.partial-finalization-intent.v1",
            "original_run": original_proof,
            "query_ids": [c["query_id"] for c in known],
            "task_posts_authorized": 0,
            "observer_source": value["closure_observer_source"],
            **({"closure_sideeffects": sideeffects["artifact"]} if sideeffects else {}),
        },
        exclusive=True,
    )
    journal = Journal(folder, value)
    if sideeffects is not None:
        journal.put("closure-sideeffects.json", sideeffects)
        value["files"].extend([sideeffects["artifact"], *sideeffects["sources"].values()])
    value["closure_observer_source_archives"] = []
    for name, expected in value["closure_observer_source"].items():
        raw = (ROOT / name).read_bytes()
        require(sha(raw) == expected, "closure_observer_source_changed_during_archive")
        target = folder / "observer-source" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        value["closure_observer_source_archives"].append(proof(target))
    journal.save()
    passwords = json.loads(
        (settings.data_dir / "secrets/identity" / PASSWORD_NAME).read_text("utf-8-sig")
    )["temporary_passwords"]
    journal.sensitive = [p for p in passwords.values() if len(p) >= 8]
    journal.sensitive.append(load_credential(settings.data_dir).api_key.get_secret_value())
    url = local_url(settings, "admin")
    require(
        url.host == "127.0.0.1" and url.port == 55433 and url.database == "datapilot",
        "main_database_target_required",
    )
    lock = acquire_run(original.folder)
    engine, tokens = engine_for(url), {}
    try:
        require(not no_eligible_old_work(engine), "partial_finalize_active_work_forbidden")
        require(budget_facts(engine)["unsettled"] == 0, "partial_finalize_unsettled_forbidden")
        suite = load_suite(original.folder / "suite.json")
        refs = json.loads((original.folder / "reference.json").read_text("utf-8"))
        users = select_users(engine, passwords, OWNER, OTHER)
        validate_memberships(suite, users)
        public = {
            name: {k: v for k, v in user.items() if k != "scope"} for name, user in users.items()
        }
        require(public == value["users"], "partial_finalize_membership_changed")
        specs = {s.id: s for s in suite.cases}
        with httpx2.Client(
            base_url="http://127.0.0.1:8000", timeout=90, trust_env=False, follow_redirects=False
        ) as raw_client:
            client = CollectionClient(raw_client, journal)
            try:
                for name in (OWNER, OTHER):
                    response = client.post(
                        "/api/v1/auth/login",
                        json={
                            "username": name,
                            "password": passwords[name],
                            "org_id": users[name]["org_id"],
                        },
                    )
                    require(response.status_code == 200, "formal_login_failed")
                    token = response.json()["access_token"]
                    tokens[name] = token
                    journal.sensitive.append(token)
                    value["sessions"].append(sha(sha(token.encode()).encode()))
                    journal.save()
                for case in value["cases"]:
                    original_case = next(c for c in known if c["case_id"] == case["case_id"])
                    case.pop("validation_seal_sha256", None)
                    collect_case(journal, case, client, tokens, users, engine, publish=False)
                    require(
                        case["task"]["result_sha256"] == original_case["task"]["result_sha256"],
                        "partial_finalize_original_result_changed",
                    )
                    verify_trace(case["audit"])
                    case["provider_receipts"] = journal.put(
                        case["case_id"] + "/provider-receipts.json", provider_receipts(engine, case)
                    )
                    require_source_profiles(
                        case["ledger"]["model_calls"],
                        value["model_profile_sha256"],
                        "partial_finalize_original_profile_changed",
                    )
                    envelope = case["envelope"]
                    score = score_acceptance_case(
                        specs[case["case_id"]],
                        envelope["result"],
                        reference=refs[case["case_id"]],
                        **{
                            k: envelope.get(k)
                            for k in ("scope", "audit", "report", "dataset_batch_id")
                        },
                    )
                    case["score"] = score.model_dump(mode="json")
                    case["original_validation_seal_sha256"] = original_case.get(
                        "validation_seal_sha256"
                    )
                    case["adoptable"] = case_is_sealed(original_case) and score.passed
                    if case["adoptable"]:
                        seal_case(journal, case)
                    journal.save()
            finally:
                errors = []
                for token in tokens.values():
                    try:
                        response = client.post(
                            "/api/v1/auth/logout", headers={"Authorization": "Bearer " + token}
                        )
                        if response.status_code != 204:
                            errors.append("logout_failed")
                    except Exception:
                        errors.append("logout_unknown")
                value["logout_errors"] = errors
                journal.save()
        require(not value["logout_errors"], "session_cleanup_incomplete")
        observe_final(journal, settings, engine)
        # The failed fourth score remains failed; provider settlement is a separate gate.
        value["final_validation"]["provider_receipts_verified"] = all(
            bool(c.get("provider_receipts")) for c in value["cases"]
        )
        require(all(value["final_validation"].values()), "partial_finalize_safety_incomplete")
        require(
            proof(original.folder / "run.json") == original_proof,
            "partial_finalize_original_run_changed",
        )
        frozen_files(original)
        value["status"] = "partial_finalized"
        value["partial_finalization"] = {
            "status": "passed",
            "task_posts": 0,
            "report_posts": 0,
            "admitted_cases": len(known),
            "adoptable_case_ids": [c["case_id"] for c in value["cases"] if c["adoptable"]],
            "failed_case_ids": [c["case_id"] for c in value["cases"] if not c["score"]["passed"]],
            "new_calls": value["database_delta"]["new_calls"],
            "actual_micro": value["database_delta"]["actual_micro"],
            "original_run_unchanged": True,
        }
        journal.save()
        supplement = archive_closure_manifest(journal)
        return {
            "status": value["status"],
            "closure": str(folder / "run.json"),
            "observer_source_supplement": str(supplement),
            "partial_finalization": value["partial_finalization"],
        }
    except Exception:
        value["status"] = "partial_finalization_failed"
        journal.save()
        raise
    finally:
        engine.dispose()
        release_run(lock)


def online(args):
    import httpx2
    from verify_stage20 import no_eligible_old_work, select_users
    from verify_stage21 import acquire_run, release_run, resolve_admission

    from datapilot.acceptance import load_suite
    from datapilot.config import Settings
    from datapilot.model.settings import load_credential
    from datapilot.persistence.local import engine_for, local_url

    settings = Settings()
    require(
        settings.data_dir.resolve() == (ROOT / "data").resolve()
        and settings.data_dir.resolve().drive.lower() == "d:",
        "d_drive_project_data_required",
    )
    require(
        settings.auth_mode == "database"
        and settings.database_enabled
        and settings.model_enabled
        and settings.queue_enabled
        and settings.query_cache_enabled
        and settings.governance_enabled,
        "formal_runtime_required",
    )
    root = (settings.data_dir / "evaluations").resolve()
    root.mkdir(exist_ok=True)
    folder = args.run.resolve() if args.run else root / ("24-" + uuid4().hex)
    require(
        folder.parent == root and re.fullmatch(r"24-[a-zA-Z0-9_-]+", folder.name),
        "run_path_invalid",
    )
    if args.preflight:
        suite = load_suite()
        cohort = None
        if args.cohort_closure or args.cohort_source_supplement:
            require(
                args.cohort_closure and args.cohort_source_supplement,
                "cohort_inputs_required",
            )
            require(
                len(args.cohort_closure) == len(args.cohort_source_supplement)
                and 1 <= len(args.cohort_closure) <= len(suite.cases),
                "cohort_group_inputs_must_pair",
            )
            cohort = combine_cohorts(
                [
                    build_cohort(closure, supplement, suite)
                    for closure, supplement in zip(
                        args.cohort_closure, args.cohort_source_supplement, strict=True
                    )
                ]
            )
            require(
                args.billing_course_baseline_run is not None,
                "explicit_billing_course_baseline_run_required",
            )
            cohort["billing_course_baseline_source"] = proof(
                args.billing_course_baseline_run.resolve() / "run.json"
            )
            cohort["proofs"].append(cohort["billing_course_baseline_source"])
        journal = Journal.create(folder, suite.model_dump(mode="json"), bodies_for(suite), cohort)
    else:
        require(args.run is not None, "run_required")
        journal = Journal.read(folder)
        suite = (
            load_suite(folder / "suite.json") if (folder / "suite.json").exists() else load_suite()
        )
    args.run = folder
    value = journal.value
    if args.adopt_source:
        require(args.retry_preflight, "adopt_sources_requires_retry_preflight")
    adopt_sources(journal, args.adopt_source)
    private = args.password_file or settings.data_dir / "secrets/identity" / PASSWORD_NAME
    require(
        private.resolve().parent == (settings.data_dir / "secrets/identity").resolve()
        and private.name == PASSWORD_NAME,
        "approved_identity_password_file_required",
    )
    passwords = json.loads(private.read_text("utf-8-sig"))["temporary_passwords"]
    require({OWNER, OTHER} <= passwords.keys(), "formal_identity_passwords_missing")
    journal.sensitive = [p for p in passwords.values() if len(p) >= 8]
    journal.sensitive.append(load_credential(settings.data_dir).api_key.get_secret_value())
    database_url = local_url(settings, "admin")
    require(
        database_url.host == "127.0.0.1"
        and database_url.port == 55433
        and database_url.database == "datapilot",
        "main_database_target_required",
    )
    engine = engine_for(database_url)
    lock = acquire_run(folder)
    tokens = {}
    try:
        users = select_users(engine, passwords, OWNER, OTHER)
        validate_memberships(suite, users)
        public = {
            name: {k: v for k, v in user.items() if k != "scope"} for name, user in users.items()
        }
        require(not value.get("users") or public == value["users"], "membership_changed")
        value["users"] = public
        if args.preflight or args.retry_preflight:
            require(
                not value["operations"]
                and all(c["state"] in {"planned", "adopted"} for c in value["cases"]),
                "retry_preflight_requires_zero_http",
            )
            require("before" not in value, "successful_preflight_cannot_be_replaced")
            if value.get("cohort_adoption"):
                verify_cohort_proofs(value["cohort_adoption"])
                paths = billing_source_paths(value["cohort_adoption"], args.known_attempt_run)
                capture_known_attempt_billing(journal, engine, paths)
            freeze(journal, settings, engine, users, suite)
            return {
                "run": str(folder),
                "status": value["status"],
                "baseline": value["baseline"],
                "remaining_cap_micro": value.get("fresh_cap_micro", SUITE_CAP),
            }
        require("before" in value, "successful_preflight_required")
        specs = {s.id: s for s in suite.cases}
        selected = [c for c in value["cases"] if not args.case or c["case_id"] == args.case]
        require(bool(selected), "unknown_case")
        for case in selected:
            if case["state"] == "post_intent":
                journal.accepted(case, resolve_admission(engine, case, public[case["owner"]]))
        known = {c["query_id"] for c in value["cases"] if c.get("query_id")}
        require(
            all(str(r["query_id"]) in known for r in no_eligible_old_work(engine)),
            "unrelated_eligible_work",
        )
        admitting = [c for c in selected if c["state"] == "planned"] if not args.collect else []
        if admitting:
            require_admission_seals(value)
            require(
                not any(
                    c["state"] != "planned" and not case_is_sealed(c) and c not in selected
                    for c in value["cases"]
                ),
                "previous_uncollected_case_requires_collection",
            )
            require(
                not any(c.get("score", {}).get("passed") is False for c in value["cases"]),
                "previous_quality_failure_requires_review",
            )
            validate_budget(
                budget_facts(engine),
                sum(
                    c["body"]["limits"]["max_cost_micro_cny"]
                    for c in value["cases"]
                    if c["state"] == "planned"
                ),
            )
        with httpx2.Client(
            base_url="http://127.0.0.1:8000", timeout=90, trust_env=False, follow_redirects=False
        ) as raw_client:
            client = IntentClient(raw_client, journal)
            require(client.get("/health/ready").status_code == 200, "deployed_api_not_ready")
            try:
                for name in (OWNER, OTHER):
                    response = client.post(
                        "/api/v1/auth/login",
                        json={
                            "username": name,
                            "password": passwords[name],
                            "org_id": users[name]["org_id"],
                        },
                    )
                    require(response.status_code == 200, "formal_login_failed")
                    token = response.json()["access_token"]
                    tokens[name] = token
                    journal.sensitive.append(token)
                    value["sessions"].append(sha(sha(token.encode()).encode()))
                    journal.save()
                for case in selected:
                    missing_report = specs[case["case_id"]].require_report and not case.get(
                        "envelope", {}
                    ).get("report")
                    if case_is_sealed(case) or (args.collect and case["state"] == "planned"):
                        continue
                    if case["state"] == "planned":
                        # No previous uncertain/failed case permits a new charge automatically.
                        require(
                            not any(
                                c.get("task", {}).get("status")
                                in {"failed", "blocked", "suspended"}
                                for c in value["cases"]
                            ),
                            "previous_failed_case_requires_review_no_new_charge",
                        )
                        validate_budget(budget_facts(engine), CASE_CAP)
                        journal.begin(case)
                        response = client.post(
                            "/api/v1/tasks",
                            json=case["body"],
                            headers={
                                "Authorization": "Bearer " + tokens[case["owner"]],
                                "Idempotency-Key": case["idempotency_key"],
                            },
                        )
                        require(response.status_code in (200, 202), "admission_unknown_no_repost")
                        journal.accepted(case, response.json()["query_id"])
                    deadline = time.monotonic() + args.wait_seconds
                    while True:
                        response = client.get(
                            "/api/v1/tasks/" + case["query_id"],
                            headers={"Authorization": "Bearer " + tokens[case["owner"]]},
                        )
                        require(response.status_code == 200, "known_task_read_failed")
                        if response.json()["status"] in TERMINAL:
                            break
                        require(
                            time.monotonic() < deadline,
                            "task_still_running_collect_later_no_repost",
                        )
                        time.sleep(0.5)
                    collect_case(
                        journal,
                        case,
                        client,
                        tokens,
                        users,
                        engine,
                        publish=not args.collect and specs[case["case_id"]].require_report,
                    )
                    case.pop("validation_seal_sha256", None)
                    if args.collect and missing_report and not case.get("report_id"):
                        case["state"] = "terminal"
                        journal.save()
                    verify_trace(case["audit"])
                    case["provider_receipts"] = journal.put(
                        case["case_id"] + "/provider-receipts.json", provider_receipts(engine, case)
                    )
                    require(
                        all(
                            r["profile_sha256"] in value["model_profile_sha256"]
                            for r in case["ledger"]["model_calls"]
                        ),
                        "model_profile_changed",
                    )
                    require(case["task"]["status"] == "completed", "failed_task_preserved_no_retry")
                    if not (args.collect and missing_report and not case.get("report_id")):
                        from datapilot.acceptance import score_acceptance_case

                        reference = json.loads((folder / "reference.json").read_text("utf-8"))
                        envelope = case["envelope"]
                        result_score = score_acceptance_case(
                            specs[case["case_id"]],
                            envelope["result"],
                            reference=reference[case["case_id"]],
                            **{
                                k: envelope.get(k)
                                for k in ("scope", "audit", "report", "dataset_batch_id")
                            },
                        )
                        case["score"] = result_score.model_dump(mode="json")
                        journal.save()
                        require(result_score.passed, "case_quality_failed_no_next_admission")
                        seal_case(journal, case)
            finally:
                errors = []
                for token in tokens.values():
                    try:
                        response = client.post(
                            "/api/v1/auth/logout", headers={"Authorization": "Bearer " + token}
                        )
                        if response.status_code != 204:
                            errors.append("logout_failed")
                    except Exception:
                        errors.append("logout_unknown")
                value["logout_errors"] = errors
                journal.save()
        observe_final(journal, settings, engine)
        require(not value.get("logout_errors"), "session_cleanup_incomplete")
        score = disk_score(journal, persist=True)
        if score["passed"] == 12:
            require(
                all(case_is_sealed(c) for c in value["cases"])
                and all(value["final_validation"].values()),
                "final_validation_incomplete",
            )
            value["status"] = "verified"
        else:
            value["status"] = "partial_collected"
        journal.save()
        return {
            "run": str(folder),
            "status": value["status"],
            "passed": score["passed"],
            "total": score["total"],
            "actual_micro": score["actual_micro"],
        }
    except Exception as error:
        value["status"] = "interrupted"
        value["failures"] = value.get("failures", []) + [
            {
                "at": datetime.now(UTC).isoformat(),
                "exception_type": type(error).__name__,
                "code": str(error)
                if re.fullmatch(r"[a-z0-9_]+", str(error))
                else "verification_failed",
            }
        ]
        journal.save()
        if "before" in value and value["operations"]:
            try:
                observe_final(journal, settings, engine)
            except Exception:
                # Save the actual final state even if an unfinished case prevents delta validation.
                journal.save()
        raise
    finally:
        engine.dispose()
        release_run(lock)


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    mode = result.add_mutually_exclusive_group(required=True)
    for flag in (
        "preflight",
        "continue",
        "collect",
        "resume",
        "retry-preflight",
        "partial-finalize",
    ):
        mode.add_argument("--" + flag, dest=flag.replace("-", "_"), action="store_true")
    result.add_argument("--run", type=Path)
    result.add_argument("--output", type=Path)
    result.add_argument("--closure-sideeffects", type=Path)
    result.add_argument("--case")
    result.add_argument("--password-file", type=Path)
    result.add_argument("--cohort-closure", type=Path, action="append", default=[])
    result.add_argument("--cohort-source-supplement", type=Path, action="append", default=[])
    result.add_argument("--known-attempt-run", type=Path, action="append", default=[])
    result.add_argument("--billing-course-baseline-run", type=Path)
    result.add_argument("--adopt-source", action="append", default=[])
    result.add_argument("--wait-seconds", type=int, default=300)
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    require(
        args.partial_finalize or args.closure_sideeffects is None,
        "closure_sideeffects_only_partial_finalize",
    )
    require(0 <= args.wait_seconds <= 360, "wait_seconds_invalid")
    if args.resume:
        require(args.run is not None, "resume_run_required")
        journal = Journal.read(args.run)
        print(canonical({"status": "disk_only", "score": disk_score(journal)}))
        return 0
    try:
        print(canonical(partial_finalize(args) if args.partial_finalize else online(args)))
        return 0
    except Exception as error:
        print(
            canonical(
                {
                    "status": "interrupted",
                    "run": str(args.run),
                    "error_type": type(error).__name__,
                    "safe_error_code": str(error)
                    if re.fullmatch(r"[a-z0-9_]+", str(error))
                    else "verification_failed",
                }
            )
        )
        return 1


if __name__ == "__main__":
    sys.exit(main())
