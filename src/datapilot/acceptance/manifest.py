"""Read-only, file-backed final acceptance; never opens providers or services.

Historical answers are adopted through an explicit legacy envelope adapter, not
presented as a rerun of today's application. Missing evidence remains pending.
"""

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from xml.etree import ElementTree

from datapilot.acceptance.cases import load_suite as load_acceptance_suite
from datapilot.acceptance.ledger import verify_operation_ledger
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import build_events
from datapilot.evaluation.reference import reference_request
from datapilot.evaluation.suite import load_suite, verify_dataset
from datapilot.semantic.models import DimensionFilter, QueryRequest

HISTORICAL_INVENTORY_SHA256 = "4e4dd1f1fc6337f9966224f7b8c5589767a3d29312fafad42dd4765a1dcdf31b"


def digest(value):
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    ).hexdigest()


def pointer(document, path):
    """Strict RFC6901 lookup; false, zero and null are valid observed values."""
    if path == "":
        return document
    if not isinstance(path, str) or not path.startswith("/"):
        raise ValueError("JSON pointer must be empty or start with /")
    value = document
    for token in path[1:].split("/"):
        if re.search(r"~(?![01])", token):
            raise ValueError("invalid JSON pointer escape")
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            if not re.fullmatch(r"0|[1-9][0-9]*", token):
                raise ValueError("invalid JSON array index")
            value = value[int(token)]
        else:
            value = value[token]
    return value


def canonical_question(scope, requests):
    """Whole ordered request sequence and authorization scope, never step count."""
    scope = {key: deepcopy(scope[key]) for key in ("principal_id", "org_id", "mandatory_filters")}
    scope["mandatory_filters"] = _filters(scope["mandatory_filters"])
    normalized = []
    for request in requests:
        raw = deepcopy(request)
        raw["metrics"] = sorted(raw["metrics"])
        raw["group_by"] = sorted(raw["group_by"])
        raw["filters"] = _filters(raw["filters"])
        normalized.append(raw)
    return {"scope": scope, "request_sequence": normalized}


def _filters(filters):
    return sorted(
        [dict(item, values=sorted(item["values"])) for item in filters],
        key=lambda item: json.dumps(item, sort_keys=True),
    )


def verify_xml_case(files, spec):
    """Validate the original JUnit node rather than trusting a derived JSON flag."""
    name = spec["raw_xml_source"]
    path = (files.root / name).resolve()
    if not path.is_relative_to(files.root):
        raise ValueError("XML evidence outside workspace")
    raw = path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != spec["raw_xml_sha256"]:
        raise ValueError("raw XML SHA mismatch")
    nodes = [
        node
        for node in ElementTree.fromstring(raw).iter("testcase")
        if node.get("name") == spec["raw_xml_name"]
        and (
            spec.get("raw_xml_classname") is None
            or node.get("classname") == spec["raw_xml_classname"]
        )
    ]
    if len(nodes) != 1 or any(
        nodes[0].find(tag) is not None for tag in ("failure", "error", "skipped")
    ):
        raise ValueError("raw XML testcase missing, ambiguous, failed or skipped")
    files.sources[name] = {"path": str(path), "sha256": sha, "bytes": len(raw)}
    return {key: spec[key] for key in spec if key.startswith("raw_xml_")}


def verify_run_proofs(files, run, directory, *, require_current_source=True):
    folder = (files.root / directory).resolve()
    proofs = [run["intent_proof"], *run["source_archives"], *run["files"]]
    for record in proofs:
        path = Path(record["path"]).resolve()
        if not path.is_relative_to(folder):
            raise ValueError("official run proof outside run directory")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != record["sha256"] or len(raw) != record["bytes"]:
            raise ValueError(f"official run frozen file changed: {path.name}")
        files.sources[str(path.relative_to(files.root)).replace("\\", "/")] = {
            "path": str(path),
            "sha256": record["sha256"],
            "bytes": len(raw),
        }
    intent = json.loads(Path(run["intent_proof"]["path"]).read_bytes())
    for key in ("run_id", "suite", "suite_sha256", "source_sha256"):
        if intent[key] != run[key]:
            raise ValueError("official run differs from original intent")
    if intent.get("cohort_adoption") != run.get("cohort_adoption"):
        raise ValueError("official cross-run adoption differs from original intent")
    if require_current_source:
        for name, expected in run.get("adopted_source_sha256", run["source_sha256"]).items():
            path = (files.root / name).resolve()
            if not path.is_relative_to(files.root):
                raise ValueError("official source outside workspace")
            if hashlib.sha256(path.read_bytes()).hexdigest() != expected:
                raise ValueError(f"current source differs from official run freeze: {name}")
    keys = ("case_id", "owner", "body", "request_sha256", "idempotency_key", "report_key")
    if [[c[k] for k in keys] for c in intent["cases"]] != [
        [c[k] for k in keys] for c in run["cases"]
    ]:
        raise ValueError("official admission intent differs")
    return len(proofs)


def verify_external_proof(files, proof):
    """A cross-run source remains tied to its own frozen bytes, not today's code."""
    path = Path(proof["path"]).resolve()
    if not path.is_relative_to(files.root):
        raise ValueError("cross-run proof outside workspace")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != proof["sha256"] or len(raw) != proof["bytes"]:
        raise ValueError("cross-run frozen file changed")
    name = str(path.relative_to(files.root)).replace("\\", "/")
    files.sources[name] = {"path": str(path), "sha256": proof["sha256"], "bytes": len(raw)}
    return name


def _case_seal(case):
    keys = ("query_id", "task", "audit", "ledger", "provider_receipts", "envelope", "score")
    raw = {key: case.get(key) for key in keys}
    return hashlib.sha256(
        json.dumps(raw, ensure_ascii=False, sort_keys=True, default=str).encode()
    ).hexdigest()


def _verify_case_receipts(case, profiles):
    if "adapter" in case["ledger"]:
        verify_operation_ledger(
            case["ledger"], result=case.get("task", {}).get("result"), audit=case.get("audit")
        )
    calls, receipts = case["ledger"]["model_calls"], case["provider_receipts"]
    if (
        not calls
        or len(receipts) != len(calls)
        or len({row["call_id"] for row in calls}) != len(calls)
        or {row["call_id"] for row in receipts} != {row["call_id"] for row in calls}
    ):
        raise ValueError("cross-run supplier receipt identity mismatch")
    for row in calls:
        receipt = next(r for r in receipts if r["call_id"] == row["call_id"])
        if (
            row["state"] != "settled"
            or row.get("overrun")
            or not receipt.get("provider_request_id")
            or row["profile_sha256"] not in profiles
            or any(
                row[key] != receipt[key]
                for key in (
                    "profile_sha256",
                    "input_tokens",
                    "output_tokens",
                    "actual_micro",
                    "state",
                )
            )
        ):
            raise ValueError("cross-run supplier receipt or source-approved profile mismatch")
    if sum(row["actual_micro"] for row in calls) != case["ledger"]["actual_micro"]:
        raise ValueError("cross-run ledger cost differs from settled rows")
    return calls


def _original_result_for_closure(prior):
    """An interrupted failed collector may have saved task/audit, but no envelope."""
    task = prior["task"]
    result, envelope = task["result"], prior.get("envelope")
    if envelope is None:
        if not (
            prior["state"] == "terminal"
            and task["status"] == "failed"
            and result["status"] == "failed"
            and digest(result) == task["result_sha256"]
            and prior.get("ledger") is None
            and not prior.get("validation_seal_sha256")
        ):
            raise ValueError("adoption source missing envelope is not an uncollected failure")
    elif envelope["result"] != result:
        raise ValueError("adoption source envelope differs from original task result")
    return result


def _verify_mcp_pairs(cases, receipts):
    clients = {}
    for case in cases:
        for call in case["audit"]["tool_calls"]:
            if call["client_call_id"] in clients:
                raise ValueError("cohort MCP client call repeated")
            clients[call["client_call_id"]] = call
    events = receipts["server_events"]
    if (
        not clients
        or receipts["client_calls"] != len(clients)
        or len(events) != len(clients) * 2
        or {event["client_call_id"] for event in events} != set(clients)
    ):
        raise ValueError("cohort MCP audit coverage differs from actual calls")
    for identifier, call in clients.items():
        pair = [event for event in events if event["client_call_id"] == identifier]
        if (
            len(pair) != 2
            or {event["event"] for event in pair} != {"started", "finished"}
            or next(event for event in pair if event["event"] == "finished")["call_id"]
            != call["server_call_id"]
        ):
            raise ValueError("cohort MCP client/server receipt pair differs")


def verify_adoption_closure(files, closure_proof, supplement_proof):
    """Verify every direct admitted attempt and preserve its original quality result."""
    closure_name = verify_external_proof(files, closure_proof)
    closure = files.read(closure_name, closure_proof["sha256"])
    original_name = verify_external_proof(files, closure["original_run"])
    original = files.read(original_name, closure["original_run"]["sha256"])
    verify_run_proofs(
        files, original, str(Path(original_name).parent), require_current_source=False
    )
    for proof in [*closure["original_files"], *closure["files"]]:
        verify_external_proof(files, proof)
    supplement_name = verify_external_proof(files, supplement_proof)
    supplement = files.read(supplement_name, supplement_proof["sha256"])
    if supplement["closure"] != closure_proof or supplement["missing"] != []:
        raise ValueError("adoption closure observer supplement is not bound or incomplete")
    observer = closure["closure_observer_source"]
    matched = supplement["matched"]
    if len(matched) != len(observer) or {row["relative_path"] for row in matched} != set(observer):
        raise ValueError("adoption closure observer archived source set differs")
    for proof in matched:
        verify_external_proof(files, proof)
        if proof["sha256"] != observer[proof["relative_path"]]:
            raise ValueError("adoption closure observer source SHA differs")
    final = closure["partial_finalization"]
    flags = (
        "database_delta_verified",
        "mcp_audit_verified",
        "old_artifacts_preserved",
        "old_rows_preserved",
        "provider_receipts_verified",
        "sessions_revoked",
    )
    if (
        closure["format"] != "stage24.partial-finalization.v1"
        or closure["status"] != "partial_finalized"
        or final["status"] != "passed"
        or final["task_posts"] != 0
        or final["report_posts"] != 0
        or final["original_run_unchanged"] is not True
        or closure["old_rows_preserved"] is not True
        or closure.get("logout_errors") != []
        or not closure.get("sessions")
        or not all(closure["final_validation"].get(key) is True for key in flags)
    ):
        raise ValueError("adoption source safety closure incomplete")
    original_cases = {case["case_id"]: case for case in original["cases"]}
    cases = closure["cases"]
    adoptable, failed, nonadoptable, calls = {}, [], [], []
    direct = {
        case["query_id"]
        for case in original["cases"]
        if case.get("query_id") and case["state"] != "adopted"
    }
    if (
        not cases
        or len({case["query_id"] for case in cases}) != len(cases)
        or {case["query_id"] for case in cases} != direct
    ):
        raise ValueError("adoption closure must retain all actual direct admitted attempts")
    for case in cases:
        prior = original_cases[case["case_id"]]
        original_result = _original_result_for_closure(prior)
        if (
            prior["state"] == "adopted"
            or case["query_id"] != prior["query_id"]
            or case["task"]["result"] != original_result
            or case["envelope"]["result"] != original_result
        ):
            raise ValueError("adoption closure changed original business result or query identity")
        calls.extend(_verify_case_receipts(case, original["model_profile_sha256"]))
        if case["adoptable"] is True:
            old_seal = closure["original_case_seals"][case["case_id"]]
            if (
                prior.get("score", {}).get("passed") is not True
                or old_seal != _case_seal(prior)
                or case["original_validation_seal_sha256"] != old_seal
                or prior["validation_seal_sha256"] != old_seal
                or case["validation_seal_sha256"] != _case_seal(case)
                or case["score"]["passed"] is not True
            ):
                raise ValueError("adopted source original or closure validation seal differs")
            adoptable[case["case_id"]] = case
        else:
            if (
                prior.get("score", {}).get("passed") is True
                and prior.get("validation_seal_sha256") == _case_seal(prior)
                and case["score"]["passed"] is True
            ):
                raise ValueError("failed source attempt cannot become an adopted success")
            nonadoptable.append(case["case_id"])
            if case["score"]["passed"] is False:
                failed.append(case["case_id"])
    cost = sum(row["actual_micro"] for row in calls)
    if (
        not adoptable
        or len(adoptable) + len(nonadoptable) != len(cases)
        or set(final["adoptable_case_ids"]) != set(adoptable)
        or set(final["failed_case_ids"]) != set(failed)
        or final["admitted_cases"] != len(cases)
        or final["new_calls"] != len(calls)
        or final["actual_micro"] != cost
        or closure["database_delta"]["new_calls"] != len(calls)
        or closure["database_delta"]["actual_micro"] != cost
        or closure["after"]["actual_micro"] - closure["before"]["actual_micro"] != cost
    ):
        raise ValueError("adoption closure business cohort or paid-attempt accounting differs")
    receipt_path = str(Path(closure_proof["path"]).parent / "mcp-receipts.json")
    receipt_proof = next(proof for proof in closure["files"] if proof["path"] == receipt_path)
    receipts = files.read(receipt_path, receipt_proof["sha256"])
    _verify_mcp_pairs(cases, receipts)
    return closure, adoptable


def verify_cohort_adoption(files, run, directory):
    adoption = run["cohort_adoption"]
    groups = adoption.get("source_groups")
    if groups is None:
        groups = [
            {
                key: adoption[key]
                for key in (
                    "closure",
                    "observer_source_supplement",
                    "source_run",
                    "adopted_case_ids",
                    "proofs",
                )
            }
        ]
    if not isinstance(groups, list) or not 1 <= len(groups) <= 12:
        raise ValueError("cohort requires one to twelve flat direct-source groups")
    declared = adoption["adopted_case_ids"]
    adopted_count = len(declared)
    if not 1 <= adopted_count <= 11 or len(set(declared)) != adopted_count:
        raise ValueError("cohort must adopt one to eleven distinct fixed-suite cases")
    fresh_count = 12 - adopted_count
    if (
        adoption["format"] != "stage24.cohort-adoption.v1"
        or adoption["fresh_case_count"] != fresh_count
        or adoption["fresh_cap_micro"] != 250_000 * fresh_count
        or adoption["course_cap_micro"] != 3_005_539
    ):
        raise ValueError("cohort admission scope or authorized cap differs")
    for proof in adoption["proofs"]:
        verify_external_proof(files, proof)
    admissible, origins, provenance = {}, {}, []
    for group in groups:
        if group.get("source_groups") is not None:
            raise ValueError("recursive adoption groups are forbidden")
        closure, approved = verify_adoption_closure(
            files, group["closure"], group["observer_source_supplement"]
        )
        if group["source_run"] != closure["original_run"] or set(group["adopted_case_ids"]) != set(
            approved
        ):
            raise ValueError("cohort source run or approved group differs from closed original")
        original = files.read(group["source_run"]["path"], group["source_run"]["sha256"])
        original_cases = {case["case_id"]: case for case in original["cases"]}
        for case_id, closed in approved.items():
            if case_id in admissible:
                raise ValueError("duplicate case across flat source groups")
            prior = original_cases[case_id]
            if prior["state"] == "adopted":
                raise ValueError("adoption source must be a direct execution, not an adopted copy")
            admissible[case_id] = closed
            origins[case_id] = (group, original, prior)
        provenance.append(
            {
                key: group[key]
                for key in (
                    "source_run",
                    "closure",
                    "observer_source_supplement",
                    "adopted_case_ids",
                )
            }
            | {"failed_source_case_ids": closure["partial_finalization"]["failed_case_ids"]}
        )
    adopted = [case for case in run["cases"] if case["state"] == "adopted"]
    if {case["case_id"] for case in adopted} != set(admissible) or set(
        adoption["adopted_case_ids"]
    ) != set(admissible):
        raise ValueError("cohort adopted cases include a failed or unapproved attempt")
    for case in adopted:
        group, original, prior = origins[case["case_id"]]
        closed = admissible[case["case_id"]]
        origin = case["adopted_from"]
        if (
            origin["source_run"] != group["source_run"]["path"]
            or origin["source_run_sha256"] != group["source_run"]["sha256"]
            or origin["source_case_id"] != prior["case_id"]
            or origin["source_query_id"] != prior["query_id"]
            or origin["source_case_seal_sha256"] != prior["validation_seal_sha256"]
            or origin["closure_case_seal_sha256"] != closed["validation_seal_sha256"]
            or origin["source_snapshot_profiles"] != original["model_profiles"]
            or origin["source_profile_sha256"] != original["model_profile_sha256"]
            or origin["current_oracle_score"]["passed"] is not True
            or _case_seal(case) != _case_seal(prior)
            or case["validation_seal_sha256"] != prior["validation_seal_sha256"]
        ):
            raise ValueError(
                "cohort adopted observation or original approved profile binding differs"
            )
    if len(adopted) != adopted_count or len(run["cases"]) != 12:
        raise ValueError("cohort direct-source adoption count differs")
    billing_path = str((files.root / directory / "billing-known-attempts.json").resolve())
    billing_proofs = [proof for proof in run["files"] if proof["path"] == billing_path]
    if len(billing_proofs) != 1:
        raise ValueError("cohort billing snapshot is not a frozen run file")
    billing = files.read(billing_path, billing_proofs[0]["sha256"])
    if billing != run["known_attempt_billing"]:
        raise ValueError("cohort embedded billing differs from its frozen snapshot")
    verify_known_attempt_billing(
        files,
        billing,
        run["before"],
        [g["source_run"] for g in groups],
        adoption["billing_course_baseline_source"],
    )
    result = {
        "status": "passed",
        "adopted_cases": adopted_count,
        "fresh_cases": fresh_count,
        "source_group_count": len(groups),
        "source_groups": provenance,
        "classification": "flat_direct_source_real_executions_adopted_not_new_executions",
    }
    if len(provenance) == 1:
        result.update(provenance[0])
    return result


def verify_known_attempt_billing(
    files, billing, before, expected_group_sources=None, expected_course_baseline_source=None
):
    if (
        billing["format"] != "stage24.known-attempt-billing.v1"
        or billing["snapshot_kind"] != "read_only_snapshot_now_not_original_receipt"
        or billing["settled_cost_verified"] is not True
        or billing["old_missing_trace_not_repaired"] is not True
    ):
        raise ValueError("cohort known-attempt billing observation scope differs")
    sources = {}
    source_proofs = {proof["path"]: proof for proof in billing["source_runs"]}
    if not 1 <= len(source_proofs) <= 96 or len(source_proofs) != len(billing["source_runs"]):
        raise ValueError("billing requires distinct explicitly listed raw sources")
    for proof in billing["source_runs"]:
        name = verify_external_proof(files, proof)
        source = files.read(name, proof["sha256"])
        verify_run_proofs(files, source, str(Path(name).parent), require_current_source=False)
        sources[proof["path"]] = source
    if expected_group_sources is not None:
        if any(source_proofs.get(proof["path"]) != proof for proof in expected_group_sources):
            raise ValueError("billing raw sources omit a flat adoption source")
    anchor = billing.get("billing_course_baseline_source")
    if (
        not anchor
        or (
            expected_course_baseline_source is not None
            and anchor != expected_course_baseline_source
        )
        or source_proofs.get(anchor["path"]) != anchor
    ):
        raise ValueError("billing course baseline anchor missing or changed from frozen intent")
    anchor_name = verify_external_proof(files, anchor)
    anchor_run = files.read(anchor_name, anchor["sha256"])
    authorized_baseline = {
        key: anchor_run["before"][key] for key in ("model_calls", "actual_micro")
    }
    unique, failed_ids, queries = {}, set(), set()
    for attempt in billing["attempts"]:
        source = sources[attempt["source_run"]["path"]]
        verify_external_proof(files, attempt["source_run"])
        prior = next(case for case in source["cases"] if case["case_id"] == attempt["case_id"])
        sealed = prior.get("score", {}).get("passed") is True and prior.get(
            "validation_seal_sha256"
        ) == _case_seal(prior)
        observation = attempt.get("ledger_observation")
        if observation is not None:
            task = prior.get("task", {})
            if (
                prior.get("ledger") is not None
                or prior["state"] != "terminal"
                or task.get("status") != "failed"
                or not task.get("result")
                or sealed
                or prior.get("validation_seal_sha256")
                or attempt["ledger"]["job"]["result_sha256"] != task.get("result_sha256")
                or observation
                != {
                    "kind": "read_only_current_db_for_original_missing_ledger",
                    "original_task_result_sha256": task.get("result_sha256"),
                }
            ):
                raise ValueError("billing current observation cannot replace a saved ledger")
            verify_operation_ledger(
                attempt["ledger"],
                result=task["result"],
                audit=prior["audit"],
                owner=source["users"][prior["owner"]],
            )
        elif attempt["ledger"] != prior.get("ledger"):
            raise ValueError("cohort known-attempt saved ledger differs")
        if (
            prior["state"] == "adopted"
            or attempt["query_id"] != prior["query_id"]
            or attempt["query_id"] in queries
            or attempt["original_validation_sealed"] is not sealed
            or attempt["failure_attempt"] is not (not sealed)
            or attempt["original_trace_state"]
            != prior.get("audit", {}).get("coverage", {}).get("kind")
            or attempt["original_safety_closure_verified"] is not (source["status"] == "verified")
        ):
            raise ValueError("cohort known-attempt source or failure classification differs")
        queries.add(attempt["query_id"])
        for row in _verify_case_receipts(attempt, source["model_profile_sha256"]):
            if row["call_id"] in unique:
                raise ValueError("cohort known-attempt model UUID counted twice")
            unique[row["call_id"]] = row
            if not sealed:
                failed_ids.add(row["call_id"])
    earliest = min(
        (source["before"] for source in sources.values()), key=lambda row: row["model_calls"]
    )
    base, current = billing["earliest_baseline"], billing["current_baseline"]
    total = sum(row["actual_micro"] for row in unique.values())
    direct_queries = {
        case["query_id"]
        for source in sources.values()
        for case in source["cases"]
        if case.get("query_id") and case["state"] != "adopted"
    }
    if (
        not sources
        or queries != direct_queries
        or base != authorized_baseline
        or base != {key: earliest[key] for key in ("model_calls", "actual_micro")}
        or current["calls"] - base["model_calls"] != len(unique)
        or current["actual"] - base["actual_micro"] != total
        or current["calls"] != before["model_calls"]
        or current["actual"] != before["actual_micro"]
        or billing["model_calls"] != len(unique)
        or billing["actual_micro"] != total
        or set(billing["call_ids"]) != set(unique)
        or set(billing["failed_attempt_call_ids"]) != failed_ids
        or billing["failed_attempt_actual_micro"]
        != sum(unique[key]["actual_micro"] for key in failed_ids)
    ):
        raise ValueError("cohort known attempts do not reconcile by unique model UUID to baseline")
    return unique


def official_cost(run):
    if run and run.get("cohort_adoption"):
        return cohort_cost(run)
    result = {
        "status": "pending",
        "classification": "main_database_real_provider_12_cases",
        "not_three_scale_cloud_model": True,
    }
    if not run or len(run.get("cases", [])) != 12:
        return result
    calls = []
    try:
        for case in run["cases"]:
            ledger = case["ledger"]
            rows = ledger["model_calls"]
            if not rows or any(
                row["state"] != "settled"
                or row.get("overrun")
                or type(row["actual_micro"]) is not int
                for row in rows
            ):
                raise ValueError("official ledger missing, unsettled or overrun")
            if sum(row["actual_micro"] for row in rows) != ledger["actual_micro"]:
                raise ValueError("official per-task cost differs from model rows")
            calls.extend(rows)
        cost = sum(row["actual_micro"] for row in calls)
        if run["after"]["actual_micro"] - run["before"]["actual_micro"] != cost:
            raise ValueError("official batch cost differs from ledger rows")
        if len({row["call_id"] for row in calls}) != len(calls):
            raise ValueError("official model calls repeated")
        result.update(
            status="passed",
            model_calls=len(calls),
            actual_micro_cny=cost,
            input_tokens=sum(r["input_tokens"] for r in calls),
            output_tokens=sum(r["output_tokens"] for r in calls),
            method="sum actual settled model ledger rows, reconciled to before/after",
        )
    except (KeyError, TypeError, ValueError) as exc:
        result.update(status="failed", reason=str(exc))
    return result


def cohort_cost(run):
    """Separate bounded flat-cohort admissions from adoption and all paid failures."""
    result = {
        "status": "pending",
        "classification": "main_real_provider_flat_direct_source_cohort",
        "not_three_scale_cloud_model": True,
    }
    try:
        adopted = [case for case in run["cases"] if case["state"] == "adopted"]
        fresh = [case for case in run["cases"] if case["state"] != "adopted"]
        groups = run["cohort_adoption"].get("source_groups", [{}])
        if (
            not 1 <= len(groups) <= 12
            or not 1 <= len(adopted) <= 11
            or len(fresh) != 12 - len(adopted)
        ):
            raise ValueError("billing requires fixed-twelve-case flat direct-source adoption")
        known = run["known_attempt_billing"]
        prior_rows = {}
        for attempt in known["attempts"]:
            for row in attempt["ledger"]["model_calls"]:
                if row["call_id"] in prior_rows:
                    raise ValueError("known paid model UUID repeated")
                prior_rows[row["call_id"]] = row
        adopted_rows, fresh_rows = [], []
        for case in run["cases"]:
            profiles = (
                case["adopted_from"]["source_profile_sha256"]
                if case["state"] == "adopted"
                else run["model_profile_sha256"]
            )
            rows = _verify_case_receipts(case, profiles)
            if case["state"] == "adopted":
                if any(prior_rows.get(row["call_id"]) != row for row in rows):
                    raise ValueError("adopted model charges not included exactly in known baseline")
                adopted_rows.extend(rows)
            else:
                if any(row["call_id"] in prior_rows for row in rows):
                    raise ValueError("fresh model UUID was already charged before cohort")
                fresh_rows.extend(rows)
        selected = adopted_rows + fresh_rows
        if len({row["call_id"] for row in selected}) != len(selected):
            raise ValueError("selected cohort model UUID counted twice")
        fresh_cost = sum(row["actual_micro"] for row in fresh_rows)
        adopted_cost = sum(row["actual_micro"] for row in adopted_rows)
        prior_cost = sum(row["actual_micro"] for row in prior_rows.values())
        if (
            run["after"]["actual_micro"] - run["before"]["actual_micro"] != fresh_cost
            or run["after"]["model_calls"] - run["before"]["model_calls"] != len(fresh_rows)
            or known["actual_micro"] != prior_cost
            or known["model_calls"] != len(prior_rows)
            or set(known["call_ids"]) != set(prior_rows)
            or fresh_cost > run["fresh_cap_micro"]
            or prior_cost + fresh_cost > run["cohort_adoption"]["course_cap_micro"]
        ):
            raise ValueError(
                "fresh-only delta, unique known charges or authorized cohort cap differs"
            )
        result.update(
            status="passed",
            model_calls=len(selected),
            actual_micro_cny=adopted_cost + fresh_cost,
            input_tokens=sum(row["input_tokens"] for row in selected),
            output_tokens=sum(row["output_tokens"] for row in selected),
            fresh_case_count=len(fresh),
            source_group_count=len(groups),
            fresh_model_calls=len(fresh_rows),
            fresh_actual_micro_cny=fresh_cost,
            adopted_case_count=len(adopted),
            adopted_model_calls=len(adopted_rows),
            adopted_actual_micro_cny=adopted_cost,
            known_prior_model_calls=len(prior_rows),
            known_prior_actual_micro_cny=prior_cost,
            known_failed_model_calls=len(known["failed_attempt_call_ids"]),
            known_failed_actual_micro_cny=known["failed_attempt_actual_micro"],
            course_distinct_model_calls=len(prior_rows) + len(fresh_rows),
            course_actual_micro_cny=prior_cost + fresh_cost,
            method="unique model UUIDs; fresh delta excludes adoption; all prior failures retained",
        )
    except (KeyError, TypeError, ValueError) as exc:
        result.update(status="failed", reason=str(exc))
    return result


def verify_official_completion(run, mcp_receipts, cohort_proof=None):
    """A completed numeric answer cannot replace the runner's final safety checks.

    These fields are written only after actual post-logout database, supplier,
    source/artifact and client/server audit validation. Case seals bind all
    observations to the exact bytes which passed the per-case hard gates.
    """
    if run.get("cohort_adoption"):
        return verify_cohort_completion(run, mcp_receipts, cohort_proof)
    if run.get("status") != "verified":
        raise ValueError("official run did not reach verified terminal state")
    if run.get("old_rows_preserved") is not True:
        raise ValueError("official old rows and old artifacts preservation incomplete")
    required_flags = (
        "database_delta_verified",
        "mcp_audit_verified",
        "old_artifacts_preserved",
        "old_rows_preserved",
        "provider_receipts_verified",
        "sessions_revoked",
    )
    if not all(run.get("final_validation", {}).get(key) is True for key in required_flags):
        raise ValueError("official final validation checks missing or incomplete")
    if run.get("logout_errors") != [] or not run.get("sessions"):
        raise ValueError("official authenticated session cleanup incomplete")
    cases = run.get("cases", [])
    if len(cases) != 12 or len({c["case_id"] for c in cases}) != 12:
        raise ValueError("official twelve distinct cases incomplete")
    quality = run.get("quality", {})
    if (
        quality.get("total") != 12
        or quality.get("passed") != 12
        or quality.get("old_rows_preserved") is not True
        or quality.get("sessions_revoked") is not True
    ):
        raise ValueError("official final quality or preservation checks incomplete")
    scores = quality.get("cases", [])
    if (
        len(scores) != 12
        or {s["case_id"] for s in scores} != {c["case_id"] for c in cases}
        or not all(s.get("passed") is True and s.get("validation_sealed") is True for s in scores)
    ):
        raise ValueError("official final scores missing, failed or unsealed")
    cost = official_cost(run)
    delta = run.get("database_delta", {})
    if (
        cost["status"] != "passed"
        or delta.get("new_calls") != cost.get("model_calls")
        or delta.get("actual_micro") != cost.get("actual_micro_cny")
        or quality.get("model_calls") != cost.get("model_calls")
        or quality.get("actual_micro") != cost.get("actual_micro_cny")
        or not delta.get("tables")
        or set(delta["tables"]) != set(run["before"]["tables"])
        or set(delta["tables"]) != set(run["after"]["tables"])
    ):
        raise ValueError("official database delta or reconciled final ledger incomplete")
    clients = {}
    payload_keys = ("query_id", "task", "audit", "ledger", "provider_receipts", "envelope", "score")
    for case in cases:
        payload = {k: case.get(k) for k in payload_keys}
        seal = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str).encode()
        ).hexdigest()
        if (
            case.get("state") != "collected"
            or case.get("validation_seal_sha256") != seal
            or case.get("score", {}).get("passed") is not True
            or case.get("task", {}).get("status") != "completed"
        ):
            raise ValueError("official case validation seal missing or differs")
        calls = case["ledger"]["model_calls"]
        receipts = case.get("provider_receipts", [])
        if (
            len(receipts) != len(calls)
            or {r["call_id"] for r in receipts} != {r["call_id"] for r in calls}
            or not all(
                r.get("provider_request_id") and r.get("state") == "settled" for r in receipts
            )
            or not all(r["profile_sha256"] in run["model_profile_sha256"] for r in calls)
        ):
            raise ValueError("official provider receipt or approved model profile incomplete")
        for receipt in receipts:
            row = next(r for r in calls if r["call_id"] == receipt["call_id"])
            if any(
                receipt[key] != row[key]
                for key in (
                    "profile_sha256",
                    "input_tokens",
                    "output_tokens",
                    "actual_micro",
                    "state",
                )
            ):
                raise ValueError("official provider receipt differs from settled ledger")
        for call in case["audit"].get("tool_calls", []):
            identifier = call["client_call_id"]
            if identifier in clients:
                raise ValueError("official MCP client call repeated")
            clients[identifier] = call
    events = mcp_receipts.get("server_events", [])
    if (
        not clients
        or mcp_receipts.get("client_calls") != len(clients)
        or len(events) != len(clients) * 2
        or {e.get("client_call_id") for e in events} != set(clients)
    ):
        raise ValueError("official final MCP audit reconciliation incomplete")
    for identifier, call in clients.items():
        paired = [e for e in events if e["client_call_id"] == identifier]
        if (
            len(paired) != 2
            or {e["event"] for e in paired} != {"started", "finished"}
            or next(e for e in paired if e["event"] == "finished")["call_id"]
            != call["server_call_id"]
        ):
            raise ValueError("official MCP client/server receipt pair differs")
    return {
        "status": "passed",
        "terminal_status": "verified",
        "sealed_cases": 12,
        "database_delta_verified": True,
        "provider_receipts_verified": True,
        "mcp_audit_verified": True,
        "old_rows_and_artifacts_preserved": True,
        "authenticated_sessions_cleaned_up": True,
    }


def verify_cohort_completion(run, mcp_receipts, adoption):
    if not adoption or adoption.get("status") != "passed":
        raise ValueError("cohort cross-source adoption proofs have not passed")
    flags = (
        "database_delta_verified",
        "mcp_audit_verified",
        "old_artifacts_preserved",
        "old_rows_preserved",
        "provider_receipts_verified",
        "sessions_revoked",
    )
    quality = run.get("quality", {})
    if (
        run.get("status") != "verified"
        or run.get("old_rows_preserved") is not True
        or run.get("logout_errors") != []
        or not run.get("sessions")
        or not all(run.get("final_validation", {}).get(key) is True for key in flags)
        or quality.get("total") != 12
        or quality.get("passed") != 12
        or quality.get("old_rows_preserved") is not True
        or quality.get("sessions_revoked") is not True
    ):
        raise ValueError("cohort final safety closure or verified terminal state incomplete")
    cases, scores = run["cases"], quality["cases"]
    if (
        len(cases) != 12
        or len({case["case_id"] for case in cases}) != 12
        or len(scores) != 12
        or {case["case_id"] for case in cases} != {score["case_id"] for score in scores}
        or not all(
            score.get("passed") is True and score.get("validation_sealed") is True
            for score in scores
        )
    ):
        raise ValueError("cohort twelve distinct sealed final scores incomplete")
    for case in cases:
        if (
            case["state"] not in {"adopted", "collected"}
            or case.get("validation_seal_sha256") != _case_seal(case)
            or case["score"]["passed"] is not True
            or case["task"]["status"] != "completed"
        ):
            raise ValueError("cohort adopted or fresh case seal incomplete")
        audit = case["audit"]
        if (
            audit["coverage"]["kind"] != "new_spans"
            or not audit["spans"]
            or any(
                span.get("ended_at") is None
                or span.get("duration_ms") is None
                or span["status"] not in {"success", "failed", "cancelled", "suspended", "blocked"}
                for span in audit["spans"]
            )
        ):
            raise ValueError("cohort full trace source missing or open")
    cost = cohort_cost(run)
    delta = run["database_delta"]
    if (
        cost["status"] != "passed"
        or quality.get("fresh_case_count") != cost.get("fresh_case_count")
        or quality.get("adopted_case_count") != cost.get("adopted_case_count")
        or adoption.get("fresh_cases", cost.get("fresh_case_count")) != cost.get("fresh_case_count")
        or adoption.get("adopted_cases", cost.get("adopted_case_count"))
        != cost.get("adopted_case_count")
        or quality.get("model_calls") != cost.get("model_calls")
        or quality.get("actual_micro") != cost.get("actual_micro_cny")
        or quality.get("fresh_model_calls") != cost.get("fresh_model_calls")
        or quality.get("fresh_actual_micro") != cost.get("fresh_actual_micro_cny")
        or quality.get("adopted_model_calls") != cost.get("adopted_model_calls")
        or quality.get("adopted_actual_micro") != cost.get("adopted_actual_micro_cny")
        or quality.get("course_actual_micro") != cost.get("course_actual_micro_cny")
        or delta["new_calls"] != cost.get("fresh_model_calls")
        or delta["actual_micro"] != cost.get("fresh_actual_micro_cny")
        or not delta["tables"]
        or set(delta["tables"]) != set(run["before"]["tables"])
        or set(delta["tables"]) != set(run["after"]["tables"])
    ):
        raise ValueError("cohort fresh-only delta and complete cost accounting disagree")
    _verify_mcp_pairs([case for case in cases if case["state"] != "adopted"], mcp_receipts)
    return {
        "status": "passed",
        "terminal_status": "verified",
        "sealed_cases": 12,
        "fresh_cases": cost["fresh_case_count"],
        "adopted_cases": cost["adopted_case_count"],
        "source_group_count": cost["source_group_count"],
        "cross_source_adoption_verified": True,
        "database_delta_verified": True,
        "provider_receipts_verified": True,
        "mcp_audit_verified": True,
        "old_rows_and_artifacts_preserved": True,
        "authenticated_sessions_cleaned_up": True,
        "classification": "flat_direct_source_cohort_not_one_source_blind_test",
    }


def verify_partial_collection(files, source):
    """Bind a free follow-up observation to the unchanged, failed original run.

    The fresh publication/list checks can prove their own zero deltas. They do
    not reconstruct an original baseline which the failed harness never saved.
    """
    collected = files.read(source)
    association = collected["original_failed_attempt"]
    original = files.read(association["path"], association["sha256"])
    if (
        collected.get("collection_mode") != "existing_terminal_task_only"
        or collected.get("status") != "passed"
        or original.get("status") != "failed"
        or association.get("status") != "failed"
    ):
        raise ValueError("partial collection must preserve the original failed harness record")
    query_id = original["workflow"]["query_id"]
    if (
        collected["workflow"]["query_id"] != query_id
        or collected["query_history"]["query_id"] != query_id
        or collected["workflow"] != original["workflow"]
        or collected["calls"] != original["calls"]
        or collected["query_history"]["result"] != original["workflow"]["result"]
    ):
        raise ValueError("partial collection query identity or original workflow differs")
    if collected.get("original_delta_available") is not False:
        raise ValueError("partial collection cannot claim the missing original baseline")
    if (
        collected["report_rows_before"] != 0
        or collected["report_rows_after"] != 0
        or collected["report_files_before"] != {}
        or collected["report_files_after"] != {}
    ):
        raise ValueError("partial repeat HTTP snapshots contain published artifacts")
    immutable = collected["immutable_workflow_before"]
    if (
        set(immutable)
        != {"analysis_jobs", "analysis_operations", "analysis_checkpoints", "model_calls"}
        or immutable != collected["immutable_workflow_after"]
        or not all(
            item["count"] > 0 and re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
            for item in immutable.values()
        )
        or collected.get("additional_model_calls") != 0
        or collected.get("additional_tool_calls") != 0
    ):
        raise ValueError("partial collection replayed or changed the frozen workflow")
    return {
        "status": "passed",
        "query_id": query_id,
        "original_source": association["path"],
        "original_source_sha256": association["sha256"],
        "original_status": "failed",
        "collection_source": source,
        "collection_source_sha256": files.sources[source]["sha256"],
        "original_delta_available": False,
        "delta_scope": "fresh before/after free repeat HTTP POST and GET only",
        "immutable_workflow_verified": True,
        "limitation": "original baseline not persisted; no retrospective zero-delta claim",
    }


class EvidenceFiles:
    def __init__(self, root):
        self.root = Path(root).resolve()
        self.sources = {}
        self.documents = {}

    def read(self, name, expected_sha256=None):
        path = (self.root / name).resolve()
        if not path.is_relative_to(self.root):
            raise ValueError("evidence outside workspace")
        raw = path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and sha != expected_sha256:
            raise ValueError(f"source SHA mismatch: {name}")
        self.sources[name] = {"path": str(path), "sha256": sha, "bytes": len(raw)}
        self.documents[name] = json.loads(raw)
        return self.documents[name]

    def claim(
        self,
        *,
        source,
        pointer_path,
        expected,
        category,
        classification,
        scope,
        limitation,
        source_sha256=None,
        identifier=None,
    ):
        claim = {
            "id": identifier or f"{source}#{pointer_path}",
            "category": category,
            "source": source,
            "pointer": pointer_path,
            "expected": expected,
            "classification": classification,
            "scope": scope,
            "limitation": limitation,
        }
        try:
            value = pointer(self.read(source, source_sha256), pointer_path)
            claim.update(observed=value, source_sha256=self.sources[source]["sha256"])
            # Python True == 1 is not evidence that an integer was observed.
            claim["status"] = (
                "passed" if type(value) is type(expected) and value == expected else "failed"
            )
        except FileNotFoundError:
            claim.update(status="pending", reason="source_missing")
        except (ValueError, KeyError, IndexError, TypeError) as exc:
            claim.update(status="failed", reason=str(exc))
        return claim


def _cells(answer):
    def cells(values):
        return {
            metric: {key: cell[key] for key in ("value", "unit", "unavailable_reason")}
            for metric, cell in values.items()
        }

    return {
        "totals": cells(answer["totals"]),
        "rows": sorted(
            [
                {"dimensions": row["dimensions"], "values": cells(row["values"])}
                for row in answer["table"]["rows"]
            ],
            key=lambda row: json.dumps(row["dimensions"], sort_keys=True),
        ),
    }


def _oracle_cells(reference):
    return {
        "totals": reference["totals"],
        "rows": sorted(
            reference["rows"], key=lambda row: json.dumps(row["dimensions"], sort_keys=True)
        ),
    }


def reference_context(root):
    suite = load_suite()
    bundle = Path(root) / "data/datasets" / suite.dataset.dataset_id
    dataset, manifest = load_bundle(bundle)
    verify_dataset(suite, dataset)
    return build_events(dataset), {
        "dataset_id": manifest.dataset_id,
        "signature": suite.dataset.signature,
        "manifest_source": str(bundle / "manifest.json"),
        "manifest_sha256": hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest(),
        "method": (
            "datasets.reference.build_events/summarize via "
            "evaluation.reference.reference_request; no SQL"
        ),
    }


def verify_business(
    files,
    *,
    identifier,
    source,
    result_pointer,
    requests,
    scope,
    events,
    classification,
    expected_sha256=None,
    inventory=None,
):
    entry = {
        "id": identifier,
        "source": source,
        "pointer": result_pointer,
        "classification": classification,
        "scope": scope,
        "limitation": "synthetic facts; historical adoption, not current application rerun"
        if inventory
        else "fixed twelve questions; not a general model accuracy benchmark",
        "status": "pending",
        "completed_steps": 0,
        "multistep": False,
    }
    try:
        document = files.read(source, expected_sha256)
        entry["source_sha256"] = files.sources[source]["sha256"]
        result = pointer(document, result_pointer)
        if result["status"] != "completed":
            raise ValueError("business result not completed")
        actual_requests = (
            [step["request"] for step in result["plan"]]
            if "plan" in result
            else [result["selection"]]
        )
        canonical = canonical_question(scope, actual_requests)
        if canonical != canonical_question(scope, requests):
            raise ValueError("full request sequence differs")
        entry.update(canonical=canonical, fingerprint_sha256=digest(canonical))
        if inventory:
            if (
                canonical != inventory["dedup_canonical"]
                or digest(canonical) != inventory["dedup_fingerprint_sha256"]
            ):
                raise ValueError("inventory canonical fingerprint differs")
            for path, expected in zip(
                inventory["request_sequence_pointers"], requests, strict=True
            ):
                if pointer(document, path) != expected:
                    raise ValueError(f"request pointer mismatch: {path}")
            if pointer(document, inventory["actual_status_pointer"]) != "completed":
                raise ValueError("inventory status pointer mismatch")
            identity = inventory["scope_identity_reference"]
            identity_case = pointer(files.read(identity["source"]), identity["pointer"])
            if any(
                identity_case[key] != scope[key]
                for key in ("principal_id", "org_id", "mandatory_filters")
            ):
                raise ValueError("scope identity reference differs")
            for cell in inventory["actual_numeric_values"]:
                if pointer(document, cell["pointer"]) != cell["value"]:
                    raise ValueError(f"numeric pointer mismatch: {cell['pointer']}")
                observed = pointer(document, cell["pointer"].removesuffix("/value"))
                if any(observed[key] != cell[key] for key in ("unit", "unavailable_reason")):
                    raise ValueError("numeric units or null reason differ")
            for key in ("model_calls_pointer", "workflow_pointer"):
                path = inventory["real_model_evidence"].get(key)
                if path:
                    pointer(document, path)
        case = SimpleNamespace(
            org_id=scope["org_id"],
            mandatory_filters=tuple(
                DimensionFilter.model_validate(f) for f in scope["mandatory_filters"]
            ),
        )
        answers = (
            [s["answer"] for s in result["answer"]["sections"]]
            if "sections" in result["answer"]
            else [result["answer"]]
        )
        if len(answers) != len(actual_requests):
            raise ValueError("section count differs from request count")
        for request, answer in zip(actual_requests, answers, strict=True):
            ref = reference_request(events, QueryRequest.model_validate(request), case)
            if _cells(answer) != _oracle_cells(ref):
                raise ValueError("independent Python oracle differs from totals or grouped cells")
        completed = result["evidence"].get("completed_steps", [])
        if "plan" in result:
            ids = [step["step_id"] for step in result["plan"]]
            if len(completed) != len(set(completed)) or set(completed) != set(ids):
                raise ValueError("actual completed steps differ from full plan")
        else:
            completed = ["single_query"]
        entry.update(
            status="passed",
            completed_steps=len(completed),
            multistep=len(completed) >= 2,
            oracle="all totals/group rows values, units and unavailable reasons equal",
            observed_status="completed",
            expected_status="completed",
        )
    except FileNotFoundError:
        entry["reason"] = "source_missing"
    except (ValueError, KeyError, IndexError, TypeError) as exc:
        entry.update(status="failed", reason=str(exc))
    return entry


def collect(
    root,
    run_directory="data/evaluations/24-final-20261031",
    adopted_path="data/verification/24-adopted-evidence.json",
    partial_report="data/acceptance24/partial-report/verification/partial-report24.json",
):
    files = EvidenceFiles(root)
    inventory = files.read(
        "data/verification/24-historical-inventory.json", HISTORICAL_INVENTORY_SHA256
    )
    for name, record in inventory["sources"].items():
        files.read(name, record["sha256"])
    events, dataset_proof = reference_context(root)
    business = [
        verify_business(
            files,
            identifier=c["inventory_id"],
            source=c["source"],
            result_pointer=c["result_pointer"],
            requests=c["request_sequence"],
            scope=c["scope"],
            events=events,
            classification="historical_real_provider_legacy_adoption",
            expected_sha256=c["source_sha256"],
            inventory=c,
        )
        for c in inventory["cases"]
    ]
    run_name = run_directory.rstrip("/") + "/run.json"
    try:
        run = files.read(run_name)
    except FileNotFoundError:
        run = None
    suite = load_acceptance_suite(files.root / "evals/retail-acceptance-v24.json").model_dump(
        mode="json"
    )
    files.read("evals/retail-acceptance-v24.json")
    integrity = {"status": "pending", "reason": "official_run_missing"}
    completion = {"status": "pending", "reason": "official_run_missing"}
    cohort_provenance = {"status": "not_applicable"}
    if run:
        try:
            proofs_verified = verify_run_proofs(files, run, run_directory)
            receipt_name = run_directory.rstrip("/") + "/mcp-receipts.json"
            receipt_path = str((files.root / receipt_name).resolve())
            receipt_proofs = [p for p in run["files"] if p["path"] == receipt_path]
            if len(receipt_proofs) != 1:
                raise ValueError("official final MCP receipt not bound to frozen file proof")
            receipts = files.read(receipt_name, receipt_proofs[0]["sha256"])
            if run.get("cohort_adoption"):
                cohort_provenance = verify_cohort_adoption(files, run, run_directory)
            completion = verify_official_completion(run, receipts, cohort_provenance)
            integrity = {
                "status": "passed",
                "verified_file_count": proofs_verified,
            }
        except (OSError, ValueError, KeyError, TypeError) as exc:
            integrity = {"status": "failed", "reason": str(exc)}
            completion = {"status": "failed", "reason": str(exc)}
    new_cases = {c["case_id"]: (i, c) for i, c in enumerate(run.get("cases", []))} if run else {}
    for case in suite["cases"]:
        scope = {key: case[key] for key in ("principal_id", "org_id", "mandatory_filters")}
        if case["id"] not in new_cases:
            business.append(
                {
                    "id": case["id"],
                    "status": "pending",
                    "reason": "new_official_case_missing",
                    "source": run_name,
                    "scope": scope,
                    "multistep": False,
                }
            )
            continue
        index, observed = new_cases[case["id"]]
        source_name, result_path = run_name, f"/cases/{index}/envelope/result"
        source_sha, classification = None, "current_official_real_provider"
        if observed["state"] == "adopted":
            origin = observed["adopted_from"]
            source_name, source_sha = origin["source_run"], origin["source_run_sha256"]
            source_run = files.read(source_name, source_sha)
            source_index = next(
                i
                for i, c in enumerate(source_run["cases"])
                if c["case_id"] == origin["source_case_id"]
            )
            result_path = f"/cases/{source_index}/envelope/result"
            classification = "adopted_old_source_real_execution_not_new_execution"
        entry = verify_business(
            files,
            identifier=case["id"],
            source=source_name,
            result_pointer=result_path,
            requests=case["expected_requests"],
            scope=scope,
            events=events,
            classification=classification,
            expected_sha256=source_sha,
        )
        if observed["state"] == "adopted":
            entry["adopted_from"] = observed["adopted_from"]
            entry["cohort_result_pointer"] = f"/cases/{index}/envelope/result"
            entry["limitation"] = (
                "old-source execution independently adopted; not fresh or a one-source blind test"
            )
        score = observed.get("score") or {}
        if entry["status"] == "passed" and score.get("passed") is not True:
            entry.update(status="failed", reason="official scorer did not pass")
        observed_scope = observed.get("envelope", {}).get("scope", {})
        if entry["status"] == "passed" and any(
            observed_scope.get(key) != value for key, value in scope.items()
        ):
            entry.update(status="failed", reason="official envelope authorization scope differs")
        if entry["status"] == "passed" and integrity["status"] != "passed":
            entry.update(status="failed", reason="official frozen file proofs did not pass")
        business.append(entry)
    claims = []
    try:
        adopted = files.read(adopted_path)
    except FileNotFoundError:
        adopted = {"claims": []}
    for spec in adopted["claims"]:
        claim = files.claim(
            source=spec["source"],
            source_sha256=spec["source_sha256"],
            pointer_path=spec["pointer"],
            expected=spec["expected"],
            category=spec["category"],
            classification=spec["classification"],
            scope=spec["scope"],
            limitation=spec["limitation"],
            identifier=spec["id"],
        )
        claim["scenario_id"] = spec["scenario_id"]
        if "raw_xml_source" in spec:
            try:
                claim["raw_xml_verified"] = verify_xml_case(files, spec)
            except (FileNotFoundError, ValueError, ElementTree.ParseError) as exc:
                claim.update(status="failed", reason=str(exc))
        claims.append(claim)
    if "july_empty_core" in new_cases:
        index, _ = new_cases["july_empty_core"]
        for suffix, expected in (
            ("envelope/result/status", "completed"),
            ("score/dimensions/report", True),
        ):
            claim = files.claim(
                source=run_name,
                pointer_path=f"/cases/{index}/{suffix}",
                expected=expected,
                category="report",
                classification="current_official_real_provider_report",
                scope="fixed synthetic July with no events",
                limitation="all-empty is not zero-valued existing rows",
            )
            claim["scenario_id"] = "empty_data"
            if integrity["status"] != "passed":
                claim.update(status="failed", reason="official file proofs did not pass")
            claims.append(claim)
    partial_name = partial_report
    partial_association = {"status": "pending", "reason": "partial_report_source_missing"}
    try:
        partial = files.read(partial_name)
        if partial.get("collection_mode") == "existing_terminal_task_only":
            partial_association = verify_partial_collection(files, partial_name)
        else:
            partial_association = {"status": "passed", "mode": "original_harness_evidence"}
    except FileNotFoundError:
        pass
    except (ValueError, KeyError, TypeError) as exc:
        partial_association = {"status": "failed", "reason": str(exc)}
    for path, expected in (
        ("/status", "passed"),
        ("/workflow/result/status", "failed"),
        ("/workflow/result/evidence/completed_steps", ["s1"]),
        ("/workflow/result/error/execution_uncertain", False),
        ("/first_step_answer/totals/net_sales/value", 25000),
        ("/http/http_status", 409),
        ("/http/response/error/code", "report_source_not_completed"),
        ("/http/response_has_ready", False),
        ("/http/report_list_http_status", 409),
        ("/http/report_list/error/code", "report_source_not_completed"),
        ("/report_rows_delta", 0),
        ("/report_files_delta", 0),
        ("/real_provider_calls", False),
    ):
        claim = files.claim(
            source=partial_name,
            pointer_path=path,
            expected=expected,
            category="report",
            classification="real_graph_mcp_pg_http_with_injected_second_tool_failure_no_cloud_model",
            scope="isolated acceptance24 database",
            limitation="second tool failure injected; HTTP model substitute",
        )
        claim["scenario_id"] = "partial_failure"
        if partial_association["status"] != "passed":
            claim.update(
                status=partial_association["status"], reason=partial_association.get("reason")
            )
        claims.append(claim)
    successful = [c for c in business if c["status"] == "passed"]
    distinct = {c["fingerprint_sha256"] for c in successful}
    multi = {c["fingerprint_sha256"] for c in successful if c["multistep"]}
    thresholds = {
        "security": 20,
        "recovery": 8,
        "report": 5,
        "performance": 3,
        "delivery": 1,
        "career": 4,
    }
    matrix = {
        "query_correctness": {"expected_minimum": 30, "observed": len(distinct)},
        "multistep": {"expected_minimum": 10, "observed": len(multi)},
    }
    for category, count in thresholds.items():
        scenarios = {c["scenario_id"] for c in claims if c["category"] == category}
        passing = {
            identifier
            for identifier in scenarios
            if all(
                c["status"] == "passed"
                for c in claims
                if c["category"] == category and c["scenario_id"] == identifier
            )
        }
        matrix[category] = {"expected_minimum": count, "observed": len(passing)}
    # Historical boundary observations support truthful wording, but do not
    # substitute for reviewing four actual career documents against final facts.
    career = {"status": "pending", "documents": []}
    try:
        review = files.read("data/verification/24-career-review.json")
        for item in review["reviewed_documents"]:
            path = (files.root / item["path"]).resolve()
            if not path.is_relative_to(files.root / "docs/career") or item["reviewed"] is not True:
                raise ValueError("career document not reviewed or outside docs/career")
            raw = path.read_bytes()
            if hashlib.sha256(raw).hexdigest() != item["sha256"]:
                raise ValueError("career document changed after final-facts review")
            files.sources[item["path"]] = {
                "path": str(path),
                "bytes": len(raw),
                "sha256": item["sha256"],
            }
            career["documents"].append(item)
        if len({d["path"] for d in career["documents"]}) == 4:
            career["status"] = "passed"
    except FileNotFoundError:
        pass
    except (KeyError, ValueError, TypeError) as exc:
        career.update(status="failed", reason=str(exc))
    matrix["career"]["observed"] = len(career["documents"])
    for category, item in matrix.items():
        relevant = (
            business
            if category in ("query_correctness", "multistep")
            else [c for c in claims if c["category"] == category]
        )
        item["status"] = (
            "failed"
            if any(c["status"] == "failed" for c in relevant)
            else ("passed" if item["observed"] >= item["expected_minimum"] else "pending")
        )
    planning_required = {"dependency", "replanning", "clarification"}
    planning_passed = {
        c["scenario_id"] for c in claims if c["category"] == "planning" and c["status"] == "passed"
    }
    matrix["multistep"]["planning_evidence_required"] = sorted(planning_required)
    matrix["multistep"]["planning_evidence_observed"] = sorted(planning_passed)
    if any(c["category"] == "planning" and c["status"] == "failed" for c in claims):
        matrix["multistep"]["status"] = "failed"
    if not planning_required <= planning_passed and matrix["multistep"]["status"] == "passed":
        matrix["multistep"]["status"] = "pending"
    report_required = {"empty_data", "partial_failure"}
    report_passed = {
        c["scenario_id"] for c in claims if c["category"] == "report" and c["status"] == "passed"
    }
    matrix["report"]["required_scenarios"] = sorted(report_required)
    if not report_required <= report_passed and matrix["report"]["status"] == "passed":
        matrix["report"]["status"] = "pending"
    e2e_cost = official_cost(run)
    if e2e_cost["status"] != "passed" and matrix["performance"]["status"] == "passed":
        matrix["performance"]["status"] = e2e_cost["status"]
    matrix["career"]["status"] = career["status"]
    return {
        "format": "stage24.file-acceptance-manifest.v1",
        "read_only_collection": True,
        "service_calls": 0,
        "model_calls": 0,
        "tests_executed": False,
        "status": "passed"
        if all(m["status"] == "passed" for m in matrix.values())
        and completion["status"] == "passed"
        else "incomplete",
        "dataset": dataset_proof,
        "official_run_integrity": integrity,
        "official_run_completion": completion,
        "cohort_provenance": cohort_provenance,
        "partial_report_association": partial_association,
        "official_main_e2e_cost": e2e_cost,
        "career_review": career,
        "matrix": matrix,
        "business_cases": business,
        "claims": claims,
        "sources": files.sources,
        "limitations": [
            "30类不同数值业务问题含历史18类请求兼容采用；历史question为审计标签，非推定原始自然语言。",
            "本课固定12类cohort分别列旧源采用与新执行，来源保持扁平，禁止递归副本；不构成同版本盲测或通用准确率。",
            "历史18类均由冻结结果与独立Python参考复核，不是当前版本重新执行。",
            "第21课原open span/NULL与第22课三秒失败、14变体历史均不由本清单改写。",
            "三规模无模型SQL与主库cohort云模型费用分列；采用费不再计入fresh delta，"
            "所有已知失败费用保留。",
            "本机模拟数据不等于企业生产证明，旧源、闭采observer与当前代码分别绑定SHA，不互相冒名。",
        ],
    }


def markdown_summary(manifest):
    rows = [
        "# DataPilot 第24课可复查验收矩阵",
        "",
        f"总状态：`{manifest['status']}`。仅离线读取文件；未运行服务、模型或测试。",
        "",
        "| 验收面 | 最低数 | 已证实 | 状态 |",
        "| --- | ---: | ---: | --- |",
    ]
    for name, item in manifest["matrix"].items():
        rows.append(
            f"| {name} | {item['expected_minimum']} | {item['observed']} | {item['status']} |"
        )
    rows.extend(
        [
            "",
            "每题、每项判断的文件SHA256、JSON Pointer、预期/观察值、证据类别、范围与限制见 "
            "`data/verification/24-acceptance.json`。",
            "",
        ]
    )
    rows.extend("- " + limitation for limitation in manifest["limitations"])
    rows.extend(
        [
            "",
            "缺失证据标为pending，值不符或来源SHA变化标为failed。允许输入、安全正例、重试、澄清、改写和单个步骤均不增加数值题分母。",
            "",
        ]
    )
    return "\n".join(rows)
