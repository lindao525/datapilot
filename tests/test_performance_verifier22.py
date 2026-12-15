"""Pure once-only/evidence guards; no database, Redis, model or service process."""

import builtins
import copy
import importlib.util
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("verify_stage22", ROOT / "scripts/verify_stage22.py")
VERIFY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(VERIFY)


@pytest.fixture
def receipts():
    owner = {"principal_id": "local-reference", "org_id": "org_reference", "scope_sha256": "s"}
    calls, events = [], []
    for index in range(2):
        client, server = str(uuid4()), str(uuid4())
        calls.append(
            {
                "client_call_id": client,
                "server_call_id": server,
                "connection_id": str(uuid4()),
                "category": "success",
                "code": "ok",
                "tool": "query_metrics",
                "uncertain": False,
                "data": {
                    "totals": {"net_sales": 123},
                    "scope": {"principal_id": owner["principal_id"], "org_id": owner["org_id"]},
                },
            }
        )
        events.extend(
            [
                owner | {"client_call_id": client, "call_id": server, "event": "started"},
                owner
                | {
                    "client_call_id": client,
                    "call_id": server,
                    "event": "finished",
                    "code": "ok",
                    "cache_outcome": "miss_absent" if index == 0 else "hit",
                    "cache_fill_outcome": "filled",
                    "cached_source_epoch": 4,
                },
            ]
        )
    return calls, events, owner


def test_cache_two_independent_receipts_exact_same_data(receipts):
    calls, events, owner = receipts
    result = VERIFY.verify_cache_receipts(calls, events, owner)
    assert result["outcomes"] == ["miss_absent", "hit"]
    assert result["distinct_client_ids"] == result["distinct_server_ids"] == 2
    assert result["actual_micro_delta"] == result["model_calls_delta"] == 0
    assert result["aggregate_computation_count_inferred"] == 1


def test_official_bootstrap_calls_bound_to_the_two_exact_connections(receipts):
    calls, _, owner = receipts
    raw = {"platform.mcp_call_events": []}
    for call in calls:
        identifier, server = str(uuid4()), str(uuid4())
        common = owner | {
            "connection_id": call["connection_id"],
            "client_call_id": identifier,
            "tool": "get_catalog",
        }
        raw["platform.mcp_call_events"].extend(
            [
                common | {"phase": "started"},
                common
                | {
                    "phase": "finished",
                    "server_call_id": server,
                    "category": "success",
                    "code": "ok",
                    "uncertain": False,
                },
            ]
        )
    found = VERIFY.free_bootstrap_calls(raw, calls, owner)
    assert len(found) == 2 and {x["tool"] for x in found} == {"get_catalog"}
    raw["platform.mcp_call_events"][0]["scope_sha256"] = "foreign"
    with pytest.raises(RuntimeError, match="free_bootstrap_scope_mismatch"):
        VERIFY.free_bootstrap_calls(raw, calls, owner)


@pytest.mark.parametrize(
    "change,code",
    [
        (lambda c, e: c.pop(), "exactly_two_free_calls_required"),
        (lambda c, e: c[1].update(client_call_id=c[0]["client_call_id"]), "free_client_id_reused"),
        (lambda c, e: c[1].update(server_call_id=c[0]["server_call_id"]), "free_server_id_reused"),
        (
            lambda c, e: c[1]["data"].update(totals={"net_sales": 999}),
            "cache_business_result_changed",
        ),
        (lambda c, e: c[0].update(uncertain=True), "free_call_not_successful"),
        (lambda c, e: e.pop(), "free_server_event_pair_missing"),
        (lambda c, e: e[1].update(call_id=str(uuid4())), "free_server_receipt_mismatch"),
        (lambda c, e: e[1].update(scope_sha256="other"), "free_server_scope_mismatch"),
        (lambda c, e: e[1].update(cache_outcome="hit"), "cold_cache_miss_not_proven"),
        (lambda c, e: e[1].update(cache_outcome="miss_unavailable"), "cold_cache_miss_not_proven"),
        (lambda c, e: e[1].update(cache_fill_outcome="fill_unavailable"), "cache_fill_not_proven"),
        (lambda c, e: e[3].update(cache_outcome="miss_absent"), "warm_cache_hit_not_proven"),
        (lambda c, e: e[3].update(cached_source_epoch=5), "cache_source_epoch_changed"),
    ],
)
def test_cache_evidence_rejects_unproven_or_cross_scope_receipts(receipts, change, code):
    calls, events, owner = receipts
    change(calls, events)
    with pytest.raises(RuntimeError, match=code):
        VERIFY.verify_cache_receipts(calls, events, owner)


def test_intent_is_exclusive_and_durable_before_task_post(tmp_path):
    folder = tmp_path / "22-live-test"
    journal = VERIFY.Journal.create(folder)
    original = json.loads((folder / "intent.json").read_text("utf-8"))
    journal.begin()
    persisted = json.loads((folder / "run.json").read_text("utf-8"))
    assert persisted["state"] == "post_intent"
    assert persisted["idempotency_key"] == original["idempotency_key"]
    assert persisted["request_sha256"] == original["request_sha256"]
    with pytest.raises(RuntimeError, match="duplicate_admission_forbidden"):
        journal.begin()
    with pytest.raises(FileExistsError):
        VERIFY.Journal.create(folder)


def test_accepted_admission_can_never_be_posted_again(tmp_path):
    journal = VERIFY.Journal.create(tmp_path / "run")
    journal.begin()
    identifier = str(uuid4())
    journal.accepted(identifier)
    assert VERIFY.Journal.read(journal.folder).value["query_id"] == identifier
    with pytest.raises(RuntimeError, match="duplicate_admission_forbidden"):
        journal.begin()
    with pytest.raises(RuntimeError, match="invalid_admission_state"):
        journal.accepted(str(uuid4()))


def test_changed_idempotency_key_detected_before_collection(tmp_path):
    journal = VERIFY.Journal.create(tmp_path / "run")
    journal.value["idempotency_key"] = str(uuid4())
    journal.save()
    with pytest.raises(RuntimeError, match="original_intent_changed"):
        VERIFY.Journal.read(journal.folder)


def test_changed_original_intent_fails_sha_check(tmp_path):
    journal = VERIFY.Journal.create(tmp_path / "run")
    (journal.folder / "intent.json").write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="intent_sha_changed"):
        VERIFY.Journal.read(journal.folder)


def test_outputs_cannot_escape_or_save_secrets(tmp_path):
    journal = VERIFY.Journal.create(tmp_path / "run")
    with pytest.raises(RuntimeError, match="output_path_escaped"):
        journal.put("../escape.json", {})
    journal.sensitive = ["PRIVATE_TOKEN_123"]
    with pytest.raises(RuntimeError, match="secret_in_evidence"):
        journal.put("bad.json", {"token": "PRIVATE_TOKEN_123"})
    assert not (journal.folder / "bad.json").exists()


def verified_journal(tmp_path, receipts):
    calls, events, owner = receipts
    journal = VERIFY.Journal.create(tmp_path / "22-live-test")
    identifier = str(uuid4())
    journal.value.update(
        {
            "status": "verified",
            "query_id": str(uuid4()),
            "users": {VERIFY.OWNER: owner},
            "free_calls": calls,
            "mcp_events": events,
            "cache_proof": VERIFY.verify_cache_receipts(calls, events, owner),
            "ledger": {
                "model_calls": [{"call_id": identifier, "state": "settled", "actual_micro": 12}],
                "actual_micro": 12,
            },
            "audit": {"model_calls": [{"call_id": identifier}]},
            "database_delta": {"old_rows_preserved": True},
            "reference": {},
            "task": {"query_id": "q"},
            "processes": [
                {"api": {"component": "api", "gracefully_stopped": True, "exit_code": 0}}
            ],
        }
    )
    for name, value in {
        "task.json": journal.value["task"],
        "audit.json": journal.value["audit"],
        "ledger.json": journal.value["ledger"],
        "reference.json": journal.value["reference"],
        "mcp-events.json": journal.value["mcp_events"],
    }.items():
        journal.put(name, value)
    for index, call in enumerate(journal.value["free_calls"]):
        journal.put(f"free-call-{index + 1}.json", call)
    journal.save()
    return journal


def test_resume_reads_disk_without_runtime_imports_or_mutating_run(
    tmp_path, receipts, monkeypatch, capsys
):
    journal = verified_journal(tmp_path, receipts)
    before = VERIFY.proof(journal.folder / "run.json")
    original = builtins.__import__

    def no_runtime(name, *args, **kwargs):
        assert not name.startswith(
            ("datapilot", "httpx", "sqlalchemy", "redis", "verify_stage20", "verify_stage21")
        ), name
        return original(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_runtime)
    VERIFY.main(["--resume", "--run", str(journal.folder)])
    assert json.loads(capsys.readouterr().out)["status"] == "disk_only_verified"
    assert VERIFY.proof(journal.folder / "run.json") == before


def test_disk_replay_detects_evidence_tampering(tmp_path, receipts):
    journal = verified_journal(tmp_path, receipts)
    (journal.folder / "task.json").write_text("{}", "utf-8")
    with pytest.raises(RuntimeError, match="saved_evidence_sha_changed"):
        VERIFY.disk_verify(journal)


@pytest.mark.parametrize(
    "change,code",
    [
        (lambda v: v.update(status="interrupted"), "run_not_verified"),
        (lambda v: v["ledger"]["model_calls"][0].update(state="unknown"), "saved_model_unsettled"),
        (lambda v: v["ledger"].update(actual_micro=13), "saved_cost_mismatch"),
        (
            lambda v: v["audit"]["model_calls"][0].update(call_id=str(uuid4())),
            "saved_model_refs_changed",
        ),
        (lambda v: v.update(logout_errors=["logout_failed"]), "saved_infrastructure_failed"),
        (
            lambda v: v["processes"][0]["api"].update(gracefully_stopped=False),
            "saved_owned_process_not_stopped",
        ),
    ],
)
def test_disk_replay_cannot_grade_unknown_charge_or_cleanup_as_success(
    tmp_path, receipts, change, code
):
    journal = verified_journal(tmp_path, receipts)
    change(journal.value)
    # Refresh linked files for cases targeting a deeper semantic guard.
    journal.put("ledger.json", journal.value["ledger"])
    journal.put("audit.json", journal.value["audit"])
    with pytest.raises(RuntimeError, match=code):
        VERIFY.disk_verify(journal)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--live", "--collect"],
        ["--live", "--resume"],
        ["--continue"],
        ["--sql", "SELECT 1"],
        ["--database", "main"],
    ],
)
def test_cli_refuses_implicit_mode_repost_and_arbitrary_target(args):
    with pytest.raises(SystemExit):
        VERIFY.parser().parse_args(args)


def delta_fixture():
    owner = {"user_id": "u", "principal_id": VERIFY.OWNER, "org_id": "o", "scope_sha256": "s"}
    tables = ["retail.orders", "platform.runtime_events", "platform.model_calls"]
    old_row = {"id": "old", "amount": 1}
    old_hash = VERIFY.sha(VERIFY.canonical(old_row).encode())
    before = {
        "tables": {x: {"row_sha256": []} for x in tables},
        "retail_rows": 10256,
        "model_calls": 150,
        "actual_micro": 385455,
    }
    before["tables"]["retail.orders"]["row_sha256"] = [old_hash]
    model_id = str(uuid4())
    raw = {
        "retail.orders": [old_row],
        "platform.runtime_events": [{"kind": "api_started"}, {"kind": "api_stopped"}],
        "platform.model_calls": [owner | {"call_id": model_id}],
    }
    after = copy.deepcopy(before)
    after.update(model_calls=151, actual_micro=385467)
    for name, rows in raw.items():
        after["tables"][name]["row_sha256"] = [
            VERIFY.sha(VERIFY.canonical(r).encode()) for r in rows
        ]
    record = {
        "users": {VERIFY.OWNER: owner},
        "ledger": {"actual_micro": 12, "model_calls": [{"call_id": model_id}]},
        "free_calls": [],
        "audit": {},
        "sessions": [],
        "query_id": "q",
        "processes": [{}],
    }
    return before, after, raw, record


def test_database_delta_links_every_new_model_and_preserves_old_rows():
    before, after, raw, record = delta_fixture()
    result = VERIFY.database_delta(before, after, raw, record)
    assert result["old_rows_preserved"]
    assert result["new_calls"] == 1 and result["actual_micro"] == 12


def test_database_delta_rejects_old_fact_changes():
    before, after, raw, record = delta_fixture()
    after["tables"]["retail.orders"]["row_sha256"] = ["tampered"]
    with pytest.raises(RuntimeError, match="old_row_changed_retail_orders"):
        VERIFY.database_delta(before, after, raw, record)


def test_database_delta_rejects_unlinked_paid_call():
    before, after, raw, record = delta_fixture()
    raw["platform.model_calls"][0]["call_id"] = str(uuid4())
    with pytest.raises(RuntimeError, match="unrelated_new_row_platform_model_calls"):
        VERIFY.database_delta(before, after, raw, record)


def test_database_delta_rejects_unaccounted_cost():
    before, after, raw, record = delta_fixture()
    after["actual_micro"] += 1
    with pytest.raises(RuntimeError, match="unlinked_cost"):
        VERIFY.database_delta(before, after, raw, record)


def test_collect_code_has_no_admission_path():
    """Guard the operational boundary at its public dispatch, using fake online."""
    observed = []
    original = VERIFY.online
    try:
        VERIFY.online = lambda args: observed.append(args)
        VERIFY.main(["--collect", "--run", "known", "--password-file", "private"])
    finally:
        VERIFY.online = original
    assert len(observed) == 1 and observed[0].collect and not observed[0].live


def test_import_has_no_service_side_effects():
    assert "sqlalchemy" not in VERIFY.__dict__
    assert "httpx2" not in VERIFY.__dict__
    assert "redis" not in VERIFY.__dict__
    assert "datapilot.config" not in VERIFY.__dict__
    assert sys.modules[__name__] is not None


def test_owned_child_environment_propagates_runtime_cache_and_governance(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from verify_stage15 import child_environment

    settings = SimpleNamespace(
        data_dir=tmp_path,
        database_enabled=True,
        database_url=None,
        analytics_database_url=None,
        semantic_access_file=None,
        model_enabled=True,
        environment="development",
        log_level="INFO",
        queue_enabled=True,
        redis_port=56380,
        runtime_redis_port=56381,
        governance_enabled=True,
        query_cache_enabled=True,
        query_cache_ttl_seconds=57,
    )
    monkeypatch.setenv("DATAPILOT_QUERY_CACHE_ENABLED", "False")
    actual = child_environment(settings)
    assert actual["DATAPILOT_RUNTIME_REDIS_PORT"] == "56381"
    assert actual["DATAPILOT_GOVERNANCE_ENABLED"] == "True"
    assert actual["DATAPILOT_QUERY_CACHE_ENABLED"] == "True"
    assert actual["DATAPILOT_QUERY_CACHE_TTL_SECONDS"] == "57"
    assert actual["DATAPILOT_REDIS_PORT"] == "56380"


def test_migration_guard_requires_reviewed_refund_index_head():
    VERIFY.require_migration_head("0017_refund_time_index")
    for unsupported in (
        "0015_execution_audit",
        "0016_query_cache_source",
        "0017_retail_policy_scope",
        "0018_retail_policy_scope",
        None,
    ):
        with pytest.raises(RuntimeError, match="main_migration_head_0017_required"):
            VERIFY.require_migration_head(unsupported)


def test_migration_reader_selects_the_same_schema_as_real_alembic_metadata():
    import ast

    configured = [
        node.value.value
        for node in ast.walk(ast.parse((ROOT / "migrations/env.py").read_text("utf-8")))
        if isinstance(node, ast.keyword) and node.arg == "version_table_schema"
    ]
    queries = []

    class Connection:
        def scalar(self, statement):
            queries.append(statement)
            return "0017_refund_time_index"

    assert VERIFY.read_migration_head(Connection()) == "0017_refund_time_index"
    table = list(queries[0].selected_columns)[0].table
    assert table.schema == configured[0] == "platform"
    assert table.name == "alembic_version"
    assert "platform.alembic_version" in str(queries[0])
    assert "public." not in str(queries[0])


def test_zero_side_effect_retry_preserves_first_failure_and_original_paid_key(
    tmp_path, monkeypatch
):
    import shutil

    source = tmp_path / "original-source"
    source.mkdir()
    old = {"other.py": "stable"}
    for relative in ("scripts/verify_stage22.py", "tests/test_performance_verifier22.py"):
        path = source / Path(relative).name
        path.write_text("original-observer", "utf-8")
        old[relative] = VERIFY.sha(path.read_bytes())
    monkeypatch.setattr(VERIFY, "source_hashes", lambda: old)
    journal = VERIFY.Journal.create(tmp_path / "22-live-test")
    journal.value.update(
        status="interrupted",
        safe_error_code="verification_failed",
        before={
            "tables": {"protected": {"sha256": "immutable"}},
            "model_calls": 150,
            "actual_micro": 385455,
            "retail_rows": 10256,
        },
    )
    journal.save()
    initial = copy.deepcopy(journal.value)
    summary = tmp_path / "22-live-verifier-proof.json"
    VERIFY.atomic(summary, {"journal": VERIFY.proof(journal.folder / "run.json")})
    archive = journal.folder / "preflight-original"
    archive.mkdir()
    entries = []
    for path in [
        journal.folder / "run.json",
        journal.folder / "intent.json",
        summary,
        source / "verify_stage22.py",
        source / "test_performance_verifier22.py",
    ]:
        target = archive / path.name
        shutil.copyfile(path, target)
        entries.append({"original": VERIFY.proof(path), "archived": VERIFY.proof(target)})
    VERIFY.atomic(
        archive / "proof.json",
        {
            "status": "preserved_zero_side_effect_schema_preflight_failure",
            "reason": "observer_query_used_public_instead_of_platform_alembic_version",
            "before": initial["before"],
            "files": entries,
        },
    )
    frozen = VERIFY.proof(archive / "proof.json")
    current_source = old | {"scripts/verify_stage22.py": "corrected-observer"}
    monkeypatch.setattr(VERIFY, "source_hashes", lambda: current_source)
    with pytest.raises(RuntimeError, match="retry_full_database_snapshot_changed"):
        VERIFY.adopt_preflight_fix(journal, initial["before"] | {"actual_micro": 385456})
    for key in ("processes", "sessions", "free_calls", "free_post_intent", "post_intent_at"):
        attempted = copy.deepcopy(initial)
        attempted[key] = ["not_zero"]
        with pytest.raises(RuntimeError, match="retry_forbidden_after_any_side_effect"):
            VERIFY.validate_zero_preflight(attempted)
    VERIFY.adopt_preflight_fix(journal, initial["before"])
    reopened = VERIFY.Journal.read(journal.folder)
    assert reopened.value["idempotency_key"] == initial["idempotency_key"]
    assert reopened.value["intent_proof"] == initial["intent_proof"]
    assert reopened.value["before"] == initial["before"]
    assert reopened.value["source_sha256"] == current_source
    assert reopened.value["source_adoptions"][0]["previous_sha256"] == old
    assert reopened.value["state"] == "planned"
    assert VERIFY.proof(archive / "proof.json") == frozen
    assert json.loads((archive / "run.json").read_text("utf-8")) == initial
