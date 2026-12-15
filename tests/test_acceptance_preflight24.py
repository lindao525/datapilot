"""Precise zero-HTTP recovery coverage for the preserved initial stage24 intent."""

import importlib.util
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("preflight24", ROOT / "scripts/verify_stage24.py")
runner = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(runner)


def make_journal(tmp_path, monkeypatch):
    from datapilot.acceptance import load_suite

    monkeypatch.setattr(runner, "source_hashes", lambda: {})
    suite = load_suite()
    return runner.Journal.create(
        tmp_path / "24-pending", suite.model_dump(mode="json"), runner.bodies_for(suite)
    )


def test_pending_identity_path_fix_adopts_only_runner_preserving_original_intent(
    tmp_path, monkeypatch
):
    journal = make_journal(tmp_path, monkeypatch)
    original = (journal.folder / "intent.json").read_bytes()
    monkeypatch.setattr(runner, "source_hashes", lambda: {"scripts/verify_stage24.py": "fixed"})
    runner.adopt_sources(journal, ["scripts/verify_stage24.py"])
    assert runner.PASSWORD_NAME == "temporary-passwords-2772e269-8d1b-402d-b27a-3bc188df3084.json"
    assert (journal.folder / "intent.json").read_bytes() == original
    assert journal.value["source_sha256"] == {}
    assert journal.value["source_adoptions"][0]["reason"] == (
        "explicit_zero_http_pending_identity_path_fix"
    )
    assert journal.value["operations"] == []
    assert runner.Journal.read(journal.folder).value["adopted_source_sha256"] == {
        "scripts/verify_stage24.py": "fixed"
    }


def test_pending_recovery_refuses_http_admission_baseline_or_extra_sources(tmp_path, monkeypatch):
    journal = make_journal(tmp_path, monkeypatch)
    monkeypatch.setattr(runner, "source_hashes", lambda: {"scripts/verify_stage24.py": "fixed"})
    for mutation in ("http", "query", "state", "before"):
        if mutation == "http":
            journal.value["operations"] = [{"route": "/api/v1/auth/login"}]
        elif mutation == "query":
            journal.value["cases"][0]["query_id"] = "not-allowed"
        elif mutation == "state":
            journal.value["cases"][0]["state"] = "post_intent"
        else:
            journal.value["before"] = {}
        with pytest.raises(RuntimeError, match="source_adoption_only_zero_http_failure"):
            runner.adopt_sources(journal, ["scripts/verify_stage24.py"])
        journal.value["operations"] = []
        journal.value["cases"][0].pop("query_id", None)
        journal.value["cases"][0]["state"] = "planned"
        journal.value.pop("before", None)
    monkeypatch.setattr(runner, "source_hashes", lambda: {"tests/test_acceptance_runner24.py": "x"})
    with pytest.raises(RuntimeError, match="pending_identity_fix_runner_only"):
        runner.adopt_sources(journal, ["tests/test_acceptance_runner24.py"])
    assert journal.value.get("source_adoptions", []) == []
