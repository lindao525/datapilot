"""Pure benchmark method/proof tests; no DB, Redis, credentials or model access."""

import hashlib
import json
import subprocess
import sys
from time import monotonic
from types import SimpleNamespace

import pytest
from redis.exceptions import NoPermissionError

from datapilot.semantic.errors import SemanticError
from scripts import benchmark_cache22 as bench


def test_fixed_workload_variants_have_separate_outputs_and_truthful_shapes():
    net, refund = bench.workload_spec("net"), bench.workload_spec("refund")
    assert net["metric"] == "net_sales" and net["group_by"] == ["channel"]
    assert refund["metric"] == "refund_amount" and refund["group_by"] == []
    assert set(bench.output_names("net")).isdisjoint(bench.output_names("refund"))
    args = bench.parser().parse_args(["--run", "--workload", "refund"])
    assert args.run and args.workload == "refund"
    with pytest.raises(SystemExit):
        bench.parser().parse_args(["--run", "--workload", "arbitrary-sql"])


def test_original_net_artifacts_are_not_overwritten_by_refund(tmp_path, monkeypatch):
    monkeypatch.setattr(bench, "OUTPUT", tmp_path)
    originals = {name: b"original failed net evidence" for name in bench.output_names("net")}
    for name, raw in originals.items():
        (tmp_path / name).write_bytes(raw)
    with pytest.raises(ValueError, match="saved evidence exists"):
        bench.run(SimpleNamespace(data_dir=bench.DATA), "net")

    def write_json(path, value, *, exclusive=False):
        with path.open("x" if exclusive else "w", encoding="utf-8") as target:
            json.dump(value, target)

    monkeypatch.setattr(bench.base, "write_json", write_json)
    monkeypatch.setattr(bench.base, "safe_path", lambda path: path)
    monkeypatch.setattr(bench, "sources", lambda: {"fixed": "a" * 64})
    bench.save_record({"workload": "refund", "status": "workload_unavailable",
                       "baseline_refusal": {"error_code": "query_timeout"}})
    assert all((tmp_path / name).is_file() for name in bench.output_names("refund"))
    assert all((tmp_path / name).read_bytes() == raw for name, raw in originals.items())


def test_historical_archive_resume_preserves_evidence_and_rejects_escape(tmp_path, monkeypatch):
    project, alias = tmp_path / "project", "scripts/changed.py"
    output = project / "data/performance"
    archive = output / "22-source-archive"
    archive.mkdir(parents=True)
    current = project / alias
    current.parent.mkdir()
    current.write_bytes(b"new source")
    archived = archive / "changed.py.old.source"
    archived.write_bytes(b"old source")
    old_hash = hashlib.sha256(archived.read_bytes()).hexdigest()
    current_hash = hashlib.sha256(current.read_bytes()).hexdigest()
    aliases = {alias: {"path": str(archived), "sha256": old_hash}}
    manifest = archive / "sources.json"
    manifest.write_text(json.dumps(aliases), encoding="utf-8")
    record = {"version": bench.VERSION, "database": bench.base.DATABASE,
              "status": "workload_unavailable", "sources": {alias: old_hash},
              "main_before": {}, "main_after": {}}
    (output / bench.RESULT).write_text(json.dumps(record), encoding="utf-8")
    (output / bench.MARKDOWN).write_text("original unavailable net", encoding="utf-8")
    hashes = {name: hashlib.sha256((output / name).read_bytes()).hexdigest()
              for name in (bench.RESULT, bench.MARKDOWN)}
    (output / bench.PROOF).write_text(json.dumps({
        "version": bench.VERSION, "sources": record["sources"], "files": hashes
    }), encoding="utf-8")
    real_safe_path = bench.base.safe_path
    monkeypatch.setattr(bench.base, "safe_path",
                        lambda path, parent=project / "data": real_safe_path(path, parent))
    monkeypatch.setattr(bench, "ROOT", project)
    monkeypatch.setattr(bench, "OUTPUT", output)
    monkeypatch.setattr(bench, "sources", lambda: {alias: current_hash})
    assert bench.resume("net")["archived_sources"] == [alias]
    assert all(hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
               for name, digest in hashes.items())
    outside = output / "outside.source"
    outside.write_bytes(b"old source")
    aliases[alias]["path"] = str(outside)
    manifest.write_text(json.dumps(aliases), encoding="utf-8")
    with pytest.raises(ValueError, match="inside project"):
        bench.resume("net")


def test_cli_help_imports_without_loading_settings_or_connecting():
    result = subprocess.run(
        [sys.executable, str(bench.ROOT / "scripts/benchmark_cache22.py"), "--help"],
        cwd=bench.ROOT, capture_output=True, text=True, timeout=30, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "--run" in result.stdout and "--resume" in result.stdout


@pytest.mark.parametrize("mode", ["run", "resume"])
def test_explicit_modes(mode):
    assert getattr(bench.parser().parse_args([f"--{mode}"]), mode)


@pytest.mark.parametrize("args", [[], ["--run", "--resume"], ["--prepare"],
                                  ["--run", "--database", "datapilot"],
                                  ["--run", "--sql", "DELETE FROM retail.orders"]])
def test_no_target_or_sql_override(args):
    with pytest.raises(SystemExit):
        bench.parser().parse_args(args)


def test_paired_ab_ba_counts_actual_compute_and_warm_cache():
    expected, saved, cached_calls = {"same": 4}, [], []
    direct = bench.Counter(lambda: dict(expected))

    def cached():
        cached_calls.append(True)
        if not saved:
            saved.append(direct())
        return saved[0]

    result = bench.paired(direct, cached, direct, expected, monotonic() + 5)
    assert result["logical_compute_calls"] == 12
    assert result["cache_compute_calls"] == 0
    assert result["direct"]["n"] == result["cache"]["n"] == 12
    assert direct.calls == 14  # direct warmup, cache fill, 12 paired direct calls.
    assert len(cached_calls) == 14
    assert result["pairs"][0]["order"] == ["direct", "cache"]
    assert result["pairs"][1]["order"] == ["cache", "direct"]


def test_recomputation_cannot_be_reported_as_warm_cache():
    direct = bench.Counter(lambda: {"value": 1})
    with pytest.raises(ValueError, match="recomputed"):
        bench.paired(direct, direct, direct, {"value": 1}, monotonic() + 5)


def test_result_mismatch_stops_measurement():
    with pytest.raises(ValueError, match="canonical result mismatch"):
        bench.timed(lambda: {"value": 2}, {"value": 1}, monotonic() + 5)


def test_expired_budget_stops_before_callback():
    counter = bench.Counter(lambda: None)
    with pytest.raises(TimeoutError):
        bench.timed(counter, None, monotonic() - 1)
    assert counter.calls == 0


def test_pressure_matches_ordered_direct_cache_matrix_and_counts_per_call():
    counter = bench.Counter(lambda: {"same": 1})
    outcomes, calls = [], []

    def direct():
        calls.append("direct")
        return counter()

    def cached():
        calls.append("cache")
        outcomes.append("hit")
        return {"same": 1}

    results = bench.pressure(direct, cached, counter, {"same": 1}, monotonic() + 5, outcomes)
    assert [r["concurrency"] for r in results] == [1, 2, 4]
    assert calls == (["direct"] * 12 + ["cache"] * 14) * 3
    assert all(r["order"] == ["direct", "cache"] for r in results)
    assert all(r[p]["n"] == 12 and len(r[p]["durations_ms"]) == 12
               for r in results for p in ("direct", "cache"))
    assert all(r["direct"]["logical_compute_calls"] == 12 for r in results)
    assert all(r["cache"]["logical_compute_calls"] == 0 for r in results)
    assert all(r["cache"]["outcomes"] == {"hit": 12} for r in results)
    assert counter.calls == 36


def test_pressure_records_real_miss_compute_as_workload_mix():
    counter = bench.Counter(lambda: 1)
    outcomes = []

    def cached():
        outcomes.append("miss_absent")
        return counter()

    results = bench.pressure(counter, cached, counter, 1, monotonic() + 5, outcomes)
    assert all(r["cache"]["logical_compute_calls"] == 12 for r in results)
    assert all(r["cache"]["outcomes"] == {"miss_absent": 12} for r in results)
    assert all(r["cache"]["workload"] == "cache_workload_mix" for r in results)
    assert all(r["cache_warmup"]["logical_compute_calls"] == 2 for r in results)


def test_pressure_records_resource_refusals_without_inventing_success_latency():
    def refused():
        raise SemanticError("query_timeout", "bounded query")

    counter, outcomes = bench.Counter(refused), []

    def cached():
        outcomes.append("hit")
        return 1

    results = bench.pressure(counter, cached, counter, 1, monotonic() + 5, outcomes)
    assert counter.calls == 36
    for result in results:
        direct = result["direct"]
        assert direct["attempted"] == direct["error_count"] == 12
        assert direct["success_count"] == 0 and direct["error_codes"] == {"query_timeout": 12}
        assert direct["success_latency"]["p95_ms"] is None
        assert direct["all_attempt_latency"]["n"] == 12
        assert result["cache"]["success_count"] == 12


def test_pressure_keeps_permission_and_wrong_results_fatal():
    def denied():
        raise SemanticError("access_revoked", "denied")

    counter = bench.Counter(denied)
    with pytest.raises(SemanticError, match="denied"):
        bench.pressure(counter, lambda: 1, counter, 1, monotonic() + 5, [])
    wrong = bench.Counter(lambda: 2)
    with pytest.raises(ValueError, match="canonical result mismatch"):
        bench.pressure(wrong, lambda: 1, wrong, 1, monotonic() + 5, [])


def test_acl_proof_requires_real_noperm_and_closes_clients(monkeypatch):
    clients = []

    class Client:
        closed = False

        def __init__(self):
            clients.append(self)

        def denied(self, *_args, **_kwargs):
            raise NoPermissionError("NOPERM")

        get = set = eval = denied

        def close(self):
            self.closed = True

    monkeypatch.setattr(bench, "new_client", lambda *_a, **_k: Client())
    assert len(bench.acl_proof(object())) == 4
    assert all(c.closed for c in clients)


def test_acl_connection_failure_is_not_permission_proof(monkeypatch):
    class Client:
        def fail(self, *_a, **_k):
            raise ConnectionError

        get = set = eval = fail

        def close(self):
            pass

    monkeypatch.setattr(bench, "new_client", lambda *_a, **_k: Client())
    with pytest.raises(ConnectionError):
        bench.acl_proof(object())


def test_resume_is_files_only_and_detects_tampering(tmp_path, monkeypatch):
    source = {"script": "fixed"}
    monkeypatch.setattr(bench, "OUTPUT", tmp_path)
    monkeypatch.setattr(bench.base, "safe_path", lambda p: p)
    monkeypatch.setattr(bench, "sources", lambda: source)
    monkeypatch.setattr(bench, "Settings", lambda: pytest.fail("must not load credentials"))
    monkeypatch.setattr(bench.base, "perf_engine", lambda *_a: pytest.fail("must not connect"))
    record = {"version": bench.VERSION, "database": bench.base.DATABASE,
              "main_before": {"facts": 1}, "main_after": {"facts": 1}}
    (tmp_path / bench.RESULT).write_text(json.dumps(record), encoding="utf-8")
    (tmp_path / bench.MARKDOWN).write_text("evidence", encoding="utf-8")
    proof = {"version": bench.VERSION, "sources": source, "files": {
        name: hashlib.sha256((tmp_path / name).read_bytes()).hexdigest()
        for name in (bench.RESULT, bench.MARKDOWN)}}
    (tmp_path / bench.PROOF).write_text(json.dumps(proof), encoding="utf-8")
    assert bench.resume()["status"] == "verified_saved_files_only"
    (tmp_path / bench.MARKDOWN).write_text("changed", encoding="utf-8")
    with pytest.raises(ValueError, match="changed"):
        bench.resume()
