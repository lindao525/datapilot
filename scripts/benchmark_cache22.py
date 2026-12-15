"""Opt-in real cache benchmark, fixed owned datapilot_perf22 only; no model calls.

--run measures once. --resume verifies saved files without services/credentials.
Counters are logical execute_plan calls, never claims about physical SQL counts.
"""

import argparse
import hashlib
import json
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from time import monotonic

import sqlalchemy as sa
from redis.exceptions import NoPermissionError
from sqlalchemy.exc import DBAPIError
from sqlalchemy.exc import TimeoutError as PoolTimeoutError

from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.datasets.reference import build_events
from datapilot.identity.store import IdentityStore
from datapilot.query_cache.service import QueryCache, read_source_fence
from datapilot.query_cache.store import EncryptedQueryStore
from datapilot.runtime_resources import load_cache_key, new_client
from datapilot.semantic.catalog import load_catalog
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.execute import execute_plan
from datapilot.semantic.models import QueryRequest, TrustedScope
from datapilot.semantic.planner import plan_query

try:
    from scripts import benchmark_stage22 as base
except ImportError:
    import benchmark_stage22 as base

ROOT, DATA, OUTPUT = base.ROOT, base.DATA, base.OUTPUT
VERSION = "stage22-cache-benchmark-v1"
RESULT, MARKDOWN, PROOF = (
    "22-cache-benchmark.json", "22-cache-benchmark.md", "22-cache-benchmark-proof.json"
)
PAIRS, CALLS, BUDGET = 12, 12, 120


def workload_spec(workload):
    if workload not in {"net", "refund"}:
        raise ValueError("unknown fixed benchmark workload")
    return ({"metric": "net_sales", "group_by": ["channel"], "label": "月度净销售额按渠道"}
            if workload == "net" else
            {"metric": "refund_amount", "group_by": [], "label": "月度退款总额（不分组）"})


def output_names(workload):
    workload_spec(workload)
    return ((RESULT, MARKDOWN, PROOF) if workload == "net" else (
        "22-cache-refund-benchmark.json", "22-cache-refund-benchmark.md",
        "22-cache-refund-benchmark-proof.json"
    ))


class BudgetExceeded(TimeoutError):
    def __init__(self, completed_call_ms=None):
        super().__init__("fixed benchmark budget exceeded")
        self.completed_call_ms = completed_call_ms


def parser():
    result = argparse.ArgumentParser(description=__doc__)
    modes = result.add_mutually_exclusive_group(required=True)
    for mode in ("run", "resume"):
        modes.add_argument(f"--{mode}", action="store_true")
    result.add_argument("--workload", choices=("net", "refund"), default="net")
    return result


class Counter:
    """Thread-safe count of actual compute callback invocations."""

    def __init__(self, compute):
        self.compute, self.calls, self.lock = compute, 0, threading.Lock()

    def __call__(self):
        with self.lock:
            self.calls += 1
        return self.compute()


def check_result(actual, expected):
    if actual != expected:
        raise ValueError("canonical result mismatch")


def timed(call, expected, deadline):
    if monotonic() >= deadline:
        raise BudgetExceeded()
    start = monotonic()
    value = call()
    elapsed = (monotonic() - start) * 1000
    check_result(value, expected)
    if monotonic() >= deadline:
        raise BudgetExceeded(elapsed)
    return elapsed


def resource_code(error):
    if isinstance(error, BudgetExceeded):
        return None
    if isinstance(error, SemanticError):
        return error.code if error.code in {
            "query_timeout", "query_pool_busy", "query_lock_timeout"
        } else None
    if isinstance(error, DBAPIError):
        return {"57014": "query_timeout", "55P03": "query_lock_timeout"}.get(
            getattr(error.orig, "sqlstate", None)
        )
    if isinstance(error, PoolTimeoutError):
        return "query_pool_busy"
    return "query_timeout" if isinstance(error, TimeoutError) else None


def observe(call, expected, deadline, *, validate=True):
    if monotonic() >= deadline:
        raise BudgetExceeded()
    started = monotonic()
    try:
        value = call()
    except Exception as error:
        code = resource_code(error)
        if code is None:
            raise
        value, code = None, code
    else:
        if validate:
            check_result(value, expected)
        code = None
    elapsed = (monotonic() - started) * 1000
    if monotonic() >= deadline:
        raise BudgetExceeded(elapsed)
    return {"status": "error" if code else "ok", "error_code": code,
            "duration_ms": elapsed}, value


def summarize_attempts(samples):
    successful = [sample["duration_ms"] for sample in samples if sample["status"] == "ok"]
    codes = [sample["error_code"] for sample in samples if sample["status"] == "error"]
    return {
        "n": len(samples), "attempted": len(samples), "success_count": len(successful),
        "error_count": len(codes),
        "error_codes": {key: codes.count(key) for key in sorted(set(codes))},
        "success_latency": base.distribution(successful) if successful else {
            "n": 0, "median_ms": None, "p50_ms": None, "p95_ms": None
        },
        "all_attempt_latency": base.distribution([sample["duration_ms"] for sample in samples]),
        "durations_ms": successful, "samples": samples,
    }


def paired(direct, cached, counter, expected, deadline):
    # One direct warmup, one cache fill and one proven hit before measurement.
    warmup, _ = observe(direct, expected, deadline)
    if warmup["status"] == "error":
        return {"status": "workload_unavailable", "direct_warmup": warmup, "pairs": []}
    timed(cached, expected, deadline)
    timed(cached, expected, deadline)
    before, values, pairs = counter.calls, {"direct": [], "cache": []}, []
    for number in range(PAIRS):
        order = ("direct", "cache") if number % 2 == 0 else ("cache", "direct")
        pair = {"order": list(order)}
        for key in order:
            sample, _ = observe(direct if key == "direct" else cached, expected, deadline)
            values[key].append(sample)
            pair[key] = sample
        pairs.append(pair)
    calls = counter.calls - before
    if calls != PAIRS:
        raise ValueError("warm cache recomputed during paired measurement")
    return {
        "pairs": pairs,
        "direct": summarize_attempts(values["direct"]),
        "cache": summarize_attempts(values["cache"]),
        "logical_compute_calls": calls,
        "expected_direct_calls": PAIRS,
        "cache_compute_calls": calls - PAIRS,
    }


def pressure(direct, cached, counter, expected, deadline, outcomes):
    results = []
    for concurrency in (1, 2, 4):
        result = {"concurrency": concurrency, "order": ["direct", "cache"]}
        for name, call in (("direct", direct), ("cache", cached)):
            if name == "cache":
                warm_start, warm_count = len(outcomes), counter.calls
                # Normal get/put only: hits retain the original absolute expiry.
                # If the previous entry expired, the ordinary miss fills a new entry.
                warm_samples = [observe(cached, expected, deadline)[0] for _ in range(2)]
                observed = outcomes[warm_start:]
                result["cache_warmup"] = {
                    "outcomes": {key: observed.count(key) for key in sorted(set(observed))},
                    "logical_compute_calls": counter.calls - warm_count,
                    "attempts": warm_samples,
                }
            before, outcome_start, started = counter.calls, len(outcomes), monotonic()
            with ThreadPoolExecutor(max_workers=concurrency) as executor:
                values = list(executor.map(
                    lambda _, call=call: observe(call, expected, deadline)[0], range(CALLS)
                ))
            elapsed = monotonic() - started
            result[name] = {
                **summarize_attempts(values), "wall_ms": elapsed * 1000,
                "throughput_attempts_per_second": CALLS / elapsed,
                "throughput_successes_per_second": (
                    sum(v["status"] == "ok" for v in values) / elapsed
                ),
                "logical_compute_calls": counter.calls - before,
            }
            if name == "direct" and counter.calls - before != CALLS:
                raise ValueError("direct compute count differs from request count")
            if name == "cache":
                observed = outcomes[outcome_start:]
                if len(observed) + result[name]["error_count"] != CALLS:
                    raise ValueError("cache outcomes do not match measured calls")
                result[name]["outcomes"] = {
                    key: observed.count(key) for key in sorted(set(observed))
                }
                result[name]["workload"] = (
                    "warm_hits" if observed == ["hit"] * CALLS else "cache_workload_mix"
                )
        results.append(result)
    return results


def database_profile(owner):
    with owner.connect() as connection:
        base.check_database(connection)
        policies = [list(row) for row in connection.execute(sa.text(
            "SELECT n.nspname,c.relname,p.polname,p.polcmd,p.polpermissive,"
            "p.polroles::text,pg_get_expr(p.polqual,p.polrelid),"
            "pg_get_expr(p.polwithcheck,p.polrelid) FROM pg_policy p "
            "JOIN pg_class c ON c.oid=p.polrelid JOIN pg_namespace n ON n.oid=c.relnamespace "
            "WHERE n.nspname='retail' ORDER BY c.relname,p.polname"
        ))]
        return {
            "migration": list(connection.execute(sa.text(
                "SELECT version_num FROM platform.alembic_version ORDER BY version_num"
            )).scalars()),
            "rls_policy_definition_sha256": base.sha(policies),
            "postgresql_settings": {name: connection.scalar(sa.text(f"SHOW {name}"))
                                    for name in ("server_version", "max_connections",
                                                 "max_locks_per_transaction", "shared_buffers",
                                                 "work_mem", "max_parallel_workers_per_gather")},
        }


def save_record(record):
    result, md, proof = output_names(record.get("workload", "net"))
    base.write_json(OUTPUT / result, record, exclusive=True)
    base.safe_path(OUTPUT / md).write_text(markdown(record), encoding="utf-8")
    base.write_json(OUTPUT / proof, {"version": VERSION, "sources": sources(), "files": {
        name: hashlib.sha256((OUTPUT / name).read_bytes()).hexdigest()
        for name in (result, md)}}, exclusive=True)
    return {"status": record.get("status", "measured"), "database": base.DATABASE,
            "evidence": str(OUTPUT / result)}


def acl_proof(settings):
    """Only denied reads/commands or writes to unique proof keys; never queue mutation."""
    clients = {role: new_client(settings, role=role) for role in ("cache", "governance", "ops")}
    nonce = secrets.token_hex(16)
    cache_key = f"datapilot:query-cache:v1:datapilot_perf22:proof-{nonce}"
    queue_key = f"datapilot:queue:proof-{nonce}"
    attempts = {
        "cache_cannot_eval": lambda: clients["cache"].eval("return 1", 0),
        "cache_cannot_read_queue": lambda: clients["cache"].get(queue_key),
        "governance_cannot_read_cache": lambda: clients["governance"].get(cache_key),
        "ops_cannot_write_cache": lambda: clients["ops"].set(cache_key, b"proof", ex=1),
    }
    try:
        for call in attempts.values():
            try:
                call()
            except NoPermissionError:
                continue
            raise ValueError("runtime role ACL unexpectedly allowed an operation")
        return {name: "NOPERM" for name in attempts}
    finally:
        for client in clients.values():
            client.close()


def sources():
    paths = [
        "scripts/benchmark_cache22.py", "scripts/benchmark_stage22.py",
        "src/datapilot/query_cache/service.py", "src/datapilot/query_cache/store.py",
        "src/datapilot/query_cache/models.py", "src/datapilot/semantic/execute.py",
        "src/datapilot/runtime_resources.py", "tests/test_cache_benchmark22.py",
        "migrations/versions/0013_retail_row_security.py",
        "migrations/versions/0016_query_cache_source.py",
    ]
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in paths}


def markdown(record):
    label = workload_spec(record.get("workload", "net"))["label"]
    if record.get("status") == "workload_unavailable":
        return (f"# 第22课真实隔离缓存测量\n\n{label}全范围请求在直接执行基线/预热时"
                "被资源边界拒绝。\n\n未伪造缓存填充、配对样本或并发矩阵，无法得出缓存性能结论。"
                f"\n\n实际拒绝：{record['baseline_refusal']}\n")

    def number(value):
        return "—" if value is None else f"{value:.3f}"

    pair = record["paired"]
    lines = [
        "# 第22课真实隔离缓存测量", "",
        f"本轮固定工作负载：{label}，2026年9月，完整背景组织授权范围。",
        "固定 datapilot_perf22、10,000 个背景订单；模拟经营数据。",
        "同一请求/身份/授权/数据来源/执行器；缓存命中每次仍读取两次当前来源与授权栅栏。",
        "计时包含 Python 客户端、Redis、加解密和来源栅栏；不包含 HTTP、LangGraph 或模型。",
        "逻辑 compute 计数指 execute_plan 调用次数，不代表物理 SQL 数量。", "",
        "|路径|尝试|成功|拒绝|成功 p50 ms|成功 p95 ms|", "|---|---:|---:|---:|---:|---:|",
    ]
    for key in ("direct", "cache"):
        value = pair[key]
        success = value["success_latency"]
        lines.append(f"|{key}|{value['attempted']}|{value['success_count']}|{value['error_count']}|"
                     f"{number(success['p50_ms'])}|{number(success['p95_ms'])}|")
    lines += ["", "预热后 12 组 AB/BA 配对；分位数采用 nearest-rank，小样本不可外推生产容量。",
              f"配对逻辑计算 {pair['logical_compute_calls']} 次，缓存额外计算 "
              f"{pair['cache_compute_calls']} 次。", "",
              "|并发|路径|尝试|成功|拒绝|成功 p50 ms|成功 p95 ms|逻辑计算|",
              "|---:|---|---:|---:|---:|---:|---:|---:|"]
    for value in record["pressure"]:
        for name in ("direct", "cache"):
            item = value[name]
            success = item["success_latency"]
            lines.append(f"|{value['concurrency']}|{name}|{item['attempted']}|"
                         f"{item['success_count']}|{item['error_count']}|"
                         f"{number(success['p50_ms'])}|{number(success['p95_ms'])}|"
                         f"{item['logical_compute_calls']}|")
    lines.append("")
    for value in record["pressure"]:
        lines.append(f"并发 {value['concurrency']} 的实测缓存结果："
                     f"{value['cache']['outcomes']}（{value['cache']['workload']}）。")
    lines += ["", "每次成功结果均与基线完整响应及 Python 按事件计算的本轮指标值相等。",
              "资源拒绝按有限错误码单独计数；全体尝试耗时另见 JSON all_attempt_latency，"
              "其中包含失败，不能作为成功查询延迟。零成功时成功延迟为 null。",
              "隔离库只推进来源 epoch，经营事实未修改；旧来源缓存未复用并重新计算一次。",
              "仅禁用本次创建的隔离测试用户；已有暖缓存仍被当前身份栅栏拒绝。",
              "真实 Redis 三角色交叉权限检查均返回 NOPERM。",
              "记录 TTL=60 秒、固定 128 槽；本轮未声称验证真实服务停机或全链路加速。", ""]
    if record.get("workload") == "refund":
        lines += ["仅验证独立的退款总额工作负载；原净销售额请求仍超时，不计为通过。",
                  f"原失败证据 SHA256：{record['reference_to_unavailable_net']['sha256']}。", ""]
    return "\n".join(lines)


def run(settings, workload="net"):
    deadline = monotonic() + BUDGET
    spec = workload_spec(workload)
    names = output_names(workload)
    if settings.data_dir.resolve() != DATA.resolve():
        raise ValueError("exact project data directory required")
    if any((OUTPUT / name).exists() for name in names):
        raise ValueError("saved evidence exists; use --resume")
    net_reference = None
    if workload == "refund":
        original = resume("net")
        original_record = json.loads(base.safe_path(OUTPUT / RESULT).read_bytes())
        if original_record.get("status") != "workload_unavailable":
            raise ValueError("refund comparison requires preserved unavailable net evidence")
        net_reference = {"file": RESULT, "sha256": original["sha256"],
                         "status": "workload_unavailable", "note": "net remains unmet"}
    base.owned_database(settings)  # Validates fixed database's private ownership marker/comment.
    prepared = json.loads(base.safe_path(OUTPUT / base.PREPARED_NAME).read_bytes())
    marker = json.loads(base.safe_path(OUTPUT / base.MARKER_NAME).read_bytes())
    if (prepared.get("database") != base.DATABASE or prepared.get("version") != base.VERSION
            or prepared.get("ownership_sha256") != base.sha(marker)):
        raise ValueError("prepared evidence identity mismatch")
    bundle = base.safe_path(Path(prepared["bundle"]), DATA / "datasets" / "perf22")
    dataset, manifest = load_bundle(bundle)
    if (manifest.seed != base.SEED or manifest.background_orders != base.BACKGROUND_ORDERS
            or hashlib.sha256((bundle / "manifest.json").read_bytes()).hexdigest()
            != prepared["manifest_sha256"]):
        raise ValueError("prepared dataset mismatch")
    engines = {role: base.perf_engine(settings, role) for role in ("owner", "app", "reader")}
    identity, username, disabled, cache = IdentityStore(engines["app"]), None, False, None
    try:
        main_before = base.main_facts(settings)
        for engine in engines.values():
            with engine.connect() as connection:
                base.check_database(connection)
        actual_profile = database_profile(engines["owner"])

        def unavailable(sample):
            main_after = base.main_facts(settings)
            if main_before != main_after:
                raise ValueError("main facts/model ledger changed")
            if monotonic() >= deadline:
                raise BudgetExceeded()
            return save_record({
                "version": VERSION, "database": base.DATABASE, "status": "workload_unavailable",
                "workload": workload, "reference_to_unavailable_net": net_reference,
                "created_at": datetime.now(UTC).isoformat(), "sources": sources(),
                "database_profile": actual_profile, "baseline_refusal": sample,
                "dataset": {"seed": base.SEED, "background_orders": base.BACKGROUND_ORDERS,
                            "manifest_sha256": prepared["manifest_sha256"]},
                "method": {"budget_seconds": BUDGET, "query_transaction_budget_ms": 3000,
                           "request": spec, "period": "2026-09", "scope": "full org_background",
                           "cache_fill": "not fabricated; measurement unavailable"},
                "main_before": main_before, "main_after": main_after,
            })

        catalog = load_catalog()
        username = "perf22-cache-" + secrets.token_hex(8)
        scope = TrustedScope(
            principal_id=username, org_id="org_background", label="缓存隔离验证（模拟）",
            metric_ids=frozenset(m.id for m in catalog.metrics),
            dimension_ids=frozenset(d.id for d in catalog.dimensions),
        )
        identity.create_organization(scope.org_id, "规模样本零售企业（模拟）")
        identity.create_user(username, secrets.token_urlsafe(36))
        identity.grant(username, scope)
        # Immutable per-run capability, five-minute expiry; every fence resolves current grant.
        engines["reader"]._datapilot_delegation = identity.delegate(scope)
        request = QueryRequest.model_validate({
            "catalog_version": catalog.version, "metrics": [spec["metric"]],
            "period": {"kind": "calendar_month", "start": "2026-09-01", "end": "2026-10-01"},
            "group_by": spec["group_by"],
        })
        plan = plan_query(request, scope, catalog)
        compute = Counter(lambda: execute_plan(engines["reader"], plan, scope, catalog))
        initial_sample, expected = observe(compute, None, deadline, validate=False)
        if initial_sample["status"] == "error":
            return unavailable(initial_sample)
        events = build_events(dataset)
        total = base.expected_rows(events, plan, scope, False)[0]
        groups = base.expected_rows(events, plan, scope, True) if spec["group_by"] else []

        def metric_value(values):
            return (values["paid_cents"] - values["refund_cents"] if workload == "net"
                    else values["refund_cents"])

        if expected["totals"][spec["metric"]]["value"] != metric_value(total):
            raise ValueError("Python reference total differs")
        reference_groups = {v["channel"]: metric_value(v) for v in groups}
        actual_groups = {v["dimensions"]["channel"]: v["values"][spec["metric"]]["value"]
                         for v in expected["rows"]}
        if reference_groups != actual_groups:
            raise ValueError("Python reference groups differ")
        cache = QueryCache(
            EncryptedQueryStore(new_client(settings, role="cache"), load_cache_key(settings)),
            lambda: read_source_fence(engines["reader"], scope),
        )
        outcomes, outcome_lock = [], threading.Lock()

        def cached():
            value, evidence = cache.execute(plan, scope, catalog, compute)
            with outcome_lock:
                if evidence["cache_outcome"] in {"miss_unavailable", "miss_invalid_result"} or (
                    outcomes and evidence["cache_outcome"] == "miss_invalid"
                ):
                    raise ValueError("cache storage/integrity fault")
                outcomes.append(evidence["cache_outcome"])
            return value

        pair = paired(compute, cached, compute, expected, deadline)
        if pair.get("status") == "workload_unavailable":
            return unavailable(pair["direct_warmup"])
        if outcomes[0] not in {"miss_absent", "miss_invalid"} or set(outcomes[1:]) != {"hit"}:
            raise ValueError("cache warmup/hit observations differ")
        concurrent = pressure(compute, cached, compute, expected, deadline, outcomes)
        source_before, count = read_source_fence(engines["reader"], scope), compute.calls
        with engines["owner"].begin() as connection:
            base.check_database(connection)
            connection.execute(sa.text(
                "UPDATE platform.data_epoch SET version=version+1 WHERE singleton=1"
            ))
        changed, invalidation = cache.execute(plan, scope, catalog, compute)
        check_result(changed, expected)
        if (invalidation["cache_outcome"] == "hit" or compute.calls != count + 1
                or invalidation["cached_source_epoch"] != source_before.data_epoch + 1):
            raise ValueError("source invalidation failed")
        timed(cached, expected, deadline)  # Confirm current epoch is warm before revocation.
        identity.disable_user(username)
        disabled, count = True, compute.calls
        try:
            cache.execute(plan, scope, catalog, compute)
        except SemanticError as error:
            if error.code != "query_cache_source_unavailable":
                raise
        else:
            raise ValueError("revoked identity read warm cache")
        if compute.calls != count:
            raise ValueError("revoked cache attempted computation")
        acl = acl_proof(settings)
        main_after = base.main_facts(settings)
        if main_before != main_after:
            raise ValueError("main facts/model ledger changed")
        if database_profile(engines["owner"]) != actual_profile:
            raise ValueError("database policy/configuration changed during measurement")
        record = {
            "version": VERSION, "database": base.DATABASE,
            "workload": workload, "reference_to_unavailable_net": net_reference,
            "created_at": datetime.now(UTC).isoformat(), "sources": sources(),
            "hardware": base.hardware(), "dataset": {"seed": base.SEED,
                "background_orders": base.BACKGROUND_ORDERS,
                "manifest_sha256": prepared["manifest_sha256"]},
            "database_profile": actual_profile,
            "method": {"paired_order": "AB/BA", "warmups": {"direct": 1, "cache": 2},
                       "request": request.model_dump(mode="json"), "workload_label": spec["label"],
                       "scope": "full org_background; same newly created principal per run",
                       "percentile": "nearest-rank", "ttl_seconds": 60, "fixed_slots": 128,
                       "concurrency": [1, 2, 4], "concurrency_calls_each_path": CALLS,
                       "concurrency_order": "direct then cache; two ordinary cache warmups",
                       "expiry": "absolute; measured misses recorded as workload mix",
                       "budget_seconds": BUDGET, "counter": "logical execute_plan invocations",
                       "includes": "client, authorization/source fences, Redis, crypto",
                       "excludes": "HTTP, LangGraph, model"},
            "has_resource_refusals": (
                any(item[name]["error_count"] for item in concurrent
                    for name in ("direct", "cache"))
                or any(pair[name]["error_count"] for name in ("direct", "cache"))
            ),
            "paired": pair, "pressure": concurrent,
            "correctness": {"full_result_sha256": base.sha(expected),
                            "python_metric_id": spec["metric"],
                            "python_metric_total": metric_value(total),
                            "python_metric_groups": reference_groups,
                            "all_successful_results_equal": True},
            "cache_outcomes": {key: outcomes.count(key) for key in sorted(set(outcomes))},
            "source_invalidation": {"before_epoch": source_before.data_epoch,
                                    **invalidation, "compute_calls": 1,
                                    "mutation": "isolated epoch only; facts unchanged"},
            "revocation": {"own_new_test_user_disabled": True,
                           "warm_cache_denied": True, "compute_calls": 0},
            "acl": acl, "main_before": main_before, "main_after": main_after,
            "total_logical_compute_calls": compute.calls,
            "elapsed_seconds": BUDGET - (deadline - monotonic()),
        }
        if monotonic() >= deadline:
            raise BudgetExceeded()
        return save_record(record)
    finally:
        if username and not disabled:
            identity.disable_user(username)
        if cache:
            cache.close()
        for engine in engines.values():
            engine.dispose()


def verify_sources(expected):
    current_sources = sources()
    if expected == current_sources:
        return []
    if not isinstance(expected, dict) or not expected:
        raise ValueError("missing measured source hashes")
    archive_root = base.safe_path(OUTPUT / "22-source-archive")
    aliases = json.loads(base.safe_path(archive_root / "sources.json").read_bytes())
    archived = []
    for name, expected_hash in expected.items():
        if not isinstance(name, str) or Path(name).is_absolute() or ".." in Path(name).parts:
            raise ValueError("invalid historical source alias")
        if name not in aliases and name not in current_sources:
            raise ValueError("historical source alias is not registered")
        if (not isinstance(expected_hash, str) or len(expected_hash) != 64
                or any(character not in "0123456789abcdef" for character in expected_hash)):
            raise ValueError("invalid historical source hash")
        current = base.safe_path(ROOT / name, ROOT)
        if current.is_file() and hashlib.sha256(current.read_bytes()).hexdigest() == expected_hash:
            continue
        alias = aliases.get(name)
        if not isinstance(alias, dict) or alias.get("sha256") != expected_hash:
            raise ValueError("historical source archive does not match measured source")
        saved = base.safe_path(Path(alias["path"]), archive_root)
        if hashlib.sha256(saved.read_bytes()).hexdigest() != expected_hash:
            raise ValueError("historical source archive bytes changed")
        archived.append(name)
    return archived


def resume(workload="net"):
    result, md, proof_name = output_names(workload)
    proof = json.loads(base.safe_path(OUTPUT / proof_name).read_bytes())
    if proof.get("version") != VERSION or set(proof.get("files", {})) != {result, md}:
        raise ValueError("saved benchmark proof mismatch")
    archived = verify_sources(proof.get("sources", {}))
    for name, digest in proof["files"].items():
        if hashlib.sha256(base.safe_path(OUTPUT / name).read_bytes()).hexdigest() != digest:
            raise ValueError("saved evidence changed")
    record = json.loads(base.safe_path(OUTPUT / result).read_bytes())
    if (record["version"] != VERSION or record["database"] != base.DATABASE
            or record.get("workload", "net") != workload
            or record.get("sources", proof["sources"]) != proof["sources"]
            or record["main_before"] != record["main_after"]):
        raise ValueError("saved benchmark protection check failed")
    if workload == "refund":
        net = resume("net")
        if record["reference_to_unavailable_net"]["sha256"] != net["sha256"]:
            raise ValueError("original unavailable net artifact changed")
    return {"status": "verified_saved_files_only", "sha256": proof["files"][result],
            "workload": workload, "archived_sources": archived}


def main():
    args = parser().parse_args()
    try:
        if args.resume:
            result = resume(args.workload)
        else:
            if ROOT.drive.lower() != "d:" or Path.cwd().resolve() != ROOT:
                raise ValueError("run only from the D-drive project root")
            result = run(Settings(), args.workload)
    except Exception as error:
        if isinstance(error, BudgetExceeded):
            timeout_name = output_names(args.workload)[0].replace(".json", "-timeout.json")
            base.write_json(OUTPUT / timeout_name, {
                "version": VERSION, "status": "failed_timeout", "completed": False,
                "workload": args.workload,
                "database": base.DATABASE, "budget_seconds": BUDGET,
                "completed_call_ms": error.completed_call_ms,
                "sources": sources(), "created_at": datetime.now(UTC).isoformat(),
                "note": "超时失败样本；未完成的矩阵不能用于性能结论，未提高时间上限",
            }, exclusive=True)
        print(json.dumps({"status": "failed", "error_type": type(error).__name__,
                          "message": "隔离缓存验证未完成；不得重置主库或覆盖已有证据"},
                         ensure_ascii=False))
        raise SystemExit(1) from None
    print(json.dumps(result, ensure_ascii=False))


if __name__ == "__main__":
    main()
