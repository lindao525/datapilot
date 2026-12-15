"""Explicit paid acceptance, or free revalidation of saved real planning runs."""

import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

import httpx2
import sqlalchemy as sa

from datapilot.analysis.dynamic import planning_topology
from datapilot.analysis.journal import QueryJournal
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.mcp_client.journal import CallJournal
from datapilot.model.budget import BudgetLedger
from datapilot.model.contracts import cost_micro
from datapilot.model.planning import PLAN_PROMPT_VERSION
from datapilot.model.provider import ModelService
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for
from datapilot.persistence.schema_model import model_calls
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "adaptive": (
        "local-reference",
        (
            "分析2026年9月相对2026年8月的净销售额变化。初始只查总体净销售额及净额变化值；"
            "拿到结果后再决定按渠道拆分，渠道也查询净销售额及净额变化值；"
            "若发现某渠道9月净销售额为负，再仅对该渠道按品类查9月净销售额。"
            "最后展示事实，不推断因果。"
        ),
    ),
    "dependencies": (
        "local-reference",
        "先查询2026年8月净销售额，完成后再查询2026年9月净销售额。请使用两个有依赖的独立查询步骤，最后展示两期事实。",
    ),
    "empty": (
        "local-reference",
        "先查2026年7月支付商品金额、退款商品金额和净销售额。根据实际结果决定是否按渠道拆分；如果支付和退款均为零，结束分析即可。",
    ),
    "east": (
        "local-east",
        "先查2026年9月净销售额，再依据结果按渠道拆分9月净销售额；两步都要执行。",
    ),
    "ambiguous": ("local-reference", "上个月销售额是多少？"),
    "unsupported": ("local-reference", "查询2026年9月库存周转天数。"),
    "cost_stop": ("local-reference", "查询2026年9月净销售额。"),
}


def check_case(name, record, *, graph_version="datapilot-plan-graph-1.0.0"):
    result = record["result"]
    expected = {
        "ambiguous": "clarification_required",
        "unsupported": "unsupported",
        "cost_stop": "failed",
    }.get(name, "completed")
    assert result["status"] == expected, (name, result.get("error"))
    assert record["http_status"] == (502 if name == "cost_stop" else 200)
    evidence = result["evidence"]
    assert evidence["workflow"]["version"] == graph_version
    assert evidence["workflow"]["termination"] == "graph_terminal"
    assert evidence["workflow"]["checkpointed"] is False
    if name == "cost_stop":
        assert result["error"]["code"] == "task_cost_limit"
        assert not evidence["model_calls"] and not evidence["tool_calls"]
        return
    if expected != "completed":
        assert result["answer"] is None and not result["plan"] and not evidence["tool_calls"]
        assert len(evidence["model_calls"]) == 1
        return
    assert result["answer"]["is_synthetic"] is True
    plan = {step["step_id"]: step for step in result["plan"]}
    done = evidence["completed_steps"]
    assert len(done) == len(set(done)) == len(plan)
    sections = {s["step_id"]: s["answer"] for s in result["answer"]["sections"]}
    for index, identifier in enumerate(done):
        assert set(plan[identifier]["depends_on"]) <= set(done[:index])
    assert len(evidence["tool_calls"]) == 2 * len(done)
    assert [call["tool"] for call in evidence["tool_calls"]] == [
        "plan_metrics",
        "query_metrics",
    ] * len(done)
    assert all(
        call["category"] == "success" and call["server_call_id"] for call in evidence["tool_calls"]
    )
    assert len(evidence["model_calls"]) == 1 + len(done)
    assert all(event["accepted"] for event in evidence["planning_events"])
    assert evidence["planning_events"][-1]["decision"] == "complete"
    assert evidence["budget"]["known_receipt_cost_micro_cny"] == sum(
        call["cost_micro_cny"] for call in evidence["model_calls"]
    )
    if name == "adaptive":
        assert len(done) == 3 and evidence["revisions"] == 2
        first, second, third = [sections[i] for i in done]
        assert not plan[done[0]]["request"]["group_by"]
        assert first["totals"]["net_sales"]["value"] == 25000
        assert first["totals"]["net_sales_change"]["value"] == -22000
        assert plan[done[1]]["request"]["group_by"] == ["channel"]
        assert {
            row["dimensions"]["channel"]: row["values"]["net_sales"]["value"]
            for row in second["table"]["rows"]
        } == {"mall": 8000, "online": 25000, "store": -8000}
        assert plan[done[2]]["request"]["group_by"] == ["category"]
        assert {f["dimension"]: f["values"] for f in plan[done[2]]["request"]["filters"]}[
            "channel"
        ] == ["store"]
        assert third["totals"]["net_sales"]["value"] == -8000
        assert evidence["planning_events"][1]["observed_steps"] == done[:1]
        assert evidence["planning_events"][2]["observed_steps"] == done[:2]
    elif name == "dependencies":
        assert len(done) == 2 and plan[done[1]]["depends_on"] == [done[0]]
        assert [sections[i]["totals"]["net_sales"]["value"] for i in done] == [47000, 25000]
    elif name == "empty":
        assert len(done) == 1 and evidence["revisions"] == 0
        assert {k: v["value"] for k, v in sections[done[0]]["totals"].items()} == {
            "net_sales": 0,
            "paid_amount": 0,
            "refund_amount": 0,
        }
    elif name == "east":
        assert len(done) == 2
        assert all(sections[i]["totals"]["net_sales"]["value"] == 16182960 for i in done)


def main(args, *, stage="12", report_name="planning", cases=None, verifier=None):
    cases = CASES if cases is None else cases
    verifier = check_case if verifier is None else verifier
    settings = Settings()
    records = {
        record.scope.principal_id: record for record in load_access(settings.semantic_access_file)
    }
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    app = engine_for(settings.database_url.get_secret_value())
    directory = settings.data_dir / "datasets/retail-v1-s20261023-n1000"
    dataset, _ = load_bundle(directory)
    destination = settings.data_dir / f"verification/{stage}-live-cases.json"
    saved = (
        json.loads(destination.read_text(encoding="utf-8"))
        if destination.exists()
        else {
            "cases": {},
            "attempts": [],
            "baseline_cost_micro_cny": BudgetLedger(app).snapshot()["total_actual_micro"],
        }
    )
    process = None
    archived_report = settings.data_dir / f"verification/{stage}-{report_name}-verification.json"
    archive = (
        json.loads(archived_report.read_text(encoding="utf-8"))
        if args.resume and archived_report.exists()
        else None
    )
    expected_topology = archive["compiled_topology"] if archive else planning_topology()
    expected_prompt = archive["current_prompt_version"] if archive else PLAN_PROMPT_VERSION
    try:
        with reader.connect() as connection:
            assert (
                connection.exec_driver_sql("SELECT current_database()").scalar_one() == "datapilot"
            )
            before = verify_rows(connection, dataset)
        if args.live:
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            env = {
                key: value for key, value in os.environ.items() if not key.startswith("DATAPILOT_")
            }
            env.update(
                DATAPILOT_PORT=str(port),
                PYTHONUTF8="1",
                TEMP=str(settings.data_dir / "tmp"),
                TMP=str(settings.data_dir / "tmp"),
            )
            with (settings.data_dir / f"verification/{stage}-api-process.log").open(
                "a", encoding="utf-8"
            ) as output:
                process = subprocess.Popen(
                    [sys.executable, "-m", "datapilot.cli"],
                    cwd=ROOT,
                    env=env,
                    stdout=output,
                    stderr=output,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                with httpx2.Client(
                    base_url=f"http://127.0.0.1:{port}", trust_env=False, timeout=400
                ) as client:
                    for _ in range(200):
                        try:
                            if client.get("/health/ready").status_code == 200:
                                break
                        except httpx2.HTTPError:
                            pass
                        if process.poll() is not None:
                            raise RuntimeError("verification startup failed")
                        time.sleep(0.1)
                    else:
                        raise RuntimeError("verification readiness timeout")

                    def auth(principal):
                        return {
                            "Authorization": "Bearer " + records[principal].token.get_secret_value()
                        }

                    assert client.get("/api/v1/analyses/workflow").status_code == 401
                    assert client.post("/api/v1/analyses", json={}).status_code == 401
                    assert (
                        client.get(
                            "/api/v1/analyses/workflow", headers=auth("local-reference")
                        ).json()
                        == planning_topology()
                    )
                    for name in [args.case] if args.case else cases:
                        principal, question = cases[name]
                        body = {"question": question, "reference_date": "2026-10-23"}
                        if name == "cost_stop":
                            body["limits"] = {"max_cost_micro_cny": 1}
                        response = client.post(
                            "/api/v1/analyses", headers=auth(principal), json=body
                        )
                        result = response.json()
                        record = {
                            "principal": principal,
                            "http_status": response.status_code,
                            "result": result,
                        }
                        saved["cases"][name] = record
                        saved["attempts"].append(
                            {
                                "case": name,
                                "query_id": result.get("query_id"),
                                "status": result.get("status"),
                                "http_status": response.status_code,
                            }
                        )
                        destination.write_text(
                            json.dumps(saved, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                        )
                        print(
                            json.dumps(
                                {
                                    "case": name,
                                    "status": result.get("status"),
                                    "error_code": (result.get("error") or {}).get("code"),
                                    "steps": len(result.get("plan", [])),
                                    "replans": result.get("evidence", {}).get("revisions"),
                                }
                            ),
                            flush=True,
                        )
                        identifier = result.get("query_id")
                        if identifier:
                            assert (
                                client.get(
                                    "/api/v1/analyses/" + identifier, headers=auth(principal)
                                ).json()["result"]
                                == result
                            )
                            other = (
                                "local-east"
                                if principal == "local-reference"
                                else "local-reference"
                            )
                            assert (
                                client.get(
                                    "/api/v1/analyses/" + identifier, headers=auth(other)
                                ).status_code
                                == 404
                            )
        journal = QueryJournal(app)
        histories, all_ids = {}, set()
        for attempt in saved["attempts"]:
            if not attempt["query_id"]:
                continue
            scope = records[cases[attempt["case"]][0]].scope
            history = journal.read(attempt["query_id"], scope)
            assert history and history["status"] != "running"
            histories[attempt["query_id"]] = history
            all_ids.update(
                UUID(identifier) for identifier in history["result"]["evidence"]["model_call_refs"]
            )
        seen_ids, server_ids = set(), set()
        base_profile = ModelService(settings, app).profile
        profile_history = {
            version: digest(base_profile | {"prompt_version": version, "purpose": "task_planning"})
            for version in (
                "datapilot-task-plan-v1",
                "datapilot-task-plan-v2",
                "datapilot-task-plan-v3",
                "datapilot-task-plan-v4",
                "datapilot-task-plan-v5",
                expected_prompt,
                PLAN_PROMPT_VERSION,
            )
        }
        for name, record in saved["cases"].items():
            verifier(name, record, graph_version=expected_topology["graph_version"])
            result = record["result"]
            assert histories[result["query_id"]]["result"] == result
            scope = records[record["principal"]].scope
            for receipt in result["evidence"]["model_calls"]:
                identifier = UUID(receipt["model_call_id"])
                assert identifier not in seen_ids
                seen_ids.add(identifier)
                with app.connect() as connection:
                    row = (
                        connection.execute(
                            sa.select(model_calls).where(model_calls.c.call_id == identifier)
                        )
                        .mappings()
                        .one()
                    )
                assert row["state"] == "settled" and row["code"] == "ok"
                assert (
                    row["scope_sha256"] == digest(scope)
                    and row["principal_id"] == scope.principal_id
                )
                assert (
                    row["actual_micro"]
                    == receipt["cost_micro_cny"]
                    == cost_micro(row["input_tokens"], row["output_tokens"])
                )
                assert row["profile_sha256"] == receipt["profile_sha256"]
                assert receipt["profile_sha256"] == profile_history[expected_prompt]
            for call in result["evidence"]["tool_calls"]:
                rows = CallJournal(app).read(call["client_call_id"], scope)
                assert len(rows) == 2 and {row["phase"] for row in rows} == {"started", "finished"}
                finished = next(row for row in rows if row["phase"] == "finished")
                assert str(finished["server_call_id"]) == call["server_call_id"]
                assert (
                    finished["tool"] == call["tool"]
                    and finished["code"] == "ok"
                    and finished["attempt"] == 1
                )
                assert call["server_call_id"] not in server_ids
                server_ids.add(call["server_call_id"])
            if result["status"] == "completed":
                assert (
                    result["evidence"]["data_batch"]["manifest_sha256"]
                    == hashlib.sha256((directory / "manifest.json").read_bytes()).hexdigest()
                )
        audited = {}
        for path in (settings.data_dir / "logs").glob("mcp-tools-*.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                event = json.loads(line)
                if event["call_id"] in server_ids:
                    audited.setdefault(event["call_id"], []).append(event)
        assert set(audited) == server_ids
        for events in audited.values():
            assert len(events) == 2 and [event["event"] for event in events] == [
                "started",
                "finished",
            ]
            assert events[-1]["code"] == "ok"
        with app.connect() as connection:
            calls = [
                dict(row)
                for row in connection.execute(
                    sa.select(
                        model_calls.c.call_id,
                        model_calls.c.state,
                        model_calls.c.code,
                        model_calls.c.input_tokens,
                        model_calls.c.output_tokens,
                        model_calls.c.actual_micro,
                    ).where(model_calls.c.call_id.in_(all_ids))
                ).mappings()
            ]
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == before
        budget = BudgetLedger(app).snapshot()
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "cases": saved["cases"],
            "attempts": saved["attempts"],
            "verified_histories": histories,
            "course_model_calls": calls,
            "business_rows_unchanged": before,
            "budget": budget,
            "baseline_cost_micro_cny": saved["baseline_cost_micro_cny"],
            "course_cost_micro_cny": sum(row["actual_micro"] or 0 for row in calls),
            "compiled_topology": expected_topology,
            "all_cases_verified": set(saved["cases"]) == set(cases),
            "current_prompt_version": expected_prompt,
            "profile_history": profile_history,
            "current_profile_all_final_cases": True,
            "mcp_business_call_audit_pairs_verified": len(server_ids),
        }
        (settings.data_dir / f"verification/{stage}-{report_name}-verification.json").write_text(
            json.dumps(report, ensure_ascii=False, indent=2, default=str) + "\n", encoding="utf-8"
        )
        print(
            json.dumps(
                {
                    "status": "passed",
                    "cases": len(saved["cases"]),
                    "model_calls": len(calls),
                    "course_cost_micro_cny": report["course_cost_micro_cny"],
                    "project_cost_micro_cny": budget["total_actual_micro"],
                }
            ),
            flush=True,
        )
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        reader.dispose()
        app.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--live", action="store_true")
    mode.add_argument("--resume", action="store_true")
    parser.add_argument("--case", choices=CASES)
    try:
        main(parser.parse_args())
    except Exception as exc:
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__}), flush=True)
        raise SystemExit(1) from None
