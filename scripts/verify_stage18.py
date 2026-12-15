"""Report acceptance over two frozen lesson-17 tasks: zero new model admissions.

--live publishes missing cases once. Failed/lost responses preserve their UUID;
an explicit --live retry always reuses it. --inspect reads an existing report.
--resume only reads SQL, files, hashes and saved browser evidence.
--upgrade-generator explicitly archives the complete current evidence and
publishes three new artifacts with the installed generator and fresh keys.
"""

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import subprocess
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from uuid import UUID, uuid4

import sqlalchemy as sa
from verify_stage14 import write_json
from verify_stage15 import child_environment
from verify_stage17 import api, snapshot, source_proof, verify_chart_facts, verify_execution

from datapilot.charts import build_charts
from datapilot.config import Settings
from datapilot.datasets.bundle import load_bundle
from datapilot.model.budget import BudgetLedger
from datapilot.persistence.importer import verify_rows
from datapilot.persistence.local import engine_for, local_url
from datapilot.persistence.schema_model import model_calls
from datapilot.persistence.schema_reports import report_artifacts
from datapilot.reports.models import VERSION, PublicationManifest, canonical_bytes, manifest_bytes
from datapilot.reports.render import (
    CSV_HEADERS,
    EXACT,
    csp_for_version,
    csv_text,
    render_report,
)
from datapilot.reports.service import ReportService
from datapilot.reports.svg import render_svg
from datapilot.semantic.access import load_access
from datapilot.semantic.catalog import digest

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "comparison": "68c28f73-043e-4a16-ac47-e724a81297b2",
    "gap_trend": "7172a82b-b3bf-4da5-b4f8-075214991d7c",
}
STAGE = "startup"


def stage(value):
    global STAGE
    STAGE = value


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def normalized(value):
    return json.loads(json.dumps(value, default=str))


def platform_snapshot(engine, inspection_engine):
    """Hash all analysis fact tables, excluding lifecycle and the new index.

    This covers full checkpoint content, attempts/events/operations and billing,
    without placing encrypted state, prompts, SQL or credentials in the report.
    SQL identifiers come from the database catalog and are explicitly quoted.
    """
    output = {}
    with inspection_engine.connect() as connection:
        connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        tables = (
            connection.execute(
                sa.text(
                    "SELECT tablename FROM pg_tables WHERE schemaname='platform' "
                    "AND tablename NOT IN ('report_artifacts','runtime_events') ORDER BY tablename"
                )
            )
            .scalars()
            .all()
        )
        for table in tables:
            assert re.fullmatch(r"[a-z][a-z0-9_]*", table)
            row = (
                connection.exec_driver_sql(
                    "SELECT count(*) AS rows, md5(COALESCE(string_agg(row_hash, '' "
                    "ORDER BY row_hash),'')) AS content_md5 FROM "
                    f'(SELECT md5(to_jsonb(t)::text) row_hash FROM platform."{table}" t) s'
                )
                .mappings()
                .one()
            )
            output[table] = dict(row)
        count, cost = connection.execute(
            sa.select(sa.func.count(), sa.func.coalesce(sa.func.sum(model_calls.c.actual_micro), 0))
        ).one()
    return {
        "tables": output,
        "model_calls": int(count),
        "cost_micro_cny": int(cost),
        "budget": BudgetLedger(engine).snapshot(),
        "excluded_tables": {
            "report_artifacts": "new derived publication index; separately verified",
            "runtime_events": "controlled API lifecycle; separately recorded",
        },
    }


def lifecycle_snapshot(inspection_engine):
    with inspection_engine.connect() as connection:
        connection.exec_driver_sql("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
        rows = (
            connection.exec_driver_sql(
                "SELECT id,kind,created_at FROM platform.runtime_events ORDER BY created_at,id"
            )
            .mappings()
            .all()
        )
    return normalized([dict(row) for row in rows])


class ReportHTML(HTMLParser):
    def __init__(self, raw):
        super().__init__(convert_charrefs=True)
        self.tags, self.links, self.styles, self.csp, self.evidence = [], [], [], None, {}
        self.capture, self.row, self.style = [], None, False
        self.feed(raw.decode("utf-8"))

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append(tag)
        assert tag not in {"script", "iframe", "img", "object", "embed", "base", "form", "link"}
        assert not any(name.lower().startswith("on") for name in attributes)
        assert "style" not in attributes
        if tag == "meta" and attributes.get("http-equiv", "").lower() == "content-security-policy":
            self.csp = attributes["content"]
        if tag == "a":
            self.links.append(attributes.get("href", ""))
            assert self.links[-1].startswith("#n-")
        if tag == "style":
            self.style = True
            self.styles.append("")
        if tag == "tr" and attributes.get("id", "").startswith("n-"):
            self.row, self.capture = attributes["id"], []

    def handle_data(self, value):
        if self.style:
            self.styles[-1] += value
        if self.row:
            self.capture.append(value)

    def handle_endtag(self, tag):
        if tag == "style":
            self.style = False
        if tag == "tr" and self.row:
            self.evidence[self.row] = self.capture
            self.row = None


def pointer(document, value):
    for part in value.removeprefix("/").split("/"):
        key = part.replace("~1", "/").replace("~0", "~")
        document = document[int(key)] if isinstance(document, list) else document[key]
    return document


def verify_content(files, task, scope, name, sql_proof, report_version):
    evidence, bundle = json.loads(files["evidence"]), json.loads(files["charts"])
    source = task["task"]
    assert bundle == build_charts(source["result"], scope, source["result_sha256"])
    assert evidence["chart_bundle"] == bundle
    assert evidence["chart_sha256"] == digest(bundle)
    assert evidence["result_sha256"] == source["result_sha256"]
    assert evidence["query_id"] == source["query_id"]
    assert evidence["scope_sha256"] == digest(scope)
    assert evidence["version"] == report_version
    facts = verify_chart_facts(name, task, bundle, sql_proof)
    html = ReportHTML(files["html"])
    assert len(html.styles) == 1
    style_hash = base64.b64encode(hashlib.sha256(html.styles[0].encode()).digest()).decode()
    assert f"style-src 'sha256-{style_hash}'" in html.csp
    assert html.csp == csp_for_version(report_version)
    assert "script-src 'none'" in html.csp and "connect-src 'none'" in html.csp
    entries = evidence["numeric_index"]
    assert len(html.evidence) == len(entries)
    ids = {item["evidence_id"] for item in entries}
    assert all(link[1:] in ids for link in html.links)
    for item in entries:
        value = pointer(evidence, item["source_path"])
        assert (None if value is None else str(value)) == item["exact_value"]
        cells = html.evidence[item["evidence_id"]]
        assert item["source_path"] in cells
        assert (item["exact_value"] if item["exact_value"] is not None else "不可计算") in cells
        assert item["result_sha256"] == source["result_sha256"]
        assert item["source_refs"]
        assert canonical_bytes(item["source_refs"]).decode() in cells
    indexed = {entry["source_path"]: entry for entry in entries}
    series_checks = []
    for series_no, series in enumerate(
        evidence["canonical_result"]["answer"]["analysis"]["series"]
    ):
        base = f"/canonical_result/answer/analysis/series/{series_no}"
        for index, point in enumerate(series["points"]):
            entry = indexed[f"{base}/points/{index}/value"]
            assert entry["component"] == "series_point"
            assert entry["source_refs"] == point["evidence"]
            assert entry["period"] == point["period"]
        for index, transition in enumerate(series["transitions"]):
            previous, current = series["points"][index : index + 2]
            refs = list(
                {
                    (ref["step_id"], ref["plan_id"], ref["component"]): ref
                    for ref in [*previous["evidence"], *current["evidence"]]
                }.values()
            )
            for component in ("change", "growth"):
                entry = indexed[f"{base}/transitions/{index}/{component}"]
                assert entry["baseline_period"] == previous["period"]
                assert entry["period"] == current["period"] and entry["source_refs"] == refs
                reason = transition["reason"]
                if component == "growth" and reason is None:
                    reason = transition["growth_unavailable_reason"]
                assert entry["unavailable_reason"] == reason
                if name == "gap_trend":
                    assert entry["exact_value"] is None and reason is not None
                elif series["metric"] == "net_sales":
                    assert entry["exact_value"] == (
                        "-22000" if component == "change" else "-0.468085"
                    )
            series_checks.append(
                {
                    "series": series_no,
                    "transition": index,
                    "both_operand_sources": True,
                    "gap_remains_unavailable": name == "gap_trend",
                }
            )
    raw_csv = files["csv"]
    assert raw_csv.startswith(b"\xef\xbb\xbf")
    csv_body = raw_csv[3:].decode("utf-8")
    assert csv_body.endswith("\r\n") and "\n" not in csv_body.replace("\r\n", "")
    rows = list(csv.reader(io.StringIO(csv_body, newline="")))
    assert rows[0] == list(CSV_HEADERS) and len(rows) == len(entries) + 1
    rebuilt = io.StringIO(newline="")
    writer = csv.writer(rebuilt, quoting=csv.QUOTE_ALL, lineterminator="\r\n")
    writer.writerows(rows)
    assert rebuilt.getvalue() == csv_body
    for item, row in zip(entries, rows[1:], strict=True):
        expected = []
        for key in CSV_HEADERS:
            value = item.get(key)
            if key == "exact_value":
                value = item[key] or ""
                assert not value or EXACT.fullmatch(value)
            elif key == "exact_text":
                value = csv_text(item["exact_value"] or "")
            else:
                value = csv_text(
                    canonical_bytes(value).decode()
                    if isinstance(value, (dict, list))
                    else ""
                    if value is None
                    else value
                )
            expected.append(value)
        assert row == expected
    for chart in bundle["charts"]:
        assert files["svg-" + chart["id"]] == render_svg(chart, report_version=report_version)
    if name == "comparison":
        assert {"-8000", "-22000", "25000", "47000"} <= {item["exact_value"] for item in entries}
    elif name == "gap_trend":
        assert {"47000", "9000"} <= {item["exact_value"] for item in entries}
    assert "15 digits" in evidence["csv_policy"]["spreadsheet_limit"]
    return {
        "numeric_entries": len(entries),
        "all_json_pointers_match": True,
        "html_evidence_links": len(html.links),
        "csv_exact_bytes_and_text_policy": True,
        "svg_bytes_equal_finite_source_renderer": True,
        "csp_style_sha256": style_hash,
        "report_version": report_version,
        "chart_facts": facts,
        "series_evidence_checks": series_checks,
    }


def verify_files(settings, engine, selected, report_id, task, name, sql_proof):
    with engine.connect() as connection:
        row = dict(
            connection.execute(
                sa.select(report_artifacts).where(report_artifacts.c.report_id == UUID(report_id))
            )
            .mappings()
            .one()
        )
    assert row["status"] == "ready" and row["lease_until"] is None
    manifest = PublicationManifest.model_validate(row["manifest"])
    assert str(row["report_id"]) == manifest.report_id
    assert str(row["query_id"]) == manifest.query_id == task["task"]["query_id"]
    for key in ("result_sha256", "chart_sha256", "scope_sha256", "report_version", "chart_version"):
        assert row[key] == getattr(manifest, key)
    assert row["scope_sha256"] == digest(selected.scope)
    assert (
        str(row["attempt_id"]) == manifest.attempt_id and row["fence"] == manifest.publication_fence
    )
    assert manifest.result_sha256 == task["task"]["result_sha256"]
    files, records = {}, []
    for item in manifest.files:
        path = (settings.data_dir / item.storage / item.relative_path).resolve(strict=True)
        assert path.is_relative_to((settings.data_dir / item.storage).resolve())
        assert str(path).lower().startswith("d:")
        raw = path.read_bytes()
        assert sha(raw) == item.sha256 and len(raw) == item.size
        files[item.file_id] = raw
        records.append(
            {"file_id": item.file_id, "path": str(path), "sha256": sha(raw), "size": len(raw)}
        )
    manifest_path = (
        settings.data_dir / "reports" / manifest.report_id / manifest.attempt_id / "manifest.json"
    )
    raw = manifest_path.read_bytes()
    assert raw == manifest_bytes(manifest) and sha(raw) == row["manifest_sha256"]
    assert len(raw) == row["manifest_size"] and "manifest" not in files
    files["manifest"] = raw
    records.append(
        {"file_id": "manifest", "path": str(manifest_path), "sha256": sha(raw), "size": len(raw)}
    )
    dto = ReportService._dto(row)
    assert {item["file_id"] for item in dto["files"]} == set(files)
    for entry in dto["files"]:
        assert (
            entry["download_url"]
            == f"/api/v1/tasks/{manifest.query_id}/reports/{report_id}/files/{entry['file_id']}"
        )
        assert entry["size"] == len(files[entry["file_id"]]) and entry["sha256"] == sha(
            files[entry["file_id"]]
        )
    rebuilt = render_report(
        task["task"]["result"],
        selected.scope,
        manifest.result_sha256,
        report_id=manifest.report_id,
        created_at=manifest.created_at,
        report_version=manifest.report_version,
    )
    assert rebuilt.report_version == manifest.report_version
    assert {item.file_id for item in rebuilt.files} == set(files) - {"manifest"}
    assert all(item.content == files[item.file_id] for item in rebuilt.files)
    return (
        dto,
        files,
        {
            "files": records,
            "exact_versioned_rebuild": True,
            "content": verify_content(
                files, task, selected.scope, name, sql_proof, manifest.report_version
            ),
        },
    )


def launch_browser(
    settings,
    client,
    handle,
    query_id,
    report_id,
    name,
    destination,
    *,
    ui_generate=False,
    existing_ui_report_id=None,
):
    node = os.environ.get(
        "DATAPILOT_NODE_BINARY",
        "C:/Users/31129/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/bin/node.exe",
    )
    environment = child_environment(settings)
    server = handle["control"] / "18-browser-server.json"
    write_json(
        server,
        {
            "base_url": str(client.base_url),
            "query_id": query_id,
            "api_identity": handle["identity"],
            "report_id": report_id,
        },
    )
    environment["DATAPILOT_REPORT_SERVER_PROOF"] = str(server)
    command = [
        node,
        str(ROOT / "scripts/verify_reports18.mjs"),
        "--base-url",
        str(client.base_url),
        "--query-id",
        query_id,
        "--report-id",
        report_id,
        "--mode",
        name,
        "--output",
        str(destination),
    ]
    if ui_generate:
        command.append("--ui-generate-new-version")
    if existing_ui_report_id:
        command.extend(["--existing-ui-report-id", existing_ui_report_id])
    completed = subprocess.run(
        command,
        cwd=ROOT,
        env=environment,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=240,
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    evidence = json.loads(destination.read_text("utf-8"))
    evidence["process_exit_code"] = completed.returncode
    write_json(destination, evidence)
    return evidence


def download_files(settings, client, headers, dto, files):
    downloaded = []
    for item in dto["files"]:
        response = client.get(item["download_url"], headers=headers)
        assert response.status_code == 200 and response.content == files[item["file_id"]]
        assert response.headers.get("cache-control") == "no-store"
        assert response.headers.get("content-security-policy") == (
            "sandbox; frame-ancestors 'none'; " + csp_for_version(dto["report_version"])
        )
        assert item["name"] in response.headers.get("content-disposition", "")
        target = settings.data_dir / "verification/18-downloads" / dto["report_id"] / item["name"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(response.content)
        downloaded.append(
            {
                "file_id": item["file_id"],
                "path": str(target),
                "sha256": sha(response.content),
                "size": len(response.content),
            }
        )
    return downloaded


def live_case(
    settings,
    engine,
    selected,
    records,
    saved,
    destination,
    name,
    sql_proof,
    inspect=False,
    browser=True,
):
    query_id = CASES[name]
    record = saved["cases"].setdefault(
        name, {"query_id": query_id, "idempotency_key": str(uuid4()), "stage": "prepared"}
    )
    before = snapshot(settings, engine, selected.scope, query_id)
    execution = verify_execution(settings, engine, selected.scope, query_id, before)
    record.setdefault("source_snapshot", before)
    assert before == record["source_snapshot"]
    write_json(destination, saved)
    with api(settings, "18-" + name) as (client, handle):
        headers = {"Authorization": "Bearer " + selected.token.get_secret_value()}
        prefix = f"/api/v1/tasks/{query_id}/reports"
        if not inspect and record.get("prior_generator_idempotency_keys"):
            existing = client.get(prefix, headers=headers)
            assert existing.status_code == 200
            existing_ids = {item["report_id"] for item in existing.json()["items"]}
            conflicts = []
            for old_key in record["prior_generator_idempotency_keys"]:
                old_response = client.post(
                    prefix, headers=headers | {"Idempotency-Key": old_key}, json={}
                )
                assert old_response.status_code == 409
                conflicts.append({"idempotency_key": old_key, "status": 409})
            after_conflicts = client.get(prefix, headers=headers)
            assert after_conflicts.status_code == 200
            assert {item["report_id"] for item in after_conflicts.json()["items"]} == existing_ids
            record["prior_generator_idempotency_conflicts"] = conflicts
            write_json(destination, saved)
        if not inspect and record.get("stage") not in {"api_verified", "verified"}:
            stage("publish_" + name)
            record["stage"] = "post_attempted"
            write_json(destination, saved)
            response = client.post(
                prefix, headers=headers | {"Idempotency-Key": record["idempotency_key"]}, json={}
            )
            record["post_status"] = response.status_code
            write_json(destination, saved)
            assert response.status_code in {200, 201, 202}
            dto = response.json()
            assert dto["report_version"] == record.get("report_version", VERSION)
            record["report_id"] = dto["report_id"]
            record["stage"] = "post_received"
            write_json(destination, saved)
            assert dto["status"] == "ready", "publication_not_ready_explicit_retry_required"
        assert record.get("report_id"), "inspect_requires_existing_report_id"
        report_id = record["report_id"]
        dto, files, proof = verify_files(
            settings, engine, selected, report_id, before, name, sql_proof
        )
        response = client.get(prefix + "/" + report_id, headers=headers)
        assert response.status_code == 200 and response.json() == dto
        response = client.get(prefix, headers=headers)
        assert response.status_code == 200 and dto in response.json()["items"]
        if not inspect:
            repeated = client.post(
                prefix, headers=headers | {"Idempotency-Key": record["idempotency_key"]}, json={}
            )
            assert repeated.status_code in {200, 201, 202} and repeated.json() == dto
            proof["same_idempotency_key_same_report"] = True
        downloaded = download_files(settings, client, headers, dto, files)
        assert client.get(prefix + "/" + report_id).status_code == 401
        for alternate in records.values():
            if alternate.scope.principal_id != selected.scope.principal_id:
                alt = {"Authorization": "Bearer " + alternate.token.get_secret_value()}
                assert client.get(prefix + "/" + report_id, headers=alt).status_code == 404
                assert client.get(dto["files"][0]["download_url"], headers=alt).status_code == 404
        other_query = next(value for value in CASES.values() if value != query_id)
        assert (
            client.get(
                f"/api/v1/tasks/{other_query}/reports/{report_id}", headers=headers
            ).status_code
            == 404
        )
        assert (
            client.get(
                dto["files"][0]["download_url"].replace(query_id, other_query), headers=headers
            ).status_code
            == 404
        )
        record.update(
            stage="api_verified",
            dto=dto,
            files_proof=proof,
            downloads=downloaded,
            execution=execution,
        )
        write_json(destination, saved)
        if browser:
            stage("browser_" + name)
            output = settings.data_dir / "verification" / f"18-browser-{name}-{uuid4().hex}.json"
            record.setdefault("browser_attempts", []).append(str(output))
            ui_generate = name == "comparison" and not inspect
            if ui_generate:
                assert not record.get("ui_generation_attempt"), (
                    "ui_generation_already_attempted_inspect_saved_request_before_manual_recovery"
                )
                record["ui_generation_attempt"] = {
                    "browser_report": str(output),
                    "stage": "intent_saved",
                }
            write_json(destination, saved)
            record["browser"] = launch_browser(
                settings,
                client,
                handle,
                query_id,
                report_id,
                name,
                output,
                ui_generate=ui_generate,
                existing_ui_report_id=record.get("ui_generated_record", {}).get("report_id"),
            )
            record["browser_report"] = str(output)
            ui = record["browser"].get("ui_generated_record")
            if ui:
                # These records have different owners. Later SQL/file proofs
                # must never mutate the original browser evidence snapshot.
                record["ui_generated_record"] = normalized(ui)
                write_json(destination, saved)
            if record.get("ui_generated_record", {}).get("status") == "ready":
                ui = record["ui_generated_record"]
                ui_dto, ui_files, ui_proof = verify_files(
                    settings, engine, selected, ui["report_id"], before, name, sql_proof
                )
                assert ui_dto["report_id"] != report_id
                with engine.connect() as connection:
                    idem = connection.scalar(
                        sa.select(report_artifacts.c.idem_sha256).where(
                            report_artifacts.c.report_id == UUID(ui["report_id"])
                        )
                    )
                assert idem == digest(ui["idempotency_key"])
                ui.update(
                    dto=ui_dto,
                    files_proof=ui_proof,
                    downloads=download_files(settings, client, headers, ui_dto, ui_files),
                )
                response = client.get(prefix, headers=headers)
                assert response.status_code == 200
                assert dto in response.json()["items"] and ui_dto in response.json()["items"]
                write_json(destination, saved)
            assert record["browser"]["status"] == "passed", "browser_failed_see_safe_saved_report"
            if name == "comparison":
                assert record.get("ui_generated_record", {}).get("status") == "ready"
            record["stage"] = "verified"
    assert snapshot(settings, engine, selected.scope, query_id) == before
    write_json(destination, saved)


def revalidate_cases(settings, engine, selected, cases, sql_proof):
    checks = {}
    artifact_ids = set()
    for name, record in cases.items():
        if record.get("stage") not in {"verified", "api_verified"}:
            continue
        task = snapshot(settings, engine, selected.scope, CASES[name])
        assert task == record["source_snapshot"]
        dto, files, proof = verify_files(
            settings, engine, selected, record["report_id"], task, name, sql_proof
        )
        assert dto == record["dto"]
        artifact_ids.add(record["report_id"])
        for item in record["downloads"]:
            raw = Path(item["path"]).read_bytes()
            assert (
                raw == files[item["file_id"]]
                and sha(raw) == item["sha256"]
                and len(raw) == item["size"]
            )
        if record.get("browser"):
            browser_path = Path(record["browser_report"])
            browser_raw = browser_path.read_bytes()
            evidence = json.loads(browser_raw)
            if evidence != record["browser"]:
                # One early harness version aliased UI metadata into the
                # cached browser object, then added two Python-only proof
                # fields. Adopt the original saved browser JSON only when
                # removing precisely those additions proves full equality.
                original_cache = normalized(record["browser"])
                checked_cache = normalized(original_cache)
                cached_ui = checked_cache["ui_generated_record"]
                assert "files_proof" in cached_ui and "downloads" in cached_ui
                assert "files_proof" not in evidence["ui_generated_record"]
                assert "downloads" not in evidence["ui_generated_record"]
                del cached_ui["files_proof"]
                del cached_ui["downloads"]
                assert checked_cache == evidence
                record.setdefault("browser_cache_repairs", []).append(
                    {
                        "reason": "harness_ui_metadata_alias_added_python_proofs",
                        "previous_cache": original_cache,
                        "adopted_original_report_sha256": sha(browser_raw),
                        "readonly_adoption": True,
                    }
                )
                record["browser"] = evidence
            assert evidence == record["browser"] and evidence["status"] == "passed"
            assert (
                evidence["report_id"] == record["report_id"] and evidence["query_id"] == CASES[name]
            )
            for layout in evidence["layouts"]:
                assert sha(Path(layout["screenshot"]).read_bytes()) == layout["screenshot_sha256"]
                assert not layout["overflow"]
        ui_proof = None
        if record.get("ui_generated_record", {}).get("status") == "ready":
            ui = record["ui_generated_record"]
            ui_dto, ui_files, ui_proof = verify_files(
                settings, engine, selected, ui["report_id"], task, name, sql_proof
            )
            assert ui_dto == ui["dto"] and ui["report_id"] != record["report_id"]
            artifact_ids.add(ui["report_id"])
            for item in ui["downloads"]:
                raw = Path(item["path"]).read_bytes()
                assert raw == ui_files[item["file_id"]] and sha(raw) == item["sha256"]
                assert len(raw) == item["size"]
            with engine.connect() as connection:
                idem = connection.scalar(
                    sa.select(report_artifacts.c.idem_sha256).where(
                        report_artifacts.c.report_id == UUID(ui["report_id"])
                    )
                )
            assert idem == digest(ui["idempotency_key"])
            assert record["browser"]["display_report_id"] == ui["report_id"]
        if name == "comparison" and record["stage"] == "verified":
            assert ui_proof is not None
        checks[name] = {
            "report_id": record["report_id"],
            "source_execution": record["execution"],
            "files": proof,
            "browser": record.get("browser"),
            "stage": record["stage"],
            "ui_generated_record": record.get("ui_generated_record"),
            "ui_files": ui_proof,
        }
    return checks, artifact_ids


def prepare_generator_upgrade(settings, saved, destination):
    """Archive evidence first; only this explicit CLI may allocate upgrade keys."""
    cases = saved["cases"]
    assert set(cases) == set(CASES) and all(row["stage"] == "verified" for row in cases.values())
    versions = {row["dto"]["report_version"] for row in cases.values()}
    assert len(versions) == 1 and VERSION not in versions
    previous_version = versions.pop()
    archive = {
        "report_version": previous_version,
        "target_report_version": VERSION,
        "archived_at": datetime.now(UTC).isoformat(),
        "cases": normalized(cases),
    }
    archive_path = settings.data_dir / "verification" / f"18-generator-history-{uuid4().hex}.json"
    write_json(archive_path, archive)
    archive["archive_file"] = str(archive_path)
    archive["archive_sha256"] = sha(archive_path.read_bytes())
    saved.setdefault("prior_generator_cases", []).append(archive)
    replacement = {}
    for name, old in cases.items():
        old_keys = [old["idempotency_key"]]
        if old.get("ui_generated_record"):
            old_keys.append(old["ui_generated_record"]["idempotency_key"])
        replacement[name] = {
            "query_id": old["query_id"],
            "report_version": VERSION,
            "idempotency_key": str(uuid4()),
            "stage": "prepared",
            "source_snapshot": normalized(old["source_snapshot"]),
            "prior_generator_idempotency_keys": old_keys,
        }
    saved["cases"] = replacement
    saved.setdefault("generator_upgrades", []).append(
        {
            "from_version": previous_version,
            "to_version": VERSION,
            "archive_file": str(archive_path),
            "stage": "prepared",
        }
    )
    write_json(destination, saved)


def run(args):
    settings = Settings()
    destination = settings.data_dir / "verification/18-live-cases.json"
    saved = (
        json.loads(destination.read_text("utf-8"))
        if destination.exists()
        else {"cases": {}, "course_model_calls": 0}
    )
    engine = engine_for(settings.database_url.get_secret_value())
    # Operator inspection has a separate connection. API, TaskService,
    # ReportService and budget operations retain the app role throughout.
    inspection_engine = engine_for(local_url(settings, "admin"))
    reader = engine_for(settings.analytics_database_url.get_secret_value())
    records = {row.scope.principal_id: row for row in load_access(settings.semantic_access_file)}
    selected = records["local-reference"]
    try:
        stage("capture_unchanged_platform_and_business")
        lifecycle_before = lifecycle_snapshot(inspection_engine)
        baseline = platform_snapshot(engine, inspection_engine)
        assert saved.get("baseline", baseline) == baseline
        saved["baseline"] = baseline
        dataset, _ = load_bundle(settings.data_dir / "datasets/retail-v1-s20261023-n1000")
        with reader.connect() as connection:
            business = verify_rows(connection, dataset)
        assert sum(business.values()) == 10256
        assert saved.get("business_baseline", business) == business
        saved["business_baseline"] = business
        sql_proof = source_proof(reader, selected.scope)
        assert sql_proof["months"]["10"]["net_sales_cents"] == 9000
        saved["source_sql_proof"] = sql_proof
        if getattr(args, "upgrade_generator", False):
            stage("archive_prior_generator_evidence")
            # Rebuild all old bytes before archiving or allocating any new key.
            revalidate_cases(settings, engine, selected, saved["cases"], sql_proof)
            prepare_generator_upgrade(settings, saved, destination)
        if not args.resume:
            write_json(destination, saved)
            names = ["comparison"] if args.live_comparison_only else list(CASES)
            if args.inspect:
                names = [
                    next(name for name, value in CASES.items() if value == str(UUID(args.inspect)))
                ]
            for name in names:
                if args.inspect or saved["cases"].get(name, {}).get("stage") != "verified":
                    live_case(
                        settings,
                        engine,
                        selected,
                        records,
                        saved,
                        destination,
                        name,
                        sql_proof,
                        inspect=bool(args.inspect),
                        browser=not args.no_browser,
                    )
        stage("readonly_revalidate")
        checks, artifact_ids = revalidate_cases(
            settings, engine, selected, saved["cases"], sql_proof
        )
        legacy_checks = []
        for archived in saved.get("prior_generator_cases", []):
            archive_raw = Path(archived["archive_file"]).read_bytes()
            assert sha(archive_raw) == archived["archive_sha256"]
            original_archive = json.loads(archive_raw)
            assert original_archive["cases"] == archived["cases"]
            old_checks, old_ids = revalidate_cases(
                settings, engine, selected, archived["cases"], sql_proof
            )
            assert not artifact_ids.intersection(old_ids)
            artifact_ids.update(old_ids)
            legacy_checks.append(
                {
                    "report_version": archived["report_version"],
                    "cases": old_checks,
                    "artifact_ids": sorted(old_ids),
                }
            )
        if set(checks) == set(CASES) and all(row["stage"] == "verified" for row in checks.values()):
            assert len({record["dto"]["report_version"] for record in saved["cases"].values()}) == 1
            assert len(artifact_ids) == 3 * (1 + len(legacy_checks))
            for upgrade in saved.get("generator_upgrades", []):
                if upgrade["to_version"] == VERSION:
                    upgrade["stage"] = "verified"
        with engine.connect() as connection:
            actual_artifacts = {
                str(identifier)
                for identifier in connection.execute(
                    sa.select(report_artifacts.c.report_id).where(
                        report_artifacts.c.query_id.in_([UUID(value) for value in CASES.values()])
                    )
                ).scalars()
            }
        assert actual_artifacts == artifact_ids
        assert platform_snapshot(engine, inspection_engine) == baseline
        lifecycle_after = lifecycle_snapshot(inspection_engine)
        previous_lifecycle = {row["id"]: row for row in lifecycle_before}
        current_lifecycle = {row["id"]: row for row in lifecycle_after}
        assert all(current_lifecycle.get(key) == row for key, row in previous_lifecycle.items())
        added_lifecycle = [row for row in lifecycle_after if row["id"] not in previous_lifecycle]
        assert all(row["kind"] in {"api_started", "api_stopped"} for row in added_lifecycle)
        assert sum(row["kind"] == "api_started" for row in added_lifecycle) == sum(
            row["kind"] == "api_stopped" for row in added_lifecycle
        )
        if args.resume:
            assert not added_lifecycle
        lifecycle_proof = {
            "before_count": len(lifecycle_before),
            "after_count": len(lifecycle_after),
            "added_events": added_lifecycle,
            "preexisting_events_unchanged": True,
        }
        saved.setdefault("service_lifecycle_observations", []).append(lifecycle_proof)
        with reader.connect() as connection:
            assert verify_rows(connection, dataset) == business
        report = {
            "verified_at": datetime.now(UTC).isoformat(),
            "readonly_revalidation": args.resume,
            "all_cases_verified": set(checks) == set(CASES)
            and all(r["stage"] == "verified" for r in checks.values()),
            "cases": checks,
            "legacy_generator_cases": legacy_checks,
            "installed_generator_version": VERSION,
            "case_generator_versions": sorted(
                {row["dto"]["report_version"] for row in saved["cases"].values() if row.get("dto")}
            ),
            "course_model_calls": 0,
            "course_cost_micro_cny": 0,
            "published_artifact_count": len(artifact_ids),
            "published_artifact_ids": sorted(artifact_ids),
            "all_analysis_fact_tables_unchanged": baseline,
            "service_lifecycle": lifecycle_proof,
            "business_rows_unchanged": business,
            "source_sql_proof": sql_proof,
            "report_index_only_new_platform_state": True,
            "fault_proof_source": (
                "18-integration.xml (isolated database; no production file corruption)"
            ),
        }
        report_path = settings.data_dir / "verification/18-reports-verification.json"
        write_json(destination, saved)
        write_json(report_path, report)
        print(
            json.dumps(
                {
                    "status": "passed" if report["all_cases_verified"] else "partial",
                    "cases": list(checks),
                    "course_model_calls": 0,
                    "report": str(report_path),
                }
            ),
            flush=True,
        )
    finally:
        engine.dispose()
        inspection_engine.dispose()
        reader.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--live", action="store_true")
    modes.add_argument("--live-comparison-only", action="store_true")
    modes.add_argument("--inspect", metavar="QUERY_UUID")
    modes.add_argument("--resume", action="store_true")
    modes.add_argument("--upgrade-generator", action="store_true")
    parser.add_argument("--no-browser", action="store_true")
    try:
        run(parser.parse_args())
    except Exception as error:
        failure = {
            "status": "failed",
            "error_type": type(error).__name__,
            "error_stage": STAGE,
            "recorded_at": datetime.now(UTC).isoformat(),
            "sqlstate": getattr(getattr(error, "orig", None), "sqlstate", None),
        }
        write_json(ROOT / "data/verification" / f"18-failed-attempt-{uuid4().hex}.json", failure)
        print(
            json.dumps({key: failure[key] for key in ("status", "error_type", "error_stage")}),
            flush=True,
        )
        raise SystemExit(1) from None
