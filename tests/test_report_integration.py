"""Actual PostgreSQL report publication from completed LangGraph/stdio MCP work.

Only provider HTTP is simulated. The imported fixture checks datapilot_test before
resetting it. Files and intentional corruption stay in the isolated D-drive rig.
"""

import csv
import hashlib
import io
import json
from functools import partial
from uuid import UUID, uuid4

import anyio
import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from test_charts_integration import FOREIGN_BEARER, admit, ledger
from test_charts_integration import chart_rig as chart_rig
from test_postgres import postgres as postgres
from test_recovery_runtime import FAKE_BEARER, FAKE_KEY
from test_recovery_runtime import recovery_rig as recovery_rig

from datapilot.api import reports as report_api
from datapilot.app import create_app
from datapilot.persistence.schema_reports import report_artifacts
from datapilot.reports.models import PublicationManifest, manifest_bytes
from datapilot.reports.render import CSP, render_report
from datapilot.reports.service import ReportService
from datapilot.semantic.errors import SemanticError

pytestmark = pytest.mark.postgres


@pytest.fixture
def report_rig(chart_rig):
    rig = chart_rig
    assert rig.settings.data_dir.drive.upper() == "D:"
    rig.query_id = admit(rig)
    result = anyio.run(
        partial(rig.service(store=rig.store).resume, rig.query_id, rig.scope, worker_mode=True)
    )
    assert result["status"] == result["result"]["status"] == "completed"
    rig.source = result["result"]
    rig.reports = ReportService(rig.settings, rig.engine)
    rig.report_path = f"/api/v1/tasks/{rig.query_id}/reports"
    rig.before = ledger(rig, rig.query_id)
    rig.settings.model_enabled = rig.settings.queue_enabled = False
    return rig


def generate(client, rig, key=None, *, query_id=None):
    path = f"/api/v1/tasks/{query_id}/reports" if query_id else rig.report_path
    return client.post(
        path, headers=rig.headers | {"Idempotency-Key": str(key or uuid4())}, json={}
    )


def indexed(rig, report_id):
    with rig.engine.connect() as connection:
        return dict(
            connection.execute(
                sa.select(report_artifacts).where(report_artifacts.c.report_id == UUID(report_id))
            )
            .mappings()
            .one()
        )


def downloads(client, rig, report):
    output = {}
    for file in report["files"]:
        assert set(file) == {
            "file_id",
            "kind",
            "name",
            "size",
            "sha256",
            "media_type",
            "download_url",
        }
        response = client.get(file["download_url"], headers=rig.headers)
        assert response.status_code == 200, response.text
        assert len(response.content) == file["size"]
        assert hashlib.sha256(response.content).hexdigest() == file["sha256"]
        assert response.headers["content-security-policy"] == (
            "sandbox; frame-ancestors 'none'; " + CSP
        )
        assert response.headers["content-disposition"].startswith("attachment; filename=")
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        output[file["file_id"]] = response.content
    return output


def test_completed_real_task_exports_exact_bundle_retry_and_fresh_version_without_analysis(
    report_rig,
):
    rig, key = report_rig, uuid4()
    with TestClient(create_app(rig.settings)) as client:
        first = generate(client, rig, key)
        assert first.status_code == 200, first.text
        report = first.json()
        assert report["status"] == "ready"
        output = downloads(client, rig, report)
        assert {"html", "csv", "evidence", "charts", "manifest"} <= output.keys()
        assert any(identifier.startswith("svg-") for identifier in output)
        manifest = PublicationManifest.model_validate_json(output["manifest"])
        assert output["manifest"] == manifest_bytes(manifest)
        assert manifest.query_id == rig.query_id
        assert manifest.report_id == report["report_id"]
        row = indexed(rig, report["report_id"])
        assert row["manifest"] == manifest.model_dump(mode="json")
        assert row["manifest_size"] == len(output["manifest"])
        assert row["manifest_sha256"] == hashlib.sha256(output["manifest"]).hexdigest()
        for descriptor in manifest.files:
            disk = rig.settings.data_dir / descriptor.storage / descriptor.relative_path
            assert disk.is_relative_to(rig.settings.data_dir)
            assert disk.drive.upper() == "D:"
            assert disk.read_bytes() == output[descriptor.file_id]
        expected = render_report(
            rig.source,
            rig.scope,
            report["result_sha256"],
            report_id=report["report_id"],
            created_at=report["created_at"],
        )
        assert {item.file_id: item.content for item in expected.files} == {
            key: value for key, value in output.items() if key != "manifest"
        }
        assert output["csv"].startswith(b"\xef\xbb\xbf")
        assert b"\r\n" in output["csv"]
        evidence = json.loads(output["evidence"])
        records = list(csv.DictReader(io.StringIO(output["csv"].decode("utf-8-sig"))))
        assert [r["exact_value"] for r in records] == [
            entry["exact_value"] or "" for entry in evidence["numeric_index"]
        ]
        assert report["result_sha256"].encode() in output["html"]
        assert rig.query_id.encode() in output["html"]
        for field in ("sections", "analysis", "is_synthetic"):
            assert evidence["canonical_result"]["answer"][field] == rig.source["answer"][field]
        assert manifest.source.model_call_refs
        assert evidence["canonical_result"]["evidence"]["tool_call_refs"]
        for secret in (FAKE_BEARER, FOREIGN_BEARER, FAKE_KEY, str(rig.settings.data_dir)):
            assert all(secret.encode() not in value for value in output.values())
        repeated = generate(client, rig, key)
        assert repeated.status_code == 200 and repeated.json() == report
        assert downloads(client, rig, repeated.json()) == output
        assert indexed(rig, report["report_id"]) == row
        fresh = generate(client, rig)
        assert fresh.status_code == 200, fresh.text
        assert fresh.json()["report_id"] != report["report_id"]
        assert fresh.json()["result_sha256"] == report["result_sha256"]
        assert fresh.json()["chart_sha256"] == report["chart_sha256"]
        listing = client.get(rig.report_path, headers=rig.headers)
        assert listing.status_code == 200, listing.text
        assert {item["report_id"] for item in listing.json()["items"]} == {
            report["report_id"],
            fresh.json()["report_id"],
        }
        status = client.get(rig.report_path + "/" + report["report_id"], headers=rig.headers)
        assert status.status_code == 200 and status.json() == report
        assert ledger(rig, rig.query_id) == rig.before


@pytest.mark.parametrize(
    "event", ["after_reports_publish", "before_manifest", "before_index_commit"]
)
def test_interrupted_publication_is_hidden_and_same_key_recovers_new_attempt(
    report_rig, monkeypatch, event
):
    rig, key, claims = report_rig, uuid4(), []
    begin = rig.reports.store.begin

    def capture(*args, **kwargs):
        result = begin(*args, **kwargs)
        claims.append(result)
        return result

    rig.reports.store.begin = capture

    def fault(name):
        if name == event:
            raise RuntimeError("injected isolated report publication interruption")

    rig.reports.hook = fault
    monkeypatch.setattr(report_api, "ReportService", lambda *_: rig.reports)
    with TestClient(create_app(rig.settings)) as client:
        failed = generate(client, rig, key)
        assert failed.status_code == 503, failed.text
        first = claims[0]
        report_id = str(first["row"]["report_id"])
        row = indexed(rig, report_id)
        assert row["status"] == "failed"
        assert row["manifest"] is None and row["manifest_sha256"] is None
        status = client.get(rig.report_path + "/" + report_id, headers=rig.headers)
        assert status.status_code == 200 and status.json()["files"] == []
        for file_id in ("html", "csv", "evidence", "charts", "manifest"):
            response = client.get(
                rig.report_path + f"/{report_id}/files/{file_id}", headers=rig.headers
            )
            assert response.status_code == 409
            assert response.json()["error"]["code"] == "report_not_ready"
        rig.reports.hook = None
        retry = generate(client, rig, key)
        assert retry.status_code == 200, retry.text
        assert retry.json()["report_id"] == report_id
        ready = indexed(rig, report_id)
        assert ready["status"] == "ready"
        assert ready["fence"] == row["fence"] + 1
        assert ready["attempt_id"] != row["attempt_id"]
        assert ready["attempt_count"] == row["attempt_count"] + 1
        downloads(client, rig, retry.json())
        old = first["token"]
        old_render = render_report(
            rig.source,
            rig.scope,
            row["result_sha256"],
            report_id=report_id,
            created_at=row["created_at"],
        )
        old_manifest = PublicationManifest(
            report_id=report_id,
            attempt_id=str(old.attempt_id),
            publication_fence=old.fence,
            query_id=rig.query_id,
            scope_sha256=old.scope_sha256,
            result_sha256=old.result_sha256,
            chart_sha256=old.chart_sha256,
            report_version=old.report_version,
            chart_version=old.chart_version,
            created_at=old_render.created_at,
            source=old_render.source,
            files=rig.reports.files.descriptors(old_render, old),
        )
        raw = manifest_bytes(old_manifest)
        with pytest.raises(SemanticError) as stale:
            rig.reports.store.finish(
                old, rig.scope, old_manifest, hashlib.sha256(raw).hexdigest(), len(raw)
            )
        assert stale.value.code == "report_lease_lost"
        assert indexed(rig, report_id) == ready
        assert ledger(rig, rig.query_id) == rig.before


def test_lost_reply_after_index_commit_preserves_ready_and_retry_is_cached(report_rig, monkeypatch):
    rig, key = report_rig, uuid4()

    def fault(name):
        if name == "after_index_commit":
            raise RuntimeError("injected lost HTTP reply after index commit")

    rig.reports.hook = fault
    monkeypatch.setattr(report_api, "ReportService", lambda *_: rig.reports)
    with TestClient(create_app(rig.settings)) as client:
        failed = generate(client, rig, key)
        assert failed.status_code == 503, failed.text
        report_id = failed.json()["error"]["details"]["report_id"]
        row = indexed(rig, report_id)
        assert row["status"] == "ready"
        first = client.get(rig.report_path + "/" + report_id, headers=rig.headers)
        assert first.status_code == 200
        output = downloads(client, rig, first.json())
        rig.reports.hook = None
        retry = generate(client, rig, key)
        assert retry.status_code == 200 and retry.json() == first.json()
        assert downloads(client, rig, retry.json()) == output
        assert indexed(rig, report_id) == row
        assert ledger(rig, rig.query_id) == rig.before


@pytest.mark.parametrize("corruption", ["missing", "tampered", "manifest"])
def test_ready_corruption_fails_closed_and_cached_retry_never_overwrites(report_rig, corruption):
    rig, key = report_rig, uuid4()
    with TestClient(create_app(rig.settings)) as client:
        response = generate(client, rig, key)
        assert response.status_code == 200, response.text
        report = response.json()
        row = indexed(rig, report["report_id"])
        manifest = PublicationManifest.model_validate(row["manifest"])
        if corruption == "manifest":
            relative = f"{manifest.report_id}/{manifest.attempt_id}/manifest.json"
            path = rig.settings.data_dir / "reports" / relative
            file_id = "manifest"
        else:
            entry = next(item for item in manifest.files if item.file_id == "csv")
            path = rig.settings.data_dir / entry.storage / entry.relative_path
            file_id = "csv"
        assert path.is_relative_to(rig.settings.data_dir)
        if corruption == "missing":
            path.unlink()
            corrupted = None
        else:
            corrupted = b"X" * path.stat().st_size
            path.write_bytes(corrupted)
        download = client.get(
            rig.report_path + f"/{report['report_id']}/files/{file_id}", headers=rig.headers
        )
        assert download.status_code == 409
        assert download.json()["error"]["code"] == "report_file_invalid"
        retry = generate(client, rig, key)
        assert retry.status_code == 409
        assert retry.json()["error"]["code"] == "report_file_invalid"
        assert indexed(rig, report["report_id"]) == row
        assert (path.read_bytes() if path.exists() else None) == corrupted
        assert ledger(rig, rig.query_id) == rig.before


@pytest.mark.parametrize(
    "change",
    [
        "principal_id",
        "org_id",
        "metric_ids",
        "dimension_ids",
        "mandatory_filters",
        "label",
        "revoke",
    ],
)
def test_cached_ready_download_rechecks_every_scope_component_and_revocation(report_rig, change):
    rig = report_rig
    with TestClient(create_app(rig.settings)) as client:
        response = generate(client, rig)
        assert response.status_code == 200, response.text
        report = response.json()
        file_url = next(
            item["download_url"] for item in report["files"] if item["file_id"] == "csv"
        )
        assert client.get(file_url, headers=rig.headers).status_code == 200
        config = json.loads(rig.settings.semantic_access_file.read_text(encoding="utf-8"))
        if change == "revoke":
            config["principals"] = config["principals"][1:]
        else:
            replacements = {
                "metric_ids": ["net_sales"],
                "dimension_ids": ["channel"],
                "mandatory_filters": [{"dimension": "region", "values": ["east"]}],
            }
            config["principals"][0]["scope"][change] = replacements.get(
                change, "changed-report-scope"
            )
        rig.settings.semantic_access_file.write_text(json.dumps(config), encoding="utf-8")
        expected = 401 if change == "revoke" else 404
        for path in (rig.report_path, rig.report_path + "/" + report["report_id"], file_url):
            denied = client.get(path, headers=rig.headers)
            assert denied.status_code == expected, denied.text
            assert b"\xef\xbb\xbf" not in denied.content
        foreign = client.get(file_url, headers={"Authorization": "Bearer " + FOREIGN_BEARER})
        assert foreign.status_code == 404
        assert ledger(rig, rig.query_id) == rig.before


def test_owner_idempotency_key_cannot_be_rebound_to_another_completed_job(report_rig):
    rig, key = report_rig, uuid4()
    with TestClient(create_app(rig.settings)) as client:
        first = generate(client, rig, key)
        assert first.status_code == 200, first.text
        # Fake HTTP plus real MCP complete a second source before checking conflict.
        rig.settings.model_enabled = rig.settings.queue_enabled = True
        second_id = admit(rig)
        result = anyio.run(
            partial(rig.service(store=rig.store).resume, second_id, rig.scope, worker_mode=True)
        )
        assert result["status"] == "completed"
        before = ledger(rig, second_id)
        rig.settings.model_enabled = rig.settings.queue_enabled = False
        conflict = generate(client, rig, key, query_id=second_id)
        assert conflict.status_code == 409
        assert conflict.json()["error"]["code"] == "report_idempotency_conflict"
        assert ledger(rig, second_id) == before
        assert (
            client.get(rig.report_path, headers=rig.headers).json()["items"][0]["report_id"]
            == (first.json()["report_id"])
        )


def test_download_accepts_finite_ids_and_never_a_request_filesystem_path(report_rig):
    rig = report_rig
    with TestClient(create_app(rig.settings)) as client:
        response = generate(client, rig)
        assert response.status_code == 200, response.text
        base = rig.report_path + "/" + response.json()["report_id"] + "/files/"
        present = {file["file_id"] for file in response.json()["files"]}
        missing = "svg-" + "0" * 64
        assert missing not in present
        unknown = client.get(base + missing, headers=rig.headers)
        assert unknown.status_code == 404
        assert unknown.json()["error"]["code"] == "report_file_not_found"
        for value in ("report.html", "evidence.json", "C:%5Csecrets", "svg-invalid"):
            denied = client.get(base + value, headers=rig.headers)
            assert denied.status_code == 422
            assert b"\xef\xbb\xbf" not in denied.content
        assert ledger(rig, rig.query_id) == rig.before
