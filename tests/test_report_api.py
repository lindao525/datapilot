"""Report HTTP boundaries and publication orchestration without external services."""

import hashlib
import inspect
import json
from copy import deepcopy
from datetime import UTC, datetime
from threading import get_ident
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock
from uuid import UUID, uuid4

import anyio
import pytest
from pydantic import ValidationError
from test_analysis_answer import scope_for
from test_analysis_api import FULL_TOKEN, PARTIAL_TOKEN, QUERY_ID
from test_analysis_api import analysis_api as analysis_api
from test_charts import grouped

from datapilot.api import reports
from datapilot.charts import build_charts
from datapilot.reports.files import ArtifactFiles
from datapilot.reports.models import PublicationManifest, manifest_bytes
from datapilot.reports.render import CSP, render_report
from datapilot.reports.service import ReportService
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError

REPORT_ID = "550e8400-e29b-41d4-a716-446655440000"
KEY = "550e8400-e29b-41d4-a716-446655440002"
BASE = f"/api/v1/tasks/{QUERY_ID}/reports"
STATUS = BASE + "/" + REPORT_ID
DOWNLOAD = STATUS + "/files/html"
PRIVATE = "private-report-provider-database-path-marker"
ROUTES = [("post", BASE), ("get", BASE), ("get", STATUS), ("get", DOWNLOAD)]


@pytest.fixture
def report_api(analysis_api, monkeypatch):
    api = analysis_api
    api["app"].state.db_engine = object()
    service = Mock()
    service.generate = AsyncMock(return_value={"report_id": REPORT_ID, "status": "ready"})
    service.list = AsyncMock(return_value={"items": []})
    service.read = AsyncMock(return_value={"report_id": REPORT_ID, "status": "ready"})
    service.download = AsyncMock(
        return_value=(b"\xef\xbb\xbfexact\r\n", "text/html", "report.html", CSP)
    )
    factory = Mock(return_value=service)
    monkeypatch.setattr(reports, "ReportService", factory)
    return api | {"reports": service, "report_factory": factory}


def request(api, method, path, headers=None, **kwargs):
    return api["client"].request(
        method,
        path,
        headers=(api["full"] if headers is None else headers) | {"Idempotency-Key": KEY},
        **kwargs,
    )


@pytest.mark.parametrize("method,path", ROUTES)
@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Basic invalid"}, {"Authorization": "Bearer " + PRIVATE}]
)
def test_all_report_routes_authenticate_before_service(report_api, method, path, headers):
    response = request(report_api, method, path, headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert PRIVATE not in response.text
    report_api["report_factory"].assert_not_called()


@pytest.mark.parametrize("method,path", ROUTES)
def test_all_report_routes_require_database(report_api, method, path):
    report_api["app"].state.db_engine = None
    response = request(report_api, method, path)
    assert response.status_code == 503
    assert response.json()["error"]["code"] == "platform_database_unavailable"
    report_api["report_factory"].assert_not_called()


@pytest.mark.parametrize("identity", ["full", "partial"])
@pytest.mark.parametrize("method,path", ROUTES)
def test_entire_current_scope_is_forwarded_with_generation_disabled(
    report_api, identity, method, path
):
    api = report_api
    api["settings"].model_enabled = api["settings"].queue_enabled = False
    response = request(
        api,
        method,
        path.replace(QUERY_ID, QUERY_ID.upper()) + "?org_id=forged&role=admin",
        api[identity] | {"X-Org-Id": "forged", "X-Role": "admin"},
    )
    assert response.status_code == 200
    scope = api[identity + "_scope"]
    if method == "post":
        api["reports"].generate.assert_awaited_once_with(QUERY_ID, scope, UUID(KEY))
    elif path == BASE:
        api["reports"].list.assert_awaited_once_with(QUERY_ID, scope)
    elif path == STATUS:
        api["reports"].read.assert_awaited_once_with(QUERY_ID, REPORT_ID, scope)
    else:
        api["reports"].download.assert_awaited_once_with(QUERY_ID, REPORT_ID, "html", scope)
    api["report_factory"].assert_called_once_with(api["settings"], api["app"].state.db_engine)
    api["service_factory"].assert_not_called()
    api["journal_factory"].assert_not_called()


@pytest.mark.parametrize("key", [None, "", "not-a-uuid", "../" + PRIVATE])
def test_generation_requires_uuid_idempotency_header(report_api, key):
    headers = report_api["full"] | ({"Idempotency-Key": key} if key is not None else {})
    response = report_api["client"].post(BASE, headers=headers, json={})
    assert response.status_code == 422
    assert PRIVATE not in response.text
    report_api["report_factory"].assert_not_called()


@pytest.mark.parametrize(
    "body",
    [
        {"formats": ["html"]},
        {"path": PRIVATE},
        {"scope": {"role": "admin"}},
        {"report_version": PRIVATE},
        {"query_id": QUERY_ID},
        [],
        "",
        1,
    ],
)
def test_generation_rejects_nonempty_or_nonobject_input(report_api, body):
    response = request(report_api, "post", BASE, json=body)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    report_api["report_factory"].assert_not_called()


@pytest.mark.parametrize("payload", [{}, None])
def test_generation_accepts_empty_input_and_busy_is_202(report_api, payload):
    report_api["reports"].generate.return_value = {"report_id": REPORT_ID, "status": "building"}
    response = request(report_api, "post", BASE, json=payload)
    assert response.status_code == 202
    assert response.json()["status"] == "building"


@pytest.mark.parametrize(
    "path",
    [
        BASE.replace(QUERY_ID, PRIVATE),
        STATUS.replace(REPORT_ID, PRIVATE),
        STATUS + "/files/unknown",
        STATUS + "/files/report.html",
        STATUS + "/files/svg-abc",
        STATUS + "/files/svg-" + "A" * 64,
        STATUS + "/files/C:%5Csecret",
    ],
)
def test_identifier_and_download_allowlist_rejects_before_service(report_api, path):
    response = request(report_api, "get", path)
    assert response.status_code == 422
    assert PRIVATE not in response.text
    report_api["report_factory"].assert_not_called()


@pytest.mark.parametrize("method,path", ROUTES)
def test_scoped_not_found_and_private_failures_do_not_leak(report_api, method, path):
    name = (
        "generate"
        if method == "post"
        else "list"
        if path == BASE
        else ("read" if path == STATUS else "download")
    )
    getattr(report_api["reports"], name).side_effect = SemanticError(
        "report_not_found", "未找到当前身份可见的报告", status=404
    )
    response = request(report_api, method, path, report_api["partial"])
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "report_not_found"
    getattr(report_api["reports"], name).side_effect = RuntimeError(PRIVATE)
    response = request(report_api, method, path)
    assert response.status_code in {500, 503}
    for secret in (PRIVATE, FULL_TOKEN, PARTIAL_TOKEN):
        assert secret not in response.text


def test_download_returns_exact_verified_bytes_with_attachment_and_inert_headers(report_api):
    response = request(report_api, "get", DOWNLOAD)
    assert response.status_code == 200
    assert response.content == b"\xef\xbb\xbfexact\r\n"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="datapilot-{REPORT_ID}-report.html"'
    )
    assert response.headers["content-security-policy"] == "sandbox; frame-ancestors 'none'; " + CSP
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["referrer-policy"] == "no-referrer"
    assert "FileResponse" not in inspect.getsource(reports)


def test_revocation_is_applied_to_cached_report_download_without_restart(report_api):
    api = report_api
    assert request(api, "get", DOWNLOAD).status_code == 200
    path = api["settings"].semantic_access_file
    config = json.loads(path.read_text(encoding="utf-8"))
    config["principals"] = config["principals"][1:]
    path.write_text(json.dumps(config), encoding="utf-8")
    api["report_factory"].reset_mock()
    response = request(api, "get", DOWNLOAD)
    assert response.status_code == 401
    assert b"exact" not in response.content
    api["report_factory"].assert_not_called()


def test_report_assets_share_existing_csp_and_exact_asset_allowlist(report_api):
    client = report_api["client"]
    page = client.get("/workbench")
    assert page.status_code == 200
    assert "/workbench/assets/reports.css" in page.text
    assert "'./reports.js'" in client.get("/workbench/assets/app.js").text
    for name in ("reports.js", "reports.css"):
        asset = client.get("/workbench/assets/" + name)
        assert asset.status_code == 200 and asset.content
        assert asset.headers["content-security-policy"] == page.headers["content-security-policy"]
        assert asset.headers["cache-control"] == "no-store"
        assert asset.headers["x-content-type-options"] == "nosniff"
    for name in ("reports.test.mjs", "report.html", "..%2Freports.py"):
        assert client.get("/workbench/assets/" + name).status_code == 404


@pytest.fixture
def service_rig(tmp_path, monkeypatch):
    scope, result = scope_for(), grouped()
    chart_sha = digest(build_charts(result, scope, digest(result)))
    now = datetime(2026, 10, 26, tzinfo=UTC)
    token = SimpleNamespace(report_id=UUID(REPORT_ID), attempt_id=uuid4(), fence=1)
    row = {
        "report_id": token.report_id,
        "query_id": UUID(result["query_id"]),
        "status": "building",
        "code": "ok",
        "report_version": "datapilot-report-1.0.0",
        "chart_version": "datapilot-charts-1.0.0",
        "result_sha256": digest(result),
        "chart_sha256": chart_sha,
        "created_at": now,
        "finished_at": None,
        "manifest_sha256": None,
    }
    store = Mock()
    store.begin.return_value = {"action": "claimed", "row": row, "token": token}

    def finish(claim, current_scope, manifest, sha, size):
        assert claim is token and current_scope is scope
        assert isinstance(manifest, PublicationManifest)
        assert hashlib.sha256(manifest_bytes(manifest)).hexdigest() == sha
        return row | {
            "status": "ready",
            "finished_at": now,
            "manifest": manifest,
            "manifest_sha256": sha,
            "manifest_size": size,
        }

    store.finish.side_effect = finish
    snapshot = {"job": {"status": "completed", "result_sha256": digest(result)}, "result": result}
    reader = Mock()
    reader.snapshot.return_value = snapshot
    monkeypatch.setattr("datapilot.reports.service.TaskReader", Mock(return_value=reader))
    renderer = Mock(wraps=render_report)
    events = []
    files = ArtifactFiles(tmp_path)
    service = ReportService(
        SimpleNamespace(data_dir=tmp_path),
        object(),
        store=store,
        files=files,
        renderer=renderer,
        hook=events.append,
    )
    return SimpleNamespace(
        service=service,
        store=store,
        files=files,
        renderer=renderer,
        snapshot=snapshot,
        result=result,
        scope=scope,
        row=row,
        token=token,
        events=events,
        reader=reader,
    )


def test_service_uses_typed_manifest_real_bytes_and_offloads_without_mutating_source(service_rig):
    rig = service_rig
    source = deepcopy(rig.snapshot)
    original_render = rig.renderer.side_effect

    def render_off_thread(*args, **kwargs):
        assert get_ident() != anyio.from_thread.run_sync(get_ident)
        return render_report(*args, **kwargs)

    rig.renderer.side_effect = render_off_thread
    result = anyio.run(rig.service.generate, rig.result["query_id"], rig.scope, UUID(KEY))
    assert result["status"] == "ready"
    assert rig.snapshot == source
    assert rig.events.index("after_manifest") < rig.events.index("before_index_commit")
    assert rig.events[-1] == "after_index_commit"
    assert rig.store.finish.call_count == 1
    manifest = rig.store.finish.call_args.args[2]
    assert all("relative_path" not in file for file in result["files"])
    assert all("storage" not in file for file in result["files"])
    assert all("D:" not in str(file) for file in result["files"])
    rig.files.verify(manifest, result["manifest_sha256"], len(manifest_bytes(manifest)))
    rig.store.fail.assert_not_called()
    rig.renderer.side_effect = original_render


@pytest.mark.parametrize("corruption", ["noncompleted", "hash", "query_id"])
def test_service_rejects_invalid_source_before_claim_or_render(service_rig, corruption):
    rig = service_rig
    if corruption == "noncompleted":
        rig.snapshot["job"]["status"] = "running"
    elif corruption == "hash":
        rig.snapshot["job"]["result_sha256"] = "a" * 64
    else:
        rig.snapshot["result"]["query_id"] = str(uuid4())
    with pytest.raises(SemanticError) as error:
        anyio.run(rig.service.generate, rig.result["query_id"], rig.scope, UUID(KEY))
    assert error.value.status == 409
    rig.store.begin.assert_not_called()
    rig.renderer.assert_not_called()


def test_service_ready_retry_verifies_files_without_rendering(service_rig):
    rig = service_rig
    first = anyio.run(rig.service.generate, rig.result["query_id"], rig.scope, UUID(KEY))
    args = rig.store.finish.call_args.args
    ready = rig.store.finish.side_effect(*args)
    rig.store.begin.return_value = {"action": "ready", "row": ready}
    rig.renderer.reset_mock()
    second = anyio.run(rig.service.generate, rig.result["query_id"], rig.scope, UUID(KEY))
    assert second == first
    rig.renderer.assert_not_called()
    rig.store.finish.assert_called_once()


@pytest.mark.parametrize("name", ['report.html"; injected="yes', "report.html\r\nX-Evil: yes"])
def test_download_rejects_manifest_filename_injection_before_opening_files(service_rig, name):
    rig = service_rig
    rendered = render_report(
        rig.result,
        rig.scope,
        digest(rig.result),
        report_id=REPORT_ID,
        created_at=rig.row["created_at"],
    )
    manifest = PublicationManifest(
        report_id=REPORT_ID,
        attempt_id=str(rig.token.attempt_id),
        publication_fence=1,
        query_id=rendered.query_id,
        scope_sha256=rendered.scope_sha256,
        result_sha256=rendered.result_sha256,
        chart_sha256=rendered.chart_sha256,
        report_version=rendered.report_version,
        chart_version=rendered.chart_version,
        created_at=rendered.created_at,
        source=rendered.source,
        files=rig.files.descriptors(rendered, rig.token),
    )
    row = rig.row | {"status": "ready", "manifest": manifest.model_dump(mode="json")}
    row["manifest"]["files"][0]["name"] = name
    rig.store.read.return_value = row
    rig.service.files = Mock()
    with pytest.raises(ValidationError):
        anyio.run(rig.service.download, rig.result["query_id"], REPORT_ID, "html", rig.scope)
    rig.service.files.read_manifest.assert_not_called()
    rig.service.files.read.assert_not_called()


@pytest.mark.parametrize(
    "event", ["before_manifest", "after_reports_publish", "before_index_commit"]
)
def test_service_publication_fault_marks_failure_and_never_commits(service_rig, event):
    rig = service_rig

    def interrupt(name):
        if name == event:
            raise RuntimeError(PRIVATE)

    rig.service.hook = interrupt
    with pytest.raises(SemanticError) as error:
        anyio.run(rig.service.generate, rig.result["query_id"], rig.scope, UUID(KEY))
    assert error.value.status == 503
    assert PRIVATE not in error.value.message
    rig.store.fail.assert_called_once_with(rig.token, "report_generation_failed")
    rig.store.finish.assert_not_called()
