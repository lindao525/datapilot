"""Offline validation plus explicitly selected PostgreSQL publication scenarios."""

import hashlib
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import UTC, date, datetime, timedelta
from threading import Barrier
from uuid import uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.exc import DBAPIError
from test_postgres import postgres as postgres

from datapilot.persistence.schema_queries import query_runs
from datapilot.persistence.schema_recovery import analysis_jobs
from datapilot.persistence.schema_reports import report_artifacts as reports
from datapilot.persistence.schema_tasks import task_dispatches
from datapilot.reports.models import CSV_POLICY, MEDIA_TYPES, PublicationManifest, canonical_bytes
from datapilot.reports.store import (
    MAX_MANIFEST_BYTES,
    ClaimToken,
    ReportStore,
    _id,
    _manifest,
    _token,
)
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.semantic.models import TrustedScope

REPORT_VERSION = "datapilot-report-1.0.0"
CHART_VERSION = "datapilot-charts-1.0.0"


def encoded(manifest):
    raw = canonical_bytes(manifest)
    return hashlib.sha256(raw).hexdigest(), len(raw)


def manifest_for(token):
    files = []
    for file_id, kind, storage, name in (
        ("html", "html", "reports", "report.html"),
        ("csv", "csv", "reports", "data.csv"),
        ("evidence", "evidence", "reports", "evidence.json"),
        ("charts", "charts", "charts", "charts.json"),
        ("svg-" + "f" * 64, "svg", "charts", "chart-" + "f" * 64 + ".svg"),
    ):
        files.append(
            {
                "file_id": file_id,
                "kind": kind,
                "storage": storage,
                "name": name,
                "relative_path": f"{token.report_id}/{token.attempt_id}/{name}",
                "sha256": "a" * 64,
                "size": 100,
                "media_type": MEDIA_TYPES[kind],
            }
        )
    return {
        **{
            key: str(getattr(token, key))
            for key in (
                "report_id",
                "attempt_id",
                "query_id",
                "scope_sha256",
                "result_sha256",
                "chart_sha256",
                "report_version",
                "chart_version",
            )
        },
        "publication_fence": token.fence,
        "created_at": "2026-10-26T00:00:00Z",
        "source": {
            "catalog_version": "retail-metrics-1.0.0",
            "catalog_sha256": "a" * 64,
            "step_ids": [],
            "plan_ids": [],
            "data_batch": None,
            "model_call_refs": [],
        },
        "csv_policy": dict(CSV_POLICY),
        "files": files,
    }


def sample_token():
    return ClaimToken(
        uuid4(),
        uuid4(),
        "unit-owner",
        "org_reference",
        "a" * 64,
        "b" * 64,
        "c" * 64,
        REPORT_VERSION,
        CHART_VERSION,
        uuid4(),
        1,
        datetime.now(UTC) + timedelta(seconds=60),
    )


@pytest.mark.parametrize("value", [None, 1, True, "not-a-uuid", "", {}, []])
def test_invalid_report_ids_have_safe_errors(value):
    with pytest.raises(SemanticError) as caught:
        _id(value)
    assert caught.value.code == "report_invalid_input"
    assert caught.value.status == 422
    assert caught.value.details == {}


@pytest.mark.parametrize(
    "path",
    [
        "../report.html",
        "/report.html",
        "C:/report.html",
        "a\\report.html",
        "a//report.html",
        "./a",
        "a/../report.html",
        "a/report.html:stream",
        "//server/share",
        "a/NUL.txt",
        "a/com1",
        "a/withspace ",
        "a/a\x00b",
        "a/a?b",
    ],
)
def test_manifest_paths_reject_host_and_windows_special_names(path):
    manifest = manifest_for(sample_token())
    manifest["files"][0]["relative_path"] = path
    with pytest.raises(SemanticError) as caught:
        _manifest(manifest, *encoded(manifest))
    assert caught.value.code == "report_manifest_invalid"


def test_manifest_canonical_utf8_digest_and_copy():
    manifest = manifest_for(sample_token())
    manifest["source"]["catalog_version"] = "模拟指标目录"
    sha, size = encoded(manifest)
    result = _manifest(manifest, sha, size)
    assert result == manifest
    assert result == PublicationManifest.model_validate(manifest).model_dump(mode="json")
    assert any(len(item["file_id"]) == 68 for item in result["files"])
    manifest["files"][0]["size"] = 200
    assert result["files"][0]["size"] == 100


@pytest.mark.parametrize(
    "mutation",
    [
        "sha",
        "size",
        "bool_size",
        "nan",
        "deep",
        "huge",
        "self",
        "duplicate",
        "path",
        "extra_type",
        "bad_storage",
        "negative_file_size",
    ],
)
def test_manifest_rejects_invalid_and_recursive_publication_metadata(mutation):
    manifest = manifest_for(sample_token())
    sha, size = encoded(manifest)
    if mutation == "sha":
        sha = "0" * 64
    elif mutation == "size":
        size += 1
    elif mutation == "bool_size":
        size = True
    elif mutation == "nan":
        manifest["bad"] = float("nan")
    elif mutation == "deep":
        manifest["bad"] = nested = {}
        for _ in range(34):
            nested["x"] = {}
            nested = nested["x"]
    elif mutation == "huge":
        manifest["bad"] = "a" * MAX_MANIFEST_BYTES
    elif mutation == "self":
        manifest["files"][0].update(name="manifest.json", relative_path="a/manifest.json")
    elif mutation == "duplicate":
        manifest["files"].append(deepcopy(manifest["files"][0]))
    elif mutation == "path":
        manifest["files"][0]["relative_path"] = "../report.html"
    elif mutation == "extra_type":
        manifest["bad"] = object()
    elif mutation == "bad_storage":
        manifest["files"][0]["storage"] = "secrets"
    elif mutation == "negative_file_size":
        manifest["files"][0]["size"] = -1
    if mutation not in {"sha", "size", "bool_size", "nan", "extra_type"}:
        sha, size = encoded(manifest)
    with pytest.raises(SemanticError) as caught:
        _manifest(manifest, sha, size)
    assert caught.value.code == "report_manifest_invalid"


def test_claim_token_is_frozen_and_validated():
    from dataclasses import FrozenInstanceError, replace

    token = sample_token()
    assert _token(token) is token
    with pytest.raises(FrozenInstanceError):
        token.fence = 2
    for invalid in (
        {},
        replace(token, fence=True),
        replace(token, lease_until=datetime.now()),
        replace(token, report_version="../../bad"),
        replace(token, result_sha256="bad"),
    ):
        with pytest.raises(SemanticError) as caught:
            _token(invalid)
        assert caught.value.code == "report_invalid_input"


@pytest.mark.parametrize("mutation", ["attempt_id", "publication_fence"])
def test_finish_requires_exact_publication_attempt_before_opening_database(gateway_scope, mutation):
    from dataclasses import replace

    token = replace(
        sample_token(),
        principal_id=gateway_scope.principal_id,
        org_id=gateway_scope.org_id,
        scope_sha256=digest(gateway_scope),
    )
    manifest = manifest_for(token)
    if mutation == "attempt_id":
        manifest["attempt_id"] = str(uuid4())
        for file in manifest["files"]:
            file["relative_path"] = f"{token.report_id}/{manifest['attempt_id']}/{file['name']}"
    else:
        manifest["publication_fence"] = token.fence + 1
    # This is a valid publication protocol object, but not for this claimant.
    PublicationManifest.model_validate(manifest)
    with pytest.raises(SemanticError) as caught:
        ReportStore(None).finish(token, gateway_scope, manifest, *encoded(manifest))
    assert caught.value.code == "report_manifest_invalid"


def _seed(
    postgres, *, scope=None, result_status="completed", job_status="completed", dispatch=True
):
    scope = scope or TrustedScope(
        principal_id="report-" + uuid4().hex,
        label="模拟报告",
        org_id="org_reference",
        metric_ids=frozenset({"net_sales"}),
        dimension_ids=frozenset({"channel"}),
    )
    query_id, now = uuid4(), datetime.now(UTC)
    result = {"query_id": str(query_id), "status": result_status, "answer": {"value": "-123"}}
    with postgres["engines"]["owner"].begin() as connection:
        connection.execute(
            sa.insert(query_runs).values(
                query_id=query_id,
                principal_id=scope.principal_id,
                org_id=scope.org_id,
                scope_sha256=digest(scope),
                request_sha256="a" * 64,
                mode="intent",
                reference_date=date(2026, 9, 30),
                status=result_status,
                started_at=now,
                finished_at=now,
                result=result,
            )
        )
        connection.execute(
            sa.insert(analysis_jobs).values(
                query_id=query_id,
                principal_id=scope.principal_id,
                org_id=scope.org_id,
                scope_sha256=digest(scope),
                request_sha256="a" * 64,
                idem_sha256=digest(str(uuid4())),
                binding_sha256=digest({}),
                binding={},
                encrypted_body="unit-test-not-a-secret",
                limits={},
                data_version=0,
                status=job_status,
                created_at=now,
                deadline=now + timedelta(seconds=240),
                result_sha256=digest(result),
            )
        )
        if dispatch:
            connection.execute(
                sa.insert(task_dispatches).values(
                    dispatch_id=uuid4(),
                    query_id=query_id,
                    generation=1,
                    status="done",
                    available_at=now,
                    publish_after=now,
                    created_at=now,
                    updated_at=now,
                    finished_at=now,
                )
            )
    return query_id, scope


def _begin(store, query_id, scope, key=None, **changes):
    args = {
        "report_version": REPORT_VERSION,
        "chart_version": CHART_VERSION,
        "chart_sha256": "c" * 64,
        "request_sha256": "d" * 64,
        **changes,
    }
    return store.begin(query_id, scope, key or uuid4(), **args)


def _finish(store, claimed, scope):
    manifest = manifest_for(claimed["token"])
    return store.finish(claimed["token"], scope, manifest, *encoded(manifest))


def verify_report_store_integration(postgres):
    """Root may call against its already migrated isolated fixture, without reset."""
    store = ReportStore(postgres["engines"]["app"])
    query_id, scope = _seed(postgres)
    key, barrier = uuid4(), Barrier(2)

    def contender():
        barrier.wait(timeout=5)
        return _begin(store, query_id, scope, key)

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(contender) for _ in range(2)]
        outcomes = [future.result(timeout=15) for future in futures]
    assert sorted(item["action"] for item in outcomes) == ["busy", "claimed"]
    first = next(item for item in outcomes if item["action"] == "claimed")
    assert store.renew(first["token"]) >= first["token"].lease_until
    # Expired attempt files could still exist, but its token cannot publish.
    with postgres["engines"]["owner"].begin() as connection:
        connection.execute(
            sa.update(reports)
            .where(reports.c.report_id == first["token"].report_id)
            .values(lease_until=datetime.now(UTC) - timedelta(seconds=1))
        )
    second = _begin(store, query_id, scope, key)
    assert second["action"] == "claimed"
    assert second["token"].fence == 2
    assert second["token"].attempt_id != first["token"].attempt_id
    assert not store.fail(first["token"], "report_render_failed")
    with pytest.raises(SemanticError) as caught:
        _finish(store, first, scope)
    assert caught.value.code == "report_lease_lost"
    ready = _finish(store, second, scope)
    assert ready["status"] == "ready"
    assert _begin(store, query_id, scope, key)["action"] == "ready"
    assert not store.fail(second["token"], "report_render_failed")
    assert store.read(ready["report_id"], query_id, scope)["manifest"] == ready["manifest"]
    listing = store.list(query_id, scope)
    assert listing[0]["report_id"] == ready["report_id"]
    assert "manifest" not in listing[0]
    fresh = _begin(store, query_id, scope)
    assert fresh["token"].report_id != ready["report_id"]
    return {
        "concurrent_claim": True,
        "stale_fence": True,
        "expired_recovery": True,
        "ready_reuse": True,
        "fresh_key": True,
        "report_id": str(ready["report_id"]),
    }


@pytest.mark.postgres
def test_publication_concurrent_claim_expiry_fencing_and_ready_idempotency(postgres):
    assert verify_report_store_integration(postgres)["concurrent_claim"]


@pytest.mark.postgres
def test_publication_scopes_idempotency_conflicts_and_source_gates(postgres):
    store = ReportStore(postgres["engines"]["app"])
    query_id, scope = _seed(postgres)
    key = uuid4()
    claimed = _begin(store, query_id, scope, key)
    for changed in (
        {"request_sha256": "e" * 64},
        {"chart_sha256": "e" * 64},
        {"report_version": "v2"},
        {"chart_version": "v2"},
    ):
        with pytest.raises(SemanticError) as caught:
            _begin(store, query_id, scope, key, **changed)
        assert caught.value.code == "report_idempotency_conflict"
    restricted = scope.model_copy(update={"dimension_ids": frozenset()})
    with pytest.raises(SemanticError) as caught:
        _begin(store, query_id, restricted, key)
    assert caught.value.code == "report_idempotency_conflict"
    for hidden in (
        restricted,
        scope.model_copy(update={"principal_id": "foreign"}),
        scope.model_copy(update={"org_id": "foreign"}),
    ):
        for operation in (
            lambda s=hidden: store.read(claimed["token"].report_id, query_id, s),
            lambda s=hidden: store.list(query_id, s),
        ):
            with pytest.raises(SemanticError) as caught:
                operation()
            assert caught.value.code == "report_not_found"
    other_query, _ = _seed(postgres, scope=scope)
    with pytest.raises(SemanticError) as caught:
        _begin(store, other_query, scope, key)
    assert caught.value.code == "report_idempotency_conflict"
    for status in ("clarification_required", "failed", "cancelled"):
        bad_query, bad_scope = _seed(postgres, result_status=status)
        with pytest.raises(SemanticError) as caught:
            _begin(store, bad_query, bad_scope)
        assert caught.value.code == "report_source_not_completed"
    no_dispatch, no_scope = _seed(postgres, dispatch=False)
    with pytest.raises(SemanticError) as caught:
        _begin(store, no_dispatch, no_scope)
    assert caught.value.code == "report_not_found"


@pytest.mark.postgres
def test_same_key_retry_cap_and_manifest_binding(postgres):
    store = ReportStore(postgres["engines"]["app"])
    query_id, scope = _seed(postgres)
    key = uuid4()
    for attempt in range(1, 4):
        claimed = _begin(store, query_id, scope, key)
        assert claimed["row"]["attempt_count"] == attempt
        manifest = manifest_for(claimed["token"])
        manifest["query_id"] = str(uuid4())
        with pytest.raises(SemanticError) as caught:
            store.finish(claimed["token"], scope, manifest, *encoded(manifest))
        assert caught.value.code == "report_manifest_invalid"
        assert store.fail(claimed["token"], "report_render_failed")
    with pytest.raises(SemanticError) as caught:
        _begin(store, query_id, scope, key)
    assert caught.value.code == "report_attempt_limit"
    assert _begin(store, query_id, scope)["action"] == "claimed"


@pytest.mark.postgres
def test_ready_report_is_database_immutable_and_role_permissions_are_minimal(postgres):
    store = ReportStore(postgres["engines"]["app"])
    query_id, scope = _seed(postgres)
    ready = _finish(store, _begin(store, query_id, scope), scope)
    report_id = ready["report_id"]
    for role in ("app", "owner"):
        for change in (
            {"code": "report_changed"},
            {"status": "failed"},
            {"manifest": ready["manifest"]},
            {"request_sha256": "f" * 64},
        ):
            with pytest.raises(DBAPIError), postgres["engines"][role].begin() as connection:
                connection.execute(
                    sa.update(reports).where(reports.c.report_id == report_id).values(**change)
                )
    for role in ("reader", "ingest"):
        with pytest.raises(DBAPIError), postgres["engines"][role].begin() as connection:
            connection.execute(sa.select(reports))
    with pytest.raises(DBAPIError), postgres["engines"]["app"].begin() as connection:
        connection.execute(sa.delete(reports).where(reports.c.report_id == report_id))
    with postgres["engines"]["owner"].connect() as connection:
        assert (
            connection.scalar(
                sa.text(
                    "SELECT count(*) FROM information_schema.table_privileges "
                    "WHERE table_schema='platform' AND table_name='report_artifacts' "
                    "AND grantee='PUBLIC'"
                )
            )
            == 0
        )


@pytest.mark.postgres
def test_source_digest_rechecked_for_begin_finish_and_download(postgres):
    store = ReportStore(postgres["engines"]["app"])
    query_id, scope = _seed(postgres)
    claimed = _begin(store, query_id, scope)
    with postgres["engines"]["owner"].begin() as connection:
        connection.execute(
            sa.update(analysis_jobs)
            .where(analysis_jobs.c.query_id == query_id)
            .values(result_sha256="f" * 64)
        )
    for operation in (
        lambda: _begin(store, query_id, scope),
        lambda: _finish(store, claimed, scope),
        lambda: store.read(claimed["token"].report_id, query_id, scope),
    ):
        with pytest.raises(SemanticError) as caught:
            operation()
        assert caught.value.code == "report_source_integrity"
