"""Local artifact publication tests use isolated directories on the configured D drive."""

import errno
import hashlib
import os
import subprocess
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from datapilot.reports import files as files_module
from datapilot.reports.files import ArtifactFiles
from datapilot.reports.models import (
    FILE_LIMITS,
    MEDIA_TYPES,
    VERSION,
    PublicationManifest,
    RenderedFile,
    RenderedReport,
    manifest_bytes,
)
from datapilot.semantic.errors import SemanticError


@pytest.fixture
def publication(tmp_path):
    files = ArtifactFiles(tmp_path)
    report_id, query_id, attempt_id = (str(uuid4()) for _ in range(3))
    token = SimpleNamespace(report_id=report_id, attempt_id=attempt_id, fence=1)
    source = {
        "catalog_version": "1.0.0",
        "catalog_sha256": "a" * 64,
        "step_ids": [],
        "plan_ids": [],
        "data_batch": None,
        "model_call_refs": [],
    }
    payloads = (
        RenderedFile(
            "html", "html", "reports", "report.html", b"<p>report</p>", MEDIA_TYPES["html"], "HTML"
        ),
        RenderedFile(
            "csv",
            "csv",
            "reports",
            "data.csv",
            b'\xef\xbb\xbf"value"\r\n',
            MEDIA_TYPES["csv"],
            "CSV",
        ),
        RenderedFile(
            "evidence",
            "evidence",
            "reports",
            "evidence.json",
            b'{"evidence":1}',
            MEDIA_TYPES["evidence"],
            "Evidence",
        ),
        RenderedFile(
            "charts",
            "charts",
            "charts",
            "charts.json",
            b'{"charts":[]}',
            MEDIA_TYPES["charts"],
            "Charts",
        ),
        RenderedFile(
            "svg-" + "b" * 64,
            "svg",
            "charts",
            "chart-" + "b" * 64 + ".svg",
            b'<svg xmlns="http://www.w3.org/2000/svg"/>',
            MEDIA_TYPES["svg"],
            "SVG",
        ),
    )
    rendered = RenderedReport(
        report_id,
        query_id,
        "a" * 64,
        "b" * 64,
        "c" * 64,
        VERSION,
        "datapilot-charts-1.0.0",
        "2026-10-26T00:00:00Z",
        source,
        payloads,
        (),
    )

    def manifest_for(value=rendered, claim=token):
        return PublicationManifest(
            report_id=value.report_id,
            attempt_id=claim.attempt_id,
            publication_fence=claim.fence,
            query_id=value.query_id,
            scope_sha256=value.scope_sha256,
            result_sha256=value.result_sha256,
            chart_sha256=value.chart_sha256,
            report_version=value.report_version,
            chart_version=value.chart_version,
            created_at=value.created_at,
            source=value.source,
            files=files.descriptors(value, claim),
        )

    manifest = manifest_for()
    raw = manifest_bytes(manifest)
    row = {
        "manifest": manifest.model_dump(mode="json"),
        "manifest_size": len(raw),
        "manifest_sha256": hashlib.sha256(raw).hexdigest(),
        "report_id": report_id,
        "attempt_id": attempt_id,
    }
    return SimpleNamespace(
        files=files,
        rendered=rendered,
        manifest=manifest,
        token=token,
        row=row,
        raw=raw,
        root=tmp_path,
        manifest_for=manifest_for,
    )


def reject(call, code="report_file_invalid", status=409):
    with pytest.raises(SemanticError) as caught:
        call()
    assert caught.value.code == code
    assert caught.value.status == status
    assert caught.value.details == {}
    assert "D:" not in caught.value.message and "C:" not in caught.value.message


def publish(value, **kwargs):
    value.files.publish(value.rendered, value.manifest, value.token, **kwargs)


def location(value, descriptor=None):
    descriptor = descriptor or value.manifest.files[0]
    return value.root / descriptor.storage / descriptor.relative_path


def test_exact_bytes_and_manifest_not_recursive(publication):
    value = publication
    events, renewals = [], []
    publish(value, renew=lambda: renewals.append(True), hook=events.append)
    for expected, descriptor in zip(value.rendered.files, value.manifest.files, strict=True):
        assert value.files.read(descriptor) == expected.content
        assert location(value, descriptor).read_bytes() == expected.content
    assert value.files.read_manifest(value.row) == value.raw
    assert b'"name":"manifest.json"' not in value.raw
    value.files.verify(value.manifest, value.row["manifest_sha256"], len(value.raw))
    assert len(renewals) == len(events)
    assert events.index("after_reports_publish") < events.index("after_charts_publish")
    assert events.index("after_charts_publish") < events.index("before_manifest")
    assert events[-1] == "after_manifest"
    for descriptor in value.manifest.files:
        assert descriptor.relative_path == (
            f"{value.rendered.report_id}/{value.token.attempt_id}/{descriptor.name}"
        )


@pytest.mark.parametrize(
    "fault",
    [
        "before_write",
        "after_write",
        "after_reports_publish",
        "after_charts_publish",
        "before_manifest",
        "after_manifest",
    ],
)
def test_interruption_retains_unindexed_attempt_and_new_attempt_is_independent(publication, fault):
    value = publication

    def interrupt(event):
        if event == fault:
            raise RuntimeError("simulated process interruption")

    with pytest.raises(RuntimeError, match="simulated"):
        publish(value, hook=interrupt)
    if fault != "after_manifest":
        reject(lambda: value.files.read_manifest(value.row))
    token = SimpleNamespace(report_id=value.token.report_id, attempt_id=str(uuid4()), fence=2)
    next_manifest = value.manifest_for(claim=token)
    value.files.publish(value.rendered, next_manifest, token)
    for descriptor in next_manifest.files:
        assert value.files.read(descriptor)


def test_second_publication_never_replaces_ready_bytes(publication):
    value = publication
    publish(value)
    previous = {
        file.relative_path: location(value, file).read_bytes() for file in value.manifest.files
    }
    reject(lambda: publish(value))
    assert {
        file.relative_path: location(value, file).read_bytes() for file in value.manifest.files
    } == previous
    assert value.files.read_manifest(value.row) == value.raw


def test_existing_empty_attempt_directory_is_not_overwritten(publication):
    value = publication
    destination = location(value).parent
    destination.mkdir(parents=True)
    reject(lambda: publish(value))
    assert list(destination.iterdir()) == []


@pytest.mark.parametrize("mutation", ["missing", "different", "shorter", "longer"])
def test_reads_fail_closed_for_missing_or_tampered_payload(publication, mutation):
    value = publication
    publish(value)
    path = location(value)
    raw = path.read_bytes()
    if mutation == "missing":
        path.unlink()
    else:
        path.write_bytes(
            {"different": b"x" * len(raw), "shorter": raw[:-1], "longer": raw + b"x"}[mutation]
        )
    reject(lambda: value.files.read(value.manifest.files[0]))
    reject(
        lambda: value.files.verify(
            value.manifest, value.row["manifest_sha256"], value.row["manifest_size"]
        )
    )


@pytest.mark.parametrize(
    "mutation",
    [
        "missing",
        "content",
        "db_hash",
        "db_size",
        "db_identity",
        "db_query",
        "db_fence",
        "db_bool_size",
    ],
)
def test_manifest_must_match_ready_database_and_is_never_repaired(publication, mutation):
    value = publication
    publish(value)
    path = location(value).parent / "manifest.json"
    if mutation == "missing":
        path.unlink()
    elif mutation == "content":
        path.write_bytes(b" " * len(value.raw))
    elif mutation == "db_hash":
        value.row["manifest_sha256"] = "0" * 64
    elif mutation == "db_size":
        value.row["manifest_size"] += 1
    elif mutation == "db_query":
        value.row["query_id"] = str(uuid4())
    elif mutation == "db_fence":
        value.row["fence"] = value.token.fence + 1
    elif mutation == "db_bool_size":
        value.row["manifest_size"] = True
    else:
        value.row["report_id"] = str(uuid4())
    reject(lambda: value.files.read_manifest(value.row))
    if mutation == "missing":
        assert not path.exists()


def test_descriptor_must_be_typed_and_revalidated(publication):
    value = publication
    publish(value)
    descriptor = value.manifest.files[0]
    reject(lambda: value.files.read(descriptor.model_dump()))
    reject(lambda: value.files.read(descriptor.model_copy(update={"storage": "secrets"})))


@pytest.mark.parametrize(
    "path",
    [
        "../../secrets/model-local.json",
        "/report.html",
        "C:/report.html",
        "D:/report.html",
        "../report.html",
        "a\\b\\report.html",
        "a/b/report.html:stream",
        "a//report.html",
        "a/./report.html",
        "a/../report.html",
        "a/b/report.html.",
        "a/b/CON",
    ],
)
def test_descriptor_path_escape_ads_device_and_noncanonical_components_rejected(publication, path):
    value = publication
    original = value.manifest.files[0]
    descriptor = original.model_copy(update={"relative_path": path})
    reject(lambda: value.files.read(descriptor))


@pytest.mark.parametrize(
    "field,value",
    [
        ("name", "manifest.json"),
        ("storage", "charts"),
        ("kind", "svg"),
        ("media_type", "text/plain"),
        ("file_id", "unknown"),
        ("size", True),
    ],
)
def test_descriptor_contract_rejects_forged_fixed_name_type_or_storage(publication, field, value):
    reject(
        lambda: publication.files.read(
            publication.manifest.files[0].model_copy(update={field: value})
        )
    )


def test_single_hardlink_is_required_for_payload_and_manifest(publication):
    value = publication
    publish(value)
    path = location(value)
    os.link(path, value.root / "extra-link")
    reject(lambda: value.files.read(value.manifest.files[0]))
    manifest = path.parent / "manifest.json"
    os.link(manifest, value.root / "extra-manifest-link")
    reject(lambda: value.files.read_manifest(value.row))


def symlink(link, target, *, directory=False):
    try:
        link.symlink_to(target, target_is_directory=directory)
    except OSError:
        pytest.skip("native symlink privilege unavailable")


def test_file_symlink_is_rejected_even_with_matching_bytes(publication):
    value = publication
    publish(value)
    path = location(value)
    target = value.root / "same-bytes"
    target.write_bytes(path.read_bytes())
    path.unlink()
    symlink(path, target)
    reject(lambda: value.files.read(value.manifest.files[0]))


@pytest.mark.parametrize("component", ["reports", "report", "attempt"])
def test_every_artifact_directory_component_rejects_symlink(publication, component):
    value = publication
    publish(value)
    path = {
        "reports": value.root / "reports",
        "report": location(value).parent.parent,
        "attempt": location(value).parent,
    }[component]
    moved = value.root / "moved"
    path.rename(moved)
    symlink(path, moved, directory=True)
    reject(lambda: value.files.read(value.manifest.files[0]))


def test_root_symlink_is_rejected(tmp_path):
    target = tmp_path / "real"
    target.mkdir()
    link = tmp_path / "root-link"
    symlink(link, target, directory=True)
    reject(lambda: ArtifactFiles(link), "report_filesystem_unavailable", 503)


@pytest.mark.skipif(os.name != "nt", reason="Windows junction behavior")
@pytest.mark.parametrize("component", ["reports", "report", "attempt"])
def test_every_artifact_directory_component_rejects_windows_junction(publication, component):
    value = publication
    publish(value)
    path = {
        "reports": value.root / "reports",
        "report": location(value).parent.parent,
        "attempt": location(value).parent,
    }[component]
    moved = value.root / "moved-junction-target"
    path.rename(moved)
    result = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(path), str(moved)], capture_output=True, check=False
    )
    assert result.returncode == 0
    reject(lambda: value.files.read(value.manifest.files[0]))


def test_staging_junction_cannot_redirect_writes(publication):
    value = publication
    root = value.root / "reports"
    root.mkdir()
    target = value.root / "outside"
    target.mkdir()
    link = root / ".staging"
    if os.name == "nt":
        result = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link), str(target)], capture_output=True, check=False
        )
        assert result.returncode == 0
    else:
        symlink(link, target, directory=True)
    reject(lambda: publish(value))
    assert list(target.iterdir()) == []


def test_read_rechecks_path_identity_after_descriptor_read(publication, monkeypatch):
    value = publication
    publish(value)
    path = location(value)
    original = os.fstat
    calls = 0

    def replace_during_read(fd):
        nonlocal calls
        calls += 1
        result = original(fd)
        if calls == 2:
            # POSIX permits replacement of an open file. Windows forbids it; a hardlink
            # adds an independently detectable post-read integrity failure there.
            os.link(path, value.root / "raced-link")
        return result

    monkeypatch.setattr(os, "fstat", replace_during_read)
    reject(lambda: value.files.read(value.manifest.files[0]))


@pytest.mark.parametrize("kind", ["html", "csv", "evidence", "charts", "svg"])
def test_each_payload_limit_is_enforced_before_write(publication, kind):
    value = publication
    payloads = tuple(
        replace(file, content=b"x" * (FILE_LIMITS[kind] + 1)) if file.kind == kind else file
        for file in value.rendered.files
    )
    oversized = replace(value.rendered, files=payloads)
    reject(lambda: value.files.descriptors(oversized, value.token))
    assert not (value.root / "reports").exists()


def test_total_and_file_count_limits_are_enforced(publication):
    value = publication
    payloads = tuple(
        replace(
            value.rendered.files[-1],
            file_id="svg-" + f"{index:064x}",
            name=f"chart-{index:064x}.svg",
            content=b"x" * 1024 * 1024,
        )
        for index in range(33)
    )
    oversized = replace(value.rendered, files=value.rendered.files[:4] + payloads)
    reject(lambda: value.files.descriptors(oversized, value.token))
    too_many = replace(
        value.rendered,
        files=value.rendered.files[:4]
        + tuple(
            replace(
                value.rendered.files[-1],
                file_id="svg-" + f"{index:064x}",
                name=f"chart-{index:064x}.svg",
            )
            for index in range(65)
        ),
    )
    reject(lambda: value.files.descriptors(too_many, value.token))


def test_manifest_token_mismatch_and_modified_frozen_model_are_rejected(publication):
    value = publication
    wrong = value.manifest.model_copy(update={"publication_fence": 2})
    reject(lambda: value.files.publish(value.rendered, wrong, value.token))
    wrong = value.manifest.model_copy(update={"attempt_id": "../outside"})
    reject(lambda: value.files.publish(value.rendered, wrong, value.token))


def test_filesystem_failures_are_redacted_and_distinct(publication, monkeypatch):
    value = publication
    publish(value)

    def denied(*args, **kwargs):
        raise PermissionError("private path and fake-secret must not reach API")

    monkeypatch.setattr(os, "open", denied)
    reject(lambda: value.files.read(value.manifest.files[0]), "report_filesystem_unavailable", 503)


@pytest.mark.skipif(os.name != "nt", reason="Windows local data drive policy")
def test_windows_artifact_root_is_absolute_d_drive(tmp_path):
    assert tmp_path.drive.upper() == "D:"
    reject(
        lambda: ArtifactFiles(Path("C:/temp/datapilot-artifact-test")),
        "report_filesystem_unavailable",
        503,
    )
    reject(lambda: ArtifactFiles(Path("relative")), "report_filesystem_unavailable", 503)


def unavailable_rename(source, destination):
    # Controlled unit fault; actual Linux shared-drive behavior is verified separately.
    raise files_module._DirectoryRenameUnavailable(errno.EINVAL, "unsupported flag")


def test_unsupported_no_replace_rename_falls_back_to_exact_verified_copies(
    publication, monkeypatch
):
    value = publication
    monkeypatch.setattr(files_module, "_rename_exclusive", unavailable_rename)
    events, renewals = [], []
    publish(value, hook=events.append, renew=lambda: renewals.append(True))
    value.files.verify(value.manifest, value.row["manifest_sha256"], len(value.raw))
    for item, descriptor in zip(value.rendered.files, value.manifest.files, strict=True):
        assert value.files.read(descriptor) == item.content
        stage = value.root / descriptor.storage / ".staging" / descriptor.relative_path
        assert stage.read_bytes() == item.content
    assert events.index("after_reports_publish") < events.index("after_charts_publish")
    assert events.index("after_charts_publish") < events.index("before_manifest")
    assert len(renewals) == len(events) + len(value.manifest.files)


def test_copy_fallback_never_enumerates_or_publishes_extra_stage_files(publication, monkeypatch):
    value = publication

    def unsupported(source, destination):
        (source / "not-in-manifest.txt").write_bytes(b"unindexed")
        unavailable_rename(source, destination)

    monkeypatch.setattr(files_module, "_rename_exclusive", unsupported)
    publish(value)
    for storage in ("reports", "charts"):
        attempt = value.root / storage / value.token.report_id / value.token.attempt_id
        assert not (attempt / "not-in-manifest.txt").exists()


@pytest.mark.parametrize("race", [False, True])
def test_copy_fallback_cannot_replace_existing_empty_attempt(publication, monkeypatch, race):
    value = publication
    destination = location(value).parent
    if not race:
        destination.mkdir(parents=True)

    def unsupported(source, target):
        if race:
            target.mkdir()
        unavailable_rename(source, target)

    monkeypatch.setattr(files_module, "_rename_exclusive", unsupported)
    reject(lambda: publish(value))
    assert list(destination.iterdir()) == []


def test_copy_fallback_partial_failure_stays_unindexed_and_never_replaces(publication, monkeypatch):
    value = publication
    monkeypatch.setattr(files_module, "_rename_exclusive", unavailable_rename)
    write = value.files._write

    def interrupt(directory, name, content):
        if ".staging" not in directory.parts and name == "data.csv":
            raise OSError(errno.EIO, "simulated copy interruption")
        return write(directory, name, content)

    monkeypatch.setattr(value.files, "_write", interrupt)
    reject(lambda: publish(value), "report_filesystem_unavailable", 503)
    original = location(value).read_bytes()
    assert original == value.rendered.files[0].content
    reject(lambda: value.files.read_manifest(value.row))
    monkeypatch.setattr(value.files, "_write", write)
    # The same attempt may not be retried over its existing stage or final files.
    with pytest.raises(SemanticError):
        publish(value)
    assert location(value).read_bytes() == original
    token = SimpleNamespace(report_id=value.token.report_id, attempt_id=str(uuid4()), fence=2)
    manifest = value.manifest_for(claim=token)
    value.files.publish(value.rendered, manifest, token)
    raw = manifest_bytes(manifest)
    value.files.verify(manifest, hashlib.sha256(raw).hexdigest(), len(raw))


@pytest.mark.parametrize("tamper", ["source", "destination"])
def test_copy_fallback_checks_actual_source_and_actual_destination(
    publication, monkeypatch, tamper
):
    value = publication
    write = value.files._write

    def unsupported(source, destination):
        if tamper == "source":
            path = source / "report.html"
            if path.exists():
                path.write_bytes(b"x" * path.stat().st_size)
        unavailable_rename(source, destination)

    def changed_copy(directory, name, content):
        write(directory, name, content)
        if tamper == "destination" and ".staging" not in directory.parts:
            (directory / name).write_bytes(b"x" * len(content))

    monkeypatch.setattr(files_module, "_rename_exclusive", unsupported)
    monkeypatch.setattr(value.files, "_write", changed_copy)
    reject(lambda: publish(value))
    reject(lambda: value.files.read_manifest(value.row))


def test_real_rename_io_errors_do_not_enable_copy_fallback(publication, monkeypatch):
    value = publication

    def failed(source, destination):
        raise OSError(errno.EACCES, "simulated native rename denied")

    monkeypatch.setattr(files_module, "_rename_exclusive", failed)
    reject(lambda: publish(value), "report_filesystem_unavailable", 503)
    assert not location(value).parent.exists()
