"""Bounded downloaded report checks; accepts content, never arbitrary file paths."""

import hashlib
import json

from datapilot.reports.models import MAX_TOTAL_BYTES, PublicationManifest
from datapilot.reports.render import render_report
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError


def _pointer(document, pointer):
    if not isinstance(pointer, str) or not pointer.startswith("/canonical_result/"):
        raise ValueError("numeric source must point into canonical result")
    current = document
    for part in pointer[1:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        current = current[int(part)] if isinstance(current, list) else current[part]
    return current


def evaluate_report(result, scope, report):
    """Check bytes, source links and deterministic numeric presentation, not prose quality."""
    try:
        if not isinstance(report, dict):
            return False
        manifest = PublicationManifest.model_validate(report["manifest"])
        files = report["files"]
        if not isinstance(files, dict) or set(files) != {f.file_id for f in manifest.files}:
            return False
        if any(not isinstance(content, str) for content in files.values()):
            return False
        encoded = {key: value.encode("utf-8") for key, value in files.items()}
        if sum(map(len, encoded.values())) > MAX_TOTAL_BYTES:
            return False
        for descriptor in manifest.files:
            content = encoded[descriptor.file_id]
            if (
                len(content) != descriptor.size
                or hashlib.sha256(content).hexdigest() != descriptor.sha256
            ):
                return False
        evidence = json.loads(files["evidence"])
        if report.get("evidence", evidence) != evidence:
            return False
        if (
            evidence["result_sha256"] != digest(result)
            or manifest.result_sha256 != digest(result)
            or manifest.scope_sha256 != digest(scope)
            or evidence["scope_sha256"] != digest(scope)
            or manifest.query_id != result["query_id"]
        ):
            return False
        index = evidence["numeric_index"]
        if not isinstance(index, list) or not index or len(index) > 20000:
            return False
        ids = [item["evidence_id"] for item in index]
        if len(set(ids)) != len(ids):
            return False
        for item in index:
            value = _pointer(evidence, item["source_path"])
            exact = str(value) if value is not None else None
            if (
                item["exact_value"] != exact
                or item["query_id"] != result["query_id"]
                or item["result_sha256"] != digest(result)
            ):
                return False
        # Re-render from this frozen result: includes HTML numeric text, CSV exact values,
        # chart mappings and SVG. This is presentation consistency, not an independent oracle.
        expected = render_report(
            result,
            scope,
            digest(result),
            report_id=manifest.report_id,
            created_at=manifest.created_at,
            report_version=manifest.report_version,
        )
        if (
            manifest.source.model_dump(mode="json") != expected.source
            or manifest.chart_sha256 != expected.chart_sha256
        ):
            return False
        return encoded == {item.file_id: item.content for item in expected.files}
    except (
        ValueError,
        TypeError,
        KeyError,
        IndexError,
        AttributeError,
        OverflowError,
        SemanticError,
    ):
        return False
