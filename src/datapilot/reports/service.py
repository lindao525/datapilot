"""Publish derived files without reopening analysis or invoking a model/tool."""

import hashlib

import anyio

from datapilot.charts import build_charts
from datapilot.charts.models import VERSION as CHART_VERSION
from datapilot.observability import get_recorder
from datapilot.reports.files import ArtifactFiles
from datapilot.reports.models import VERSION, PublicationManifest, manifest_bytes
from datapilot.reports.render import csp_for_version, render_report
from datapilot.reports.store import ReportStore
from datapilot.semantic.catalog import digest
from datapilot.semantic.errors import SemanticError
from datapilot.tasks.reader import TaskReader


class ReportService:
    def __init__(self, settings, engine, *, store=None, files=None, renderer=None, hook=None):
        self.settings, self.engine = settings, engine
        self.store = store or ReportStore(engine)
        self.files = files or ArtifactFiles(settings.data_dir)
        self.renderer, self.hook = renderer or render_report, hook

    def _event(self, event):
        if self.hook is not None:
            self.hook(event)

    @staticmethod
    def _dto(row):
        query_id, report_id = str(row["query_id"]), str(row["report_id"])
        download_prefix = f"/api/v1/tasks/{query_id}/reports/{report_id}/files/"
        output = {
            "report_id": report_id,
            "query_id": query_id,
            "status": row["status"],
            "code": row["code"],
            "report_version": row["report_version"],
            "chart_version": row["chart_version"],
            "result_sha256": row["result_sha256"],
            "chart_sha256": row["chart_sha256"],
            "created_at": row["created_at"].isoformat(),
            "finished_at": row["finished_at"].isoformat() if row["finished_at"] else None,
            "manifest_sha256": row["manifest_sha256"],
            "files": [],
        }
        if row["status"] == "ready":
            manifest = PublicationManifest.model_validate(row["manifest"])
            entries = [item.model_dump(mode="json") for item in manifest.files]
            entries.append(
                {
                    "file_id": "manifest",
                    "kind": "manifest",
                    "name": "manifest.json",
                    "size": row["manifest_size"],
                    "sha256": row["manifest_sha256"],
                    "media_type": "application/json",
                }
            )
            output["files"] = [
                {
                    key: item[key]
                    for key in ("file_id", "kind", "name", "size", "sha256", "media_type")
                }
                | {"download_url": download_prefix + item["file_id"]}
                for item in entries
            ]
        return output

    async def generate(self, query_id, scope, idempotency_key):
        # A request is not a background queue. Its bounded local publication is
        # joined before cancellation can abandon the database/file commit point.
        return await anyio.to_thread.run_sync(self._generate, query_id, scope, idempotency_key)

    def _generate(self, query_id, scope, idempotency_key):
        snapshot = TaskReader(self.engine).snapshot(query_id, scope)
        job, result = snapshot["job"], snapshot["result"]
        if job["status"] != "completed" or result is None or result.get("status") != "completed":
            raise SemanticError(
                "report_source_not_completed", "当前任务没有可发布的完成结果", status=409
            )
        if result.get("query_id") != str(query_id) or digest(result) != job["result_sha256"]:
            raise SemanticError("report_source_integrity", "报告来源完整性校验失败", status=409)
        charts = build_charts(result, scope, job["result_sha256"])
        chart_sha = digest(charts)
        request_sha = digest(
            {
                "query_id": str(query_id),
                "result_sha256": job["result_sha256"],
                "chart_sha256": chart_sha,
                "report_version": VERSION,
                "chart_version": CHART_VERSION,
                "formats": "complete_bundle_v1",
            }
        )
        claimed = self.store.begin(
            query_id,
            scope,
            idempotency_key,
            report_version=VERSION,
            chart_version=CHART_VERSION,
            chart_sha256=chart_sha,
            request_sha256=request_sha,
        )
        row = claimed["row"]
        if claimed["action"] == "ready":
            self.files.verify(row["manifest"], row["manifest_sha256"], row["manifest_size"])
            return self._dto(row)
        if claimed["action"] == "busy":
            return self._dto(row)
        token = claimed["token"]
        try:
            with get_recorder(self.engine, query_id, scope).span(
                "report", "report_publish", report_id=row["report_id"]
            ):
                if row["result_sha256"] != job["result_sha256"]:
                    raise SemanticError("report_source_integrity", "生成期间来源已变化", status=409)
                rendered = self.renderer(
                    result,
                    scope,
                    job["result_sha256"],
                    report_id=str(row["report_id"]),
                    created_at=row["created_at"].isoformat(),
                )
                if rendered.chart_sha256 != chart_sha:
                    raise SemanticError("report_source_integrity", "图表来源摘要不一致", status=409)
                manifest = PublicationManifest(
                    report_id=rendered.report_id,
                    query_id=rendered.query_id,
                    attempt_id=str(token.attempt_id),
                    publication_fence=token.fence,
                    scope_sha256=rendered.scope_sha256,
                    result_sha256=rendered.result_sha256,
                    chart_sha256=rendered.chart_sha256,
                    report_version=rendered.report_version,
                    chart_version=rendered.chart_version,
                    created_at=rendered.created_at,
                    source=rendered.source,
                    files=self.files.descriptors(rendered, token),
                )
                raw = manifest_bytes(manifest)
                manifest_sha = hashlib.sha256(raw).hexdigest()
                self.files.publish(
                    rendered,
                    manifest,
                    token,
                    renew=lambda: self.store.renew(token),
                    hook=self._event,
                )
                self.files.verify(manifest, manifest_sha, len(raw))
                self._event("before_index_commit")
                row = self.store.finish(token, scope, manifest, manifest_sha, len(raw))
                self._event("after_index_commit")
                return self._dto(row)
        except Exception as error:
            code = error.code if isinstance(error, SemanticError) else "report_generation_failed"
            try:
                self.store.fail(token, code)
            except Exception:
                pass
            if isinstance(error, SemanticError):
                raise
            raise SemanticError(
                "report_generation_failed",
                "报告未完成发布，请核对记录后重试",
                status=503,
                details={"report_id": str(token.report_id)},
            ) from None

    async def list(self, query_id, scope):
        rows = await anyio.to_thread.run_sync(self.store.list, query_id, scope)
        # The bounded index query omits the potentially large manifest. Hydrate
        # each selected version through the same scoped, read-only source gate.
        items = []
        for row in rows:
            full = await anyio.to_thread.run_sync(
                self.store.read, row["report_id"], query_id, scope
            )
            items.append(self._dto(full))
        return {"items": items}

    async def read(self, query_id, report_id, scope):
        row = await anyio.to_thread.run_sync(self.store.read, report_id, query_id, scope)
        return self._dto(row)

    async def download(self, query_id, report_id, file_id, scope):
        return await anyio.to_thread.run_sync(self._download, query_id, report_id, file_id, scope)

    def _download(self, query_id, report_id, file_id, scope):
        row = self.store.read(report_id, query_id, scope)
        if row["status"] != "ready":
            raise SemanticError("report_not_ready", "报告尚未完成发布", status=409)
        manifest = PublicationManifest.model_validate(row["manifest"])
        raw_manifest = self.files.read_manifest(row)
        policy = csp_for_version(manifest.report_version)
        if file_id == "manifest":
            return raw_manifest, "application/json", "manifest.json", policy
        entry = next((file for file in manifest.files if file.file_id == file_id), None)
        if entry is None:
            raise SemanticError("report_file_not_found", "未找到可下载的报告文件", status=404)
        return self.files.read(entry), entry.media_type, entry.name, policy
