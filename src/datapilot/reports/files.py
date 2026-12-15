"""Immutable, bounded report publication on the configured local data drive.

The API supplies descriptors from a validated publication index, never request paths.
Directory ACLs are trusted: these checks detect links and common replacement races,
but do not claim to sandbox a malicious local process swapping ancestor directories.
Interrupted attempts remain unindexed; this module never recursively deletes them.
"""

import ctypes
import errno
import hashlib
import os
import stat
import sys
from uuid import UUID

from pydantic import ValidationError

from datapilot.recovery.crypto import _root
from datapilot.reports.models import (
    MAX_FILES,
    MAX_MANIFEST_BYTES,
    MAX_TOTAL_BYTES,
    FileDescriptor,
    PublicationManifest,
    manifest_bytes,
)
from datapilot.semantic.errors import SemanticError


def _invalid():
    return SemanticError("report_file_invalid", "报告文件缺失或完整性校验失败", status=409)


def _unavailable():
    return SemanticError("report_filesystem_unavailable", "报告文件存储暂不可用", status=503)


def _uuid(value):
    if not isinstance(value, (str, UUID)):
        raise ValueError
    canonical = str(UUID(str(value)))
    if str(value) != canonical:
        raise ValueError
    return canonical


def _manifest(value):
    if isinstance(value, PublicationManifest):
        value = value.model_dump(mode="json")
    return PublicationManifest.model_validate(value)


def _linked(path, metadata):
    return (
        stat.S_ISLNK(metadata.st_mode)
        or bool(getattr(metadata, "st_file_attributes", 0) & 0x400)
        or path.is_symlink()
        or path.is_junction()
    )


def _directories(path, *, create=False):
    """Check every existing ancestor, including ancestors of the configured root."""
    for current in (*reversed(path.parents), path):
        try:
            metadata = current.lstat()
        except FileNotFoundError:
            if not create:
                raise
            try:
                current.mkdir(mode=0o700)
            except FileExistsError:
                pass
            metadata = current.lstat()
        if _linked(current, metadata) or not stat.S_ISDIR(metadata.st_mode):
            raise ValueError
        if current.resolve(strict=True) != current:
            raise ValueError


def _regular(path):
    metadata = path.lstat()
    if (
        _linked(path, metadata)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_nlink != 1
        or path.resolve(strict=True) != path
    ):
        raise ValueError
    return metadata


def _same(left, right):
    return (
        os.path.samestat(left, right)
        and left.st_size == right.st_size
        and left.st_mtime_ns == right.st_mtime_ns
        and right.st_nlink == 1
        and stat.S_ISREG(right.st_mode)
    )


def _sync_directory(path):
    # Windows fsync supports files, not directory handles opened by os.open.
    if os.name != "nt":
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)


class _DirectoryRenameUnavailable(OSError):
    """Only an unsupported Linux no-replace primitive permits bounded copying."""


def _rename_exclusive(source, destination):
    """Never let POSIX rename replace an existing empty attempt directory."""
    if os.name == "nt":
        os.rename(source, destination)
    elif sys.platform.startswith("linux"):
        library = ctypes.CDLL(None, use_errno=True)
        rename = getattr(library, "renameat2", None)
        if rename is None:
            raise _DirectoryRenameUnavailable(errno.ENOSYS, "exclusive rename unavailable")
        rename.argtypes = [
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint,
        ]
        rename.restype = ctypes.c_int
        if rename(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
            error = ctypes.get_errno()
            if error in {errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP}:
                raise _DirectoryRenameUnavailable(error, "exclusive rename unavailable")
            raise OSError(error, "exclusive directory publication failed")
    else:
        raise OSError("exclusive directory publication unavailable")


class ArtifactFiles:
    def __init__(self, data_dir):
        try:
            self.data_dir = _root(data_dir)
            _directories(self.data_dir, create=True)
        except (OSError, ValueError):
            raise _unavailable() from None

    def _directory(self, storage, *parts, create=False):
        if storage not in {"reports", "charts"}:
            raise ValueError
        if any(
            not isinstance(part, str)
            or part in {"", ".", ".."}
            or any(character in part for character in "/\\:")
            for part in parts
        ):
            raise ValueError
        # _root also enforces D: on Windows and rejects roots resolving elsewhere.
        _root(self.data_dir)
        directory = self.data_dir.joinpath(storage, *parts)
        if not directory.is_relative_to(self.data_dir / storage):
            raise ValueError
        _directories(directory, create=create)
        return directory

    def descriptors(self, rendered, token):
        try:
            report_id, attempt_id = _uuid(token.report_id), _uuid(token.attempt_id)
            if rendered.report_id != report_id or not 4 <= len(rendered.files) <= MAX_FILES:
                raise ValueError
            output = []
            for item in rendered.files:
                if type(item.content) is not bytes:
                    raise ValueError
                output.append(
                    FileDescriptor(
                        file_id=item.file_id,
                        kind=item.kind,
                        storage=item.storage,
                        name=item.name,
                        relative_path=f"{report_id}/{attempt_id}/{item.name}",
                        sha256=hashlib.sha256(item.content).hexdigest(),
                        size=len(item.content),
                        media_type=item.media_type,
                    ).model_dump(mode="json")
                )
            if (
                len({item["file_id"] for item in output}) != len(output)
                or not {"html", "csv", "evidence", "charts"} <= {item["file_id"] for item in output}
                or sum(item["size"] for item in output) > MAX_TOTAL_BYTES
            ):
                raise ValueError
            return output
        except (ValueError, TypeError, AttributeError, ValidationError):
            raise _invalid() from None

    def _write(self, directory, name, content):
        _directories(directory)
        path = directory / name
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags, 0o600), "wb") as destination:
            metadata = os.fstat(destination.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
                raise ValueError
            destination.write(content)
            destination.flush()
            os.fsync(destination.fileno())
            written = os.fstat(destination.fileno())
            _directories(directory)
            if not _same(written, _regular(path)) or written.st_size != len(content):
                raise ValueError
        _sync_directory(directory)

    def _publish_directory(self, storage, report_id, attempt_id, descriptors, *, renew=None):
        source = self._directory(storage, ".staging", report_id, attempt_id)
        parent = self._directory(storage, report_id)
        destination = parent / attempt_id
        if os.path.lexists(destination):
            raise ValueError
        try:
            _rename_exclusive(source, destination)
        except _DirectoryRenameUnavailable:
            # Docker Desktop's Windows shared drive can reject renameat2 flags.
            # mkdir reserves the entire fresh attempt exclusively. Partial copies
            # stay unindexed: ready is committed only after the manifest verifies.
            try:
                destination.mkdir(mode=0o700, exist_ok=False)
            except FileExistsError:
                raise ValueError from None
            self._directory(storage, report_id, attempt_id)
            for descriptor in descriptors:
                if descriptor.storage != storage:
                    raise ValueError from None
                if renew is not None:
                    renew()
                raw = self._read(
                    storage,
                    f".staging/{report_id}/{attempt_id}/{descriptor.name}",
                    descriptor.size,
                    descriptor.sha256,
                    descriptor.size,
                )
                self._write(destination, descriptor.name, raw)
                # Verify the actual copied file, including its single-link identity.
                self.read(descriptor)
            self._directory(storage, ".staging", report_id, attempt_id)
        self._directory(storage, report_id, attempt_id)
        _sync_directory(parent)

    def publish(self, rendered, manifest, token, *, renew=None, hook=None):
        """Publish a fresh attempt only. Hooks and lease callbacks run synchronously."""
        try:
            parsed = _manifest(manifest)
            expected = self.descriptors(rendered, token)
            fence = getattr(token, "fence", getattr(token, "publication_fence", None))
            if (
                [item.model_dump(mode="json") for item in parsed.files] != expected
                or parsed.report_id != _uuid(token.report_id)
                or parsed.attempt_id != _uuid(token.attempt_id)
                or parsed.publication_fence != fence
                or any(
                    getattr(parsed, name) != getattr(rendered, name)
                    for name in (
                        "query_id",
                        "scope_sha256",
                        "result_sha256",
                        "chart_sha256",
                        "report_version",
                        "chart_version",
                        "created_at",
                    )
                )
                or parsed.source.model_dump(mode="json") != rendered.source
            ):
                raise ValueError
            raw_manifest = manifest_bytes(parsed)
            report_id, attempt_id = parsed.report_id, parsed.attempt_id

            def checkpoint(event):
                if renew is not None:
                    renew()
                if hook is not None:
                    hook(event)

            stages = {}
            for storage in ("reports", "charts"):
                parent = self._directory(storage, ".staging", report_id, create=True)
                self._directory(storage, report_id, create=True)
                stage = parent / attempt_id
                stage.mkdir(mode=0o700, exist_ok=False)
                _directories(stage)
                stages[storage] = stage
            for item in rendered.files:
                checkpoint("before_write")
                self._write(stages[item.storage], item.name, item.content)
                checkpoint("after_write")
            for storage in ("reports", "charts"):
                checkpoint(f"before_{storage}_publish")
                self._publish_directory(
                    storage,
                    report_id,
                    attempt_id,
                    tuple(item for item in parsed.files if item.storage == storage),
                    renew=renew,
                )
                checkpoint(f"after_{storage}_publish")
            checkpoint("before_manifest")
            self._write(
                self._directory("reports", report_id, attempt_id), "manifest.json", raw_manifest
            )
            checkpoint("after_manifest")
        except SemanticError:
            raise
        except (ValueError, TypeError, AttributeError, ValidationError):
            raise _invalid() from None
        except OSError:
            raise _unavailable() from None

    def _read(self, storage, relative, size, digest, limit):
        parts = relative.split("/")
        directory = self._directory(storage, *parts[:-1])
        path = directory / parts[-1]
        metadata = _regular(path)
        if metadata.st_size != size or not 0 < size <= limit:
            raise ValueError
        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        with os.fdopen(os.open(path, flags), "rb") as source:
            before = os.fstat(source.fileno())
            if not _same(metadata, before):
                raise ValueError
            raw = source.read(limit + 1)
            after = os.fstat(source.fileno())
            self._directory(storage, *parts[:-1])
            if (
                not _same(before, after)
                or not _same(after, _regular(path))
                or len(raw) != size
                or hashlib.sha256(raw).hexdigest() != digest
            ):
                raise ValueError
            return raw

    def read(self, descriptor: FileDescriptor) -> bytes:
        try:
            if not isinstance(descriptor, FileDescriptor):
                raise ValueError
            # Revalidate even frozen model_construct()/model_copy() inputs.
            parsed = FileDescriptor.model_validate(descriptor.model_dump(mode="json"))
            return self._read(
                parsed.storage, parsed.relative_path, parsed.size, parsed.sha256, parsed.size
            )
        except (FileNotFoundError, ValueError, TypeError, AttributeError, ValidationError):
            raise _invalid() from None
        except OSError:
            raise _unavailable() from None

    def read_manifest(self, reportrow) -> bytes:
        try:
            manifest = _manifest(reportrow["manifest"])
            raw = manifest_bytes(manifest)
            expected_size = reportrow["manifest_size"]
            expected_sha = reportrow["manifest_sha256"]
            if (
                type(expected_size) is not int
                or len(raw) != expected_size
                or hashlib.sha256(raw).hexdigest() != expected_sha
                or (
                    "report_id" in reportrow and _uuid(reportrow["report_id"]) != manifest.report_id
                )
                or (
                    "attempt_id" in reportrow
                    and _uuid(reportrow["attempt_id"]) != manifest.attempt_id
                )
                or any(
                    name in reportrow and str(reportrow[name]) != getattr(manifest, name)
                    for name in (
                        "query_id",
                        "scope_sha256",
                        "result_sha256",
                        "chart_sha256",
                        "report_version",
                        "chart_version",
                    )
                )
                or ("fence" in reportrow and reportrow["fence"] != manifest.publication_fence)
            ):
                raise ValueError
            stored = self._read(
                "reports",
                f"{manifest.report_id}/{manifest.attempt_id}/manifest.json",
                expected_size,
                expected_sha,
                MAX_MANIFEST_BYTES,
            )
            if stored != raw:
                raise ValueError
            return stored
        except (
            KeyError,
            FileNotFoundError,
            ValueError,
            TypeError,
            AttributeError,
            ValidationError,
        ):
            raise _invalid() from None
        except OSError:
            raise _unavailable() from None

    def verify(self, manifest, manifest_sha, size) -> None:
        try:
            parsed = _manifest(manifest)
            self.read_manifest(
                {"manifest": parsed, "manifest_sha256": manifest_sha, "manifest_size": size}
            )
            for descriptor in parsed.files:
                self.read(descriptor)
        except (ValueError, TypeError, AttributeError, ValidationError) as error:
            if isinstance(error, SemanticError):
                raise
            raise _invalid() from None
