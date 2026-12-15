"""Private creation precedes writing; never follow links or reuse a run directory."""

import ctypes
import hashlib
import json
import os
import stat
from pathlib import Path


class BackupError(RuntimeError):
    """Only stable codes escape the CLI; subprocess/DB errors may contain secrets."""


def require(condition, code):
    if not condition:
        raise BackupError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str).encode()


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def checked_path(path, *, root=None, file=False):
    path = Path(path).absolute()
    require(path.resolve() == path, "linked_path_forbidden")
    if root is not None:
        require(path.is_relative_to(Path(root)), "path_outside_owned_root")
    for ancestor in (*reversed(path.parents), path):
        if ancestor.exists():
            meta = ancestor.lstat()
            require(
                not stat.S_ISLNK(meta.st_mode)
                and not getattr(meta, "st_file_attributes", 0) & 0x400,
                "reparse_point_forbidden",
            )
    if file:
        meta = path.stat()
        require(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1, "non_regular_file")
    return path


def private_directory(path):
    """Windows CreateDirectoryW applies protected DACL in the creating syscall.

    System, local administrators and the current token user are the only ACEs.
    Children inherit that restricted ACL, before any byte of secret is written.
    """
    path = checked_path(path)
    require(path.parent.is_dir(), "private_parent_missing")
    if os.name != "nt":
        path.mkdir(mode=0o700)
        require(stat.S_IMODE(path.stat().st_mode) == 0o700, "private_mode_failed")
        return path
    from ctypes import wintypes

    class Attributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.DWORD),
            ("descriptor", wintypes.LPVOID),
            ("inherit", wintypes.BOOL),
        ]

    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [wintypes.LPVOID]
    kernel.LocalFree.restype = wintypes.LPVOID
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    advapi.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_uint,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    token, length = wintypes.HANDLE(), wintypes.DWORD()
    require(
        advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)),
        "token_unavailable",
    )
    descriptor = wintypes.LPVOID()
    sid_text = wintypes.LPWSTR()
    try:
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(length))
        buffer = ctypes.create_string_buffer(length.value)
        require(
            advapi.GetTokenInformation(token, 1, buffer, length, ctypes.byref(length)),
            "token_user_unavailable",
        )
        sid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]
        advapi.ConvertSidToStringSidW.argtypes = [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]
        require(advapi.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)), "sid_unavailable")
        sddl = f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid_text.value})"
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.LPVOID),
            ctypes.POINTER(wintypes.DWORD),
        ]
        require(
            advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None
            ),
            "dacl_unavailable",
        )
        attributes = Attributes(ctypes.sizeof(Attributes), descriptor, False)
        kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(Attributes)]
        require(
            kernel.CreateDirectoryW(str(path), ctypes.byref(attributes)),
            "private_directory_create_failed",
        )
    finally:
        if descriptor:
            kernel.LocalFree(descriptor)
        if sid_text:
            kernel.LocalFree(sid_text)
        kernel.CloseHandle(token)
    return path


def write_json(path, value, *, replace=False):
    path = checked_path(path)
    pending = path.with_name(path.name + ".pending")
    with pending.open("xb") as target:
        target.write(canonical(value) + b"\n")
        target.flush()
        os.fsync(target.fileno())
    require(replace or not path.exists(), "owned_file_already_exists")
    if replace:
        os.replace(pending, path)
    else:
        # The directory is private and one writer owns the run, but use a no-
        # replace operation anyway. os.rename on POSIX could overwrite.
        if os.name == "nt":
            pending.rename(path)
        else:
            os.link(pending, path)
            pending.unlink()


def file_proof(path):
    path = checked_path(path, file=True)
    before = path.stat()
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        while block := source.read(1024 * 1024):
            checksum.update(block)
    after = path.stat()
    require(
        os.path.samestat(before, after)
        and before.st_size == after.st_size
        and before.st_mtime_ns == after.st_mtime_ns,
        "file_changed_during_read",
    )
    return {"bytes": after.st_size, "sha256": checksum.hexdigest()}


def tree_proof(root):
    root = checked_path(root)
    if not root.exists():
        return {}
    result = {}
    for path in sorted(root.rglob("*")):
        checked_path(path, root=root)
        if path.is_file():
            result[path.relative_to(root).as_posix()] = file_proof(path)
    return result


def copy_tree(source, target):
    """Copy a frozen tree exclusively, then compare both source and target."""
    expected = tree_proof(source)
    target.mkdir(mode=0o700)
    for name, proof in expected.items():
        origin = checked_path(source / name, root=source, file=True)
        destination = checked_path(target / name, root=target)
        destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with origin.open("rb") as incoming, destination.open("xb") as outgoing:
            while block := incoming.read(1024 * 1024):
                outgoing.write(block)
            outgoing.flush()
            os.fsync(outgoing.fileno())
        require(file_proof(destination) == proof, "copy_digest_mismatch")
    require(
        tree_proof(source) == expected and tree_proof(target) == expected,
        "source_changed_during_copy",
    )
    return expected
