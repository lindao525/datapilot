"""Bounded localhost runtime Redis clients and fixed private credential paths.

Construction performs no network IO. Runtime resources never use password-bearing
URLs, the queue credentials, or the recovery encryption key. The MCP bootstrap
sets DATAPILOT_RUNTIME_ROLE=cache, limiting this helper to its designated role.
This process guard is defense in depth; it is not an OS sandbox.
"""

import ctypes
import os
import re
import stat

import redis
from cryptography.fernet import Fernet
from redis.backoff import NoBackoff
from redis.retry import Retry
from sqlalchemy.engine import make_url

from datapilot.deployment.network import redis_endpoint
from datapilot.recovery.crypto import _key, _private_path, _read_private, _root
from datapilot.semantic.errors import SemanticError

_ROLES = {
    "cache": ("datapilot_cache", "redis-cache-password.txt"),
    "governance": ("datapilot_governance", "redis-governance-password.txt"),
    "ops": ("datapilot_runtime_ops", "redis-runtime-ops-password.txt"),
}
_PREFIXES = {"cache": "query-cache", "governance": "governance"}
_PASSWORD = re.compile(r"[A-Za-z0-9_-]{48,128}\Z")


def _unavailable():
    return SemanticError(
        "runtime_credentials_unavailable", "运行资源凭据缺失、无效或存储不安全", status=503
    )


def _role(role):
    if role not in _ROLES or os.environ.get("DATAPILOT_RUNTIME_ROLE", role) != role:
        raise _unavailable()
    return _ROLES[role]


def _windows_api():
    """Use native Windows ACLs without ownership changes or child processes."""
    from ctypes import wintypes as wt

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = (
        (adv.OpenProcessToken, [wt.HANDLE, wt.DWORD, ctypes.POINTER(wt.HANDLE)], wt.BOOL),
        (
            adv.GetTokenInformation,
            [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.DWORD)],
            wt.BOOL,
        ),
        (adv.ConvertSidToStringSidW, [wt.LPVOID, ctypes.POINTER(wt.LPWSTR)], wt.BOOL),
        (
            adv.ConvertStringSecurityDescriptorToSecurityDescriptorW,
            [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(wt.LPVOID), wt.LPVOID],
            wt.BOOL,
        ),
        (
            adv.GetNamedSecurityInfoW,
            [
                wt.LPWSTR,
                ctypes.c_int,
                wt.DWORD,
                wt.LPVOID,
                wt.LPVOID,
                ctypes.POINTER(wt.LPVOID),
                wt.LPVOID,
                ctypes.POINTER(wt.LPVOID),
            ],
            wt.DWORD,
        ),
        (
            adv.GetSecurityDescriptorControl,
            [wt.LPVOID, ctypes.POINTER(wt.WORD), ctypes.POINTER(wt.DWORD)],
            wt.BOOL,
        ),
        (adv.GetAclInformation, [wt.LPVOID, wt.LPVOID, wt.DWORD, ctypes.c_int], wt.BOOL),
        (adv.GetAce, [wt.LPVOID, wt.DWORD, ctypes.POINTER(wt.LPVOID)], wt.BOOL),
        (adv.EqualSid, [wt.LPVOID, wt.LPVOID], wt.BOOL),
        (kernel.GetCurrentProcess, [], wt.HANDLE),
        (kernel.CloseHandle, [wt.HANDLE], wt.BOOL),
        (kernel.LocalFree, [wt.LPVOID], wt.LPVOID),
        (
            kernel.CreateFileW,
            [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID, wt.DWORD, wt.DWORD, wt.HANDLE],
            wt.HANDLE,
        ),
    )
    for function, args, result in signatures:
        function.argtypes, function.restype = args, result
    return adv, kernel, wt


def _operator_sid(adv, kernel, wt):
    token = wt.HANDLE()
    if not adv.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ValueError
    try:
        size = wt.DWORD()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not adv.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ValueError
        sid = ctypes.cast(buffer, ctypes.POINTER(wt.LPVOID))[0]
        return buffer, sid  # Keep the buffer alive while using its SID pointer.
    finally:
        kernel.CloseHandle(token)


def _validate_private_file(path):
    """Reject existing public files; never repair or replace their permissions."""
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
        raise ValueError
    if os.name != "nt":
        if stat.S_IMODE(metadata.st_mode) != 0o600 or metadata.st_uid != os.getuid():
            raise ValueError
        return
    adv, kernel, wt = _windows_api()
    token_buffer, sid = _operator_sid(adv, kernel, wt)
    dacl, descriptor = wt.LPVOID(), wt.LPVOID()
    if adv.GetNamedSecurityInfoW(
        str(path), 1, 4, None, None, ctypes.byref(dacl), None, ctypes.byref(descriptor)
    ):
        raise ValueError
    try:
        control, revision = wt.WORD(), wt.DWORD()
        info = (wt.DWORD * 3)()
        ace = wt.LPVOID()
        if (
            not adv.GetSecurityDescriptorControl(
                descriptor, ctypes.byref(control), ctypes.byref(revision)
            )
            or not control.value & 0x1000  # SE_DACL_PROTECTED
            or not dacl
            or not adv.GetAclInformation(dacl, info, ctypes.sizeof(info), 2)
            or info[0] != 1
            or not adv.GetAce(dacl, 0, ctypes.byref(ace))
        ):
            raise ValueError
        # ACCESS_ALLOWED_ACE: header(4), access mask(4), SID(variable).
        if (
            ctypes.c_ubyte.from_address(ace.value).value != 0
            or ctypes.c_ubyte.from_address(ace.value + 1).value != 0
            or wt.DWORD.from_address(ace.value + 4).value != 0x1F01FF
            or not adv.EqualSid(ace.value + 8, sid)
        ):
            raise ValueError
    finally:
        kernel.LocalFree(descriptor)
    del token_buffer


def _write_private_new(path, raw):
    """Exclusive creation, private from the instant plaintext is written."""
    if os.name == "nt":
        import msvcrt

        adv, kernel, wt = _windows_api()
        token_buffer, sid = _operator_sid(adv, kernel, wt)
        sid_text, descriptor = wt.LPWSTR(), wt.LPVOID()

        class SecurityAttributes(ctypes.Structure):
            _fields_ = [("length", wt.DWORD), ("descriptor", wt.LPVOID), ("inherit", wt.BOOL)]

        try:
            if not adv.ConvertSidToStringSidW(sid, ctypes.byref(sid_text)):
                raise ValueError
            if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                f"D:P(A;;FA;;;{sid_text.value})", 1, ctypes.byref(descriptor), None
            ):
                raise ValueError
            attributes = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
            handle = kernel.CreateFileW(
                str(path), 0x40000000, 0, ctypes.byref(attributes), 1, 0x80, None
            )
            if handle == wt.HANDLE(-1).value:
                if ctypes.get_last_error() in (80, 183):
                    raise FileExistsError
                raise ValueError
            try:
                fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except Exception:
                kernel.CloseHandle(handle)
                raise
        finally:
            if sid_text:
                kernel.LocalFree(sid_text)
            if descriptor:
                kernel.LocalFree(descriptor)
            del token_buffer
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    _validate_private_file(path)


def _read_runtime_file(settings, name, *, limit):
    allowed = {filename: role for role, (_, filename) in _ROLES.items()}
    allowed["query-cache.key"] = "cache"
    if name not in allowed:
        raise _unavailable()
    _role(allowed[name])
    path = _private_path(_root(settings.data_dir), name)
    _validate_private_file(path)
    return _read_private(path, limit=limit)


def load_password(settings, *, role="cache"):
    try:
        _, name = _role(role)
        password = _read_runtime_file(settings, name, limit=128).decode("ascii")
        if _PASSWORD.fullmatch(password) is None:
            raise ValueError
        return password
    except Exception:
        raise _unavailable() from None


def load_cache_key(settings):
    try:
        _role("cache")
        raw = _read_runtime_file(settings, "query-cache.key", limit=44)
        _key(raw)
        return raw
    except Exception:
        raise _unavailable() from None


def new_client(settings, *, role="cache"):
    """Return a no-retry, DB0 client with finite connect and operation timeouts."""
    try:
        username, _ = _role(role)
        host, port = redis_endpoint(settings, runtime=True)
        return redis.Redis(
            host=host,
            port=port,
            db=0,
            username=username,
            password=load_password(settings, role=role),
            decode_responses=False,
            socket_connect_timeout=0.3,
            socket_timeout=0.3,
            retry=Retry(NoBackoff(), 0),
            retry_on_timeout=False,
            max_connections=8,
            client_name=f"datapilot-runtime-{role}",
            health_check_interval=0,
        )
    except Exception:
        raise _unavailable() from None


def database_name(settings, *, analytics=True):
    """Namespace comes from trusted connection settings, never request parameters."""
    try:
        value = getattr(settings, "analytics_database_url", None) if analytics else None
        value = value or settings.database_url
        url = make_url(value.get_secret_value())
        if (
            url.drivername != "postgresql+psycopg"
            or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,62}", url.database or "") is None
        ):
            raise ValueError
        return url.database
    except Exception:
        raise SemanticError(
            "runtime_namespace_unavailable", "运行资源数据库命名空间无效", status=503
        ) from None


def namespace(settings, *, role="cache", analytics=True):
    _role(role)
    if role not in _PREFIXES:
        raise _unavailable()
    return f"datapilot:{_PREFIXES[role]}:v1:{database_name(settings, analytics=analytics)}:"


def generate_cache_key():
    """Preparation-only entropy source; never returns the recovery key."""
    return Fernet.generate_key()
