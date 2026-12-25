# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""File locking, privacy and link checks that differ between Windows and POSIX.

Standard library only, so early start-up code can use it.
"""
from __future__ import annotations

from collections.abc import Collection
import errno
import os
from pathlib import Path
import stat

WINDOWS = os.name == "nt"
# Reparse tags with this bit redirect to another object (symbolic links,
# junctions, WSL links). Cloud-synchronised folders use tags without it.
_NAME_SURROGATE = 0x20000000
_RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"}


def apply_direct_hosts() -> None:
    """Reach the model router without the proxy of a Windows sandbox.

    The proxy refuses loopback addresses, and the sandbox starts every process
    with an empty NO_PROXY. NOCA_NO_PROXY comes from the host when it creates the
    sandbox; it lifts no restriction, because loopback is open there anyway.
    """
    hosts = os.environ.get("NOCA_NO_PROXY")
    if WINDOWS and hosts:
        os.environ["NO_PROXY"] = hosts


def reserved_name(name: str) -> bool:
    """Report names that Windows maps to a device or silently rewrites."""
    stem = name.split(".", 1)[0].rstrip(" ").upper()
    return (name.rstrip(" .") != name or stem in _RESERVED
            or (len(stem) == 4 and stem[:3] in {"COM", "LPT"} and stem[3].isdigit()))


def _redirects(info: os.stat_result) -> bool:
    if stat.S_ISLNK(info.st_mode):
        return True
    return bool(getattr(info, "st_file_attributes", 0) & 0x400
                and getattr(info, "st_reparse_tag", 0) & _NAME_SURROGATE)


def is_link(path: Path) -> bool:
    """Report symbolic links and Windows junctions, including dangling ones."""
    try:
        return _redirects(os.lstat(path))
    except (FileNotFoundError, NotADirectoryError):
        return False


def try_lock(handle) -> None:
    """Take an exclusive lock that ends with the handle, or raise BlockingIOError."""
    if not WINDOWS:
        import fcntl
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return
    import msvcrt
    # Windows locks byte ranges from the current position, past the end included.
    # Every process must therefore use the same offset.
    os.lseek(handle.fileno(), 0, os.SEEK_SET)
    try:
        msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EDEADLK):
            raise BlockingIOError(errno.EAGAIN, "file is locked") from None
        raise


def open_nofollow(path: Path) -> int:
    """Open an existing file for reading without following a final link."""
    if not WINDOWS:
        return os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | os.O_NONBLOCK)
    # Windows has no O_NOFOLLOW. Refuse a link first, then require the opened
    # object to be the one still at this path, which catches a swap in between.
    if is_link(path):
        raise OSError(errno.ELOOP, "path is a link")
    descriptor = os.open(path, os.O_RDONLY | os.O_BINARY)
    try:
        current = os.lstat(path)
        if _redirects(current) or not os.path.samestat(current, os.fstat(descriptor)):
            raise OSError(errno.ELOOP, "path changed while opening")
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def rename_no_replace(source: Path, destination: Path) -> None:
    """Rename a file or directory, failing atomically if the destination exists."""
    if WINDOWS:
        os.rename(source, destination)  # MoveFileExW without MOVEFILE_REPLACE_EXISTING.
        return
    import ctypes
    # Unlike rename(), RENAME_NOREPLACE also protects directory destinations
    # from a concurrent creation between check and commit.
    libc = ctypes.CDLL(None, use_errno=True)
    function = getattr(libc, "renameat2", None)
    if function is None:
        raise NotImplementedError("atomic no-overwrite rename")
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    if function(-100, os.fsencode(source), -100, os.fsencode(destination), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def private_descriptor(descriptor: int) -> bool:
    """Report whether only this user (and the system) can reach an open file."""
    if not WINDOWS:
        info = os.fstat(descriptor)
        return info.st_uid == os.getuid() and not info.st_mode & 0o077
    import msvcrt
    return _private_handle(msvcrt.get_osfhandle(descriptor))


def private_directory(path: Path, also: Collection[str | None] = ()) -> bool:
    """Report whether path is a real directory that only this user can reach.

    On Windows, `also` names further identities that may appear in its access list.
    """
    info = os.lstat(path)
    if not stat.S_ISDIR(info.st_mode) or _redirects(info):
        return False
    if not WINDOWS:
        return info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o700
    api = _api()
    # READ_CONTROL; share all; OPEN_EXISTING; BACKUP_SEMANTICS | OPEN_REPARSE_POINT.
    handle = api.kernel32.CreateFileW(str(path), 0x20000, 7, None, 3, 0x02200000, None)
    if handle in (None, api.invalid_handle):
        return False
    try:
        return _private_handle(handle, also)
    finally:
        api.kernel32.CloseHandle(handle)


def _private_handle(handle: int, also: Collection[str | None] = ()) -> bool:
    """Check the owner and access list of a Windows file handle; unknown means no.

    Administrators and the system can take over any file, so their usual entries
    do not widen access.
    """
    try:
        owner, entries = _access(handle)
        trusted = {_current_user(), "S-1-5-18", "S-1-5-32-544"}
    except OSError:
        return False
    if owner not in trusted or entries is None:  # No list grants everyone access.
        return False
    for kind, flags, sid in entries:
        if flags & 0x08 or kind == 1:  # Inherit-only and deny entries grant nothing.
            continue
        # S-1-3-4 is the owner, checked above; Python's 0o700 mkdir uses it.
        if kind != 0 or sid not in trusted | {"S-1-3-4", *also}:
            return False
    return True


def _access(handle: int):
    """Return the owner and the (type, flags, SID) entries of a file handle."""
    import ctypes
    from ctypes import wintypes
    api = _api()
    owner, acl, descriptor = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT; OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION.
    code = api.advapi32.GetSecurityInfo(handle, 1, 5, ctypes.byref(owner), None,
                                       ctypes.byref(acl), None, ctypes.byref(descriptor))
    if code:
        raise ctypes.WinError(code)
    try:
        if not acl:
            return _sid(owner), None
        count = ctypes.cast(acl.value + 4, ctypes.POINTER(wintypes.WORD)).contents.value  # ACL.AceCount
        entries = []
        for index in range(count):
            entry = ctypes.c_void_p()
            if not api.advapi32.GetAce(acl, index, ctypes.byref(entry)):
                raise ctypes.WinError(ctypes.get_last_error())
            kind, flags = ctypes.string_at(entry, 2)
            # Only the two plain entry types keep their SID at this offset.
            entries.append((kind, flags, _sid(ctypes.c_void_p(entry.value + 8)) if kind in (0, 1) else None))
        return _sid(owner), entries
    finally:
        api.kernel32.LocalFree(descriptor)


def _current_user() -> str:
    import ctypes
    from ctypes import wintypes
    api = _api()
    token = wintypes.HANDLE()
    if not api.advapi32.OpenProcessToken(api.kernel32.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        api.advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not api.advapi32.GetTokenInformation(token, 1, buffer, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        return _sid(ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents)
    finally:
        api.kernel32.CloseHandle(token)


def _sid(pointer) -> str:
    import ctypes
    from ctypes import wintypes
    api = _api()
    text = wintypes.LPWSTR()
    if not api.advapi32.ConvertSidToStringSidW(pointer, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return text.value
    finally:
        api.kernel32.LocalFree(text)


class _Api:
    def __init__(self):
        import ctypes
        from ctypes import wintypes
        pointer, dword, handle = ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE
        self.kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self.advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self.invalid_handle = pointer(-1).value
        for library, name, result, arguments in (
            (self.kernel32, "CreateFileW", handle,
             [wintypes.LPCWSTR, dword, dword, pointer, dword, dword, handle]),
            (self.kernel32, "CloseHandle", wintypes.BOOL, [handle]),
            (self.kernel32, "GetCurrentProcess", handle, []),
            (self.kernel32, "LocalFree", pointer, [pointer]),
            (self.advapi32, "GetSecurityInfo", dword,
             [handle, ctypes.c_int, dword, pointer, pointer, pointer, pointer, pointer]),
            (self.advapi32, "GetAce", wintypes.BOOL, [pointer, dword, pointer]),
            (self.advapi32, "OpenProcessToken", wintypes.BOOL, [handle, dword, pointer]),
            (self.advapi32, "GetTokenInformation", wintypes.BOOL,
             [handle, ctypes.c_int, pointer, dword, pointer]),
            (self.advapi32, "ConvertSidToStringSidW", wintypes.BOOL, [pointer, pointer]),
        ):
            function = getattr(library, name)
            function.restype, function.argtypes = result, arguments


_loaded: _Api | None = None


def _api() -> _Api:
    global _loaded
    if _loaded is None:
        _loaded = _Api()
    return _loaded
