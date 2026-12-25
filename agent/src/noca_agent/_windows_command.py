# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Run one task command on Windows with writes limited to the task folder.

The agent starts this file as a supervisor. The supervisor starts the command
with a write-restricted copy of its own token: Windows then allows a write only
where the access list also names one of the token's restricting identities. One
of them exists for this task only, and only the task folder names it.

A job object holds the command and everything it starts. Windows ends the job when
the supervisor ends, whatever the reason.

This module deliberately depends only on the standard library.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import functools
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

MODIFY = "0x1301bf"  # Read, write, execute and delete, but not change the access list.
EVERYONE = "S-1-1-0"

_kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
_advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
_POINTER, _DWORD, _HANDLE, _TEXT = ctypes.c_void_p, wintypes.DWORD, wintypes.HANDLE, wintypes.LPCWSTR


class _SidEntry(ctypes.Structure):
    _fields_ = [("sid", _POINTER), ("attributes", _DWORD)]


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", _DWORD), ("descriptor", _POINTER), ("inherit", wintypes.BOOL)]


class _StartupInfo(ctypes.Structure):
    _fields_ = [("size", _DWORD), ("reserved", _POINTER), ("desktop", _POINTER), ("title", _POINTER),
                *((name, _DWORD) for name in ("x", "y", "width", "height", "columns", "rows", "fill", "flags")),
                ("show", wintypes.WORD), ("reserved_size", wintypes.WORD), ("reserved_data", _POINTER),
                ("stdin", _HANDLE), ("stdout", _HANDLE), ("stderr", _HANDLE), ("attributes", _POINTER)]


class _ProcessInfo(ctypes.Structure):
    _fields_ = [("process", _HANDLE), ("thread", _HANDLE), ("process_id", _DWORD), ("thread_id", _DWORD)]


class _JobLimits(ctypes.Structure):  # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    _fields_ = [("times", ctypes.c_int64 * 2), ("flags", _DWORD), ("sizes", ctypes.c_size_t * 2),
                ("active", _DWORD), ("affinity", ctypes.c_size_t), ("classes", _DWORD * 2),
                ("counters", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]


for _library, _name, _result, _arguments in (
    (_kernel32, "AssignProcessToJobObject", wintypes.BOOL, [_HANDLE, _HANDLE]),
    (_kernel32, "CreateDirectoryW", wintypes.BOOL, [_TEXT, _POINTER]),
    (_kernel32, "CreateJobObjectW", _HANDLE, [_POINTER, _TEXT]),
    (_kernel32, "ExitProcess", None, [_DWORD]),
    (_kernel32, "GetCurrentProcess", _HANDLE, []),
    (_kernel32, "GetExitCodeProcess", wintypes.BOOL, [_HANDLE, _POINTER]),
    (_kernel32, "InitializeProcThreadAttributeList", wintypes.BOOL, [_POINTER, _DWORD, _DWORD, _POINTER]),
    (_kernel32, "OpenProcess", _HANDLE, [_DWORD, wintypes.BOOL, _DWORD]),
    (_kernel32, "SetHandleInformation", wintypes.BOOL, [_HANDLE, _DWORD, _DWORD]),
    (_kernel32, "SetInformationJobObject", wintypes.BOOL, [_HANDLE, ctypes.c_int, _POINTER, _DWORD]),
    (_kernel32, "TerminateJobObject", wintypes.BOOL, [_HANDLE, wintypes.UINT]),
    (_kernel32, "UpdateProcThreadAttribute", wintypes.BOOL,
     [_POINTER, _DWORD, ctypes.c_size_t, _POINTER, ctypes.c_size_t, _POINTER, _POINTER]),
    (_kernel32, "WaitForMultipleObjects", _DWORD, [_DWORD, _POINTER, wintypes.BOOL, _DWORD]),
    (_advapi32, "ConvertSidToStringSidW", wintypes.BOOL, [_POINTER, _POINTER]),
    (_advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
     [_TEXT, _DWORD, _POINTER, _POINTER]),
    (_advapi32, "ConvertStringSidToSidW", wintypes.BOOL, [_TEXT, _POINTER]),
    (_advapi32, "CreateProcessAsUserW", wintypes.BOOL,
     [_HANDLE, _TEXT, wintypes.LPWSTR, _POINTER, _POINTER, wintypes.BOOL, _DWORD, _POINTER, _TEXT, _POINTER, _POINTER]),
    (_advapi32, "CreateRestrictedToken", wintypes.BOOL,
     [_HANDLE, _DWORD, _DWORD, _POINTER, _DWORD, _POINTER, _DWORD, _POINTER, _POINTER]),
    (_advapi32, "GetSecurityDescriptorDacl", wintypes.BOOL, [_POINTER, _POINTER, _POINTER, _POINTER]),
    (_advapi32, "GetTokenInformation", wintypes.BOOL, [_HANDLE, ctypes.c_int, _POINTER, _DWORD, _POINTER]),
    (_advapi32, "OpenProcessToken", wintypes.BOOL, [_HANDLE, _DWORD, _POINTER]),
    (_advapi32, "SetTokenInformation", wintypes.BOOL, [_HANDLE, ctypes.c_int, _POINTER, _DWORD]),
):
    _function = getattr(_library, _name)
    _function.restype, _function.argtypes = _result, _arguments


def _check(value, stage: str):
    if not value:
        error = ctypes.WinError(ctypes.get_last_error())
        raise OSError(error.errno, f"{stage}: {error.strerror}", None, error.winerror)
    return value


# The few strings and descriptors that Windows allocates below live until this
# process ends; the agent itself makes them once per task.
def _sid_text(sid) -> str:
    text = wintypes.LPWSTR()
    _check(_advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)), "read an identity")
    return text.value


def _descriptor(sddl: str) -> ctypes.c_void_p:
    descriptor = _POINTER()
    _check(_advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(descriptor), None),
           "build an access list")
    return descriptor


def _open_token() -> wintypes.HANDLE:
    token = _HANDLE()
    # ASSIGN_PRIMARY | DUPLICATE | QUERY | ADJUST_DEFAULT
    _check(_advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x8B, ctypes.byref(token)), "open the token")
    return token


def _token_information(token, kind: int):
    size = _DWORD()
    _advapi32.GetTokenInformation(token, kind, None, 0, ctypes.byref(size))
    buffer = ctypes.create_string_buffer(max(size.value, 8))
    _check(_advapi32.GetTokenInformation(token, kind, buffer, size, ctypes.byref(size)), "read the token")
    return buffer


def _token_groups(token, kind: int) -> list[tuple[str, int]]:
    buffer = _token_information(token, kind)
    count = _DWORD.from_buffer(buffer).value
    entries = (_SidEntry * count).from_buffer(buffer, ctypes.alignment(_SidEntry)) if count else ()
    return [(_sid_text(entry.sid), entry.attributes) for entry in entries]


@functools.cache
def identities() -> tuple[str, str | None]:
    """Return this user and, inside an MXC sandbox, the sandbox's own identity."""
    token, names = _open_token(), []
    for kind in (1, 31):  # TokenUser, TokenAppContainerSid
        buffer = _token_information(token, kind)  # The identity lies in this buffer.
        sid = _POINTER.from_buffer(buffer).value
        names.append(_sid_text(sid) if sid else None)
    return names[0], names[1]


def task_identity(root: str | os.PathLike) -> str:
    """Name the identity that only the command of this task folder carries.

    It belongs to no account. Knowing it is useless: a process can restrict its
    own token further, but cannot gain an identity.
    """
    digest = hashlib.sha256(os.path.normcase(os.fspath(root)).encode()).digest()
    return "S-1-5-21-" + "-".join(str(int.from_bytes(digest[at:at + 4], "little")) for at in range(0, 16, 4))


def create_folder(root: Path) -> None:
    """Create the task folder with its access list; a sandbox cannot change one later."""
    user, package = identities()
    entries = [("FA", user), (MODIFY, task_identity(root))]
    if package:
        # MXC opens most files for the sandbox on its behalf, but not for a
        # restricted token, so the folder has to name the sandbox itself.
        entries.append((MODIFY, package))
    descriptor = _descriptor("D:P" + "".join(f"(A;OICI;{rights};;;{sid})" for rights, sid in entries))
    attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor.value, False)
    if not _kernel32.CreateDirectoryW(os.fspath(root), ctypes.byref(attributes)) and ctypes.get_last_error() != 183:
        raise ctypes.WinError(ctypes.get_last_error())  # 183: it exists; the caller checks its access list.


def _restricted_token(root: str) -> wintypes.HANDLE:
    token, restricted = _open_token(), _HANDLE()
    logon = [sid for sid, attributes in _token_groups(token, 2) if attributes & 0xC0000000 == 0xC0000000]
    # Everyone and the logon session cover devices such as NUL and the console.
    names = [task_identity(root), EVERYONE, *logon]
    entries = (_SidEntry * len(names))()
    for entry, name in zip(entries, names):
        sid = _POINTER()
        _check(_advapi32.ConvertStringSidToSidW(name, ctypes.byref(sid)), "read an identity")
        entry.sid = sid
    # DISABLE_MAX_PRIVILEGE | WRITE_RESTRICTED
    _check(_advapi32.CreateRestrictedToken(token, 0x9, 0, None, 0, None, len(names), entries, ctypes.byref(restricted)),
           "restrict the token")
    # The command must be able to open the pipes and processes that it creates.
    user, package = identities()
    owners = [user, "S-1-5-18", names[0], *([package] if package else [])]
    descriptor = _descriptor("D:" + "".join(f"(A;;GA;;;{sid})" for sid in owners))
    present, acl, defaulted = wintypes.BOOL(), _POINTER(), wintypes.BOOL()
    _check(_advapi32.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(acl),
                                               ctypes.byref(defaulted)), "build an access list")
    _check(_advapi32.SetTokenInformation(restricted, 6, ctypes.byref(acl), ctypes.sizeof(acl)), "set the token defaults")
    return restricted


def _create_job() -> int:
    job = _check(_kernel32.CreateJobObjectW(None, None), "create a job")
    limits = _JobLimits(flags=0x2000)  # KILL_ON_JOB_CLOSE; without BREAKAWAY nothing can leave.
    _check(_kernel32.SetInformationJobObject(job, 9, ctypes.byref(limits), ctypes.sizeof(limits)), "limit the job")
    return job


def _start(root: str, arguments: list[str], job: int) -> _ProcessInfo:
    import msvcrt
    token = _restricted_token(root)
    streams = (_HANDLE * 3)(*(msvcrt.get_osfhandle(number) for number in range(3)))
    for stream in streams:
        _check(_kernel32.SetHandleInformation(stream, 1, 1), "share a stream")
    jobs, size = (_HANDLE * 1)(job), ctypes.c_size_t()
    _kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
    attributes = ctypes.create_string_buffer(size.value)
    _check(_kernel32.InitializeProcThreadAttributeList(attributes, 2, 0, ctypes.byref(size)), "prepare the start")
    # The process gets only its three streams, and is in the job from the first moment.
    for kind, values in ((0x20002, streams), (0x2000D, jobs)):
        _check(_kernel32.UpdateProcThreadAttribute(attributes, 0, kind, values, ctypes.sizeof(values), None, None),
               "prepare the start")
    startup = _StartupInfo(size=ctypes.sizeof(_StartupInfo), flags=0x100, stdin=streams[0], stdout=streams[1],
                           stderr=streams[2], attributes=ctypes.addressof(attributes))
    process = _ProcessInfo()
    # EXTENDED_STARTUPINFO_PRESENT. The command shares the supervisor's console: a
    # restricted program cannot open a new one, and would fail to start.
    _check(_advapi32.CreateProcessAsUserW(token, None, ctypes.create_unicode_buffer(subprocess.list2cmdline(arguments)),
                                          None, None, True, 0x80000, None, root, ctypes.byref(startup),
                                          ctypes.byref(process)), "start the command")
    return process


def supervise(root: str, parent: int, arguments: list[str]) -> int:
    agent = _check(_kernel32.OpenProcess(0x100000, False, parent), "watch the agent")  # SYNCHRONIZE
    job = _create_job()
    try:
        process = _start(root, arguments, job)
        waits = (_HANDLE * 2)(process.process, agent)
        _kernel32.WaitForMultipleObjects(2, waits, False, 0xFFFFFFFF)
    finally:
        _kernel32.TerminateJobObject(job, 1)
    code = _DWORD()
    _check(_kernel32.GetExitCodeProcess(process.process, ctypes.byref(code)), "read the exit code")
    return code.value


def run_restricted(root: str, action: str, argument: str) -> int:
    """Act on model input, after checking that this process really is restricted."""
    try:
        if task_identity(root) not in [sid for sid, _ in _token_groups(_open_token(), 11)]:
            raise RuntimeError("the process is not restricted to the task folder")
    except Exception as error:
        print(f"task_write_guard_unavailable: {error}", file=sys.stderr)
        return 125
    content = json.load(sys.stdin)["content"]
    if action == "command":
        # Python gives mode 0o700 an access list without the task's identity, so the
        # command could not use its own temporary folders. The task folder is private.
        make = os.mkdir
        os.mkdir = functools.wraps(make)(lambda path, mode=0o777, **options: make(path, 0o777, **options))
        sys.argv = ["command"]
        sys.path.insert(0, "")
        exec(compile(content, "<command>", "exec"), {"__name__": "__main__", "__builtins__": __builtins__})
        return 0
    target = Path(argument)
    if action == "write":
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    elif action == "mkdir":
        target.mkdir(parents=True, exist_ok=True)
    else:
        raise ValueError("unknown write operation")
    print(json.dumps({"path": str(target)}))
    return 0


def main() -> int:
    mode, root, *rest = sys.argv[1:]
    if mode == "restricted":
        return run_restricted(root, *rest)
    try:
        parent, *request = rest
        code = supervise(root, int(parent), [sys.executable, "-I", "-B", "-X", "utf8", __file__, "restricted", root, *request])
    except Exception as error:
        print(f"task_command_supervision_failed: {error}", file=sys.stderr)
        return 125
    _kernel32.ExitProcess(code)  # sys.exit cannot pass on codes above 2**31.
    return code


if __name__ == "__main__":
    sys.exit(main())
