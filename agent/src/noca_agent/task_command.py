# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
# Modified by The NOCA Windows port contributors, 2026.

"""Commands in the existing sandbox, with writes restricted to the active task."""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from .clients import ServiceError
from .hostfs import private_directory

OUTPUT_LIMIT = 1024 * 1024  # Per stream, retained in tool history.


def task_workspace(identity: Path) -> Path:
    """The trusted executor workspace identifies the task, never a model argument."""
    source = os.fsencode(identity.resolve())
    if os.name == 'nt':
        from ._windows_command import identities
        # A sandbox that was created again has a new identity and cannot use the
        # old folder. As with /tmp in a container, temporary files are then gone.
        source += (identities()[1] or '').encode()
    key = hashlib.sha256(source).hexdigest()
    if os.name == 'nt':
        # The sandbox's work folder, else the user's own temporary folder.
        base = os.environ.get('NOCA_TASK_FILES') or Path(tempfile.gettempdir()) / 'noca-agent'
        return Path(base).resolve() / key
    return Path('/tmp').resolve() / f'noca-agent-{os.getuid()}' / key


def prepare_workspace(identity: Path) -> Path:
    root = task_workspace(identity)
    if os.name == 'nt':
        from ._windows_command import create_folder, identities, task_identity
        root.parent.mkdir(parents=True, exist_ok=True)
        create_folder(root)
        if not private_directory(root, {task_identity(root), identities()[1]}):
            raise ServiceError('unsafe_local_workspace')
        return root
    for directory in (root.parent, root):
        directory.mkdir(mode=0o700, exist_ok=True)
        if not private_directory(directory):
            raise ServiceError('unsafe_local_workspace')
    return root


def guarded_argv(root: Path, action: str, argument: str) -> list[str]:
    if sys.platform == 'win32':
        return [sys.executable, '-I', '-B', str(Path(__file__).with_name('_windows_command.py')),
                'supervise', str(root), str(os.getpid()), action, argument]
    if sys.platform != 'linux':
        raise ServiceError('task_write_guard_unavailable')
    return [sys.executable, '-I', '-B', str(Path(__file__).with_name('_write_guard.py')),
            str(root), action, argument]


def command_environment(root: Path) -> dict[str, str]:
    names = ('PATH', 'LANG', 'LC_ALL', 'OPENSHELL')
    if sys.platform == 'win32':
        names += ('SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'COMSPEC', 'PATHEXT', 'NUMBER_OF_PROCESSORS')
    environment = {key: os.environ[key] for key in names if key in os.environ}
    environment |= {'HOME': str(root), 'TMPDIR': str(root),
                    'XDG_CACHE_HOME': str(root / '.cache'), 'PYTHONDONTWRITEBYTECODE': '1'}
    if sys.platform == 'win32':
        environment |= {'USERPROFILE': str(root), 'TEMP': str(root), 'TMP': str(root), 'PYTHONUTF8': '1',
                        'PATH': os.pathsep.join([str(Path(sys.executable).parent), environment.get('PATH', '')])}
    return environment


async def run_local_command(identity: Path, command: str, timeout: float, *, action: str = 'command', content: str | None = None) -> dict:
    # Probe support before creating anything; there is deliberately no host-shell fallback.
    root = task_workspace(identity)
    if sys.platform == 'win32' and action == 'command':
        # Commands are Python source here, passed as input: Windows limits the
        # command line to 32,767 characters.
        command, content = '', command
    args = guarded_argv(root, action, command)
    prepare_workspace(identity)
    control = None
    child_control = None
    options = {}
    if sys.platform == 'linux':
        child_control, control = os.pipe()
        args = [sys.executable, '-I', '-B', str(Path(__file__).with_name('_command_supervisor.py')),
                str(child_control), *args]
        options['pass_fds'] = (child_control,)
    if sys.platform == 'win32':
        options['creationflags'] = subprocess.CREATE_NO_WINDOW
    try:
        process = await asyncio.create_subprocess_exec(
            *args, cwd=root, stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            env=command_environment(root),
            start_new_session=True, **options,
        )
    except BaseException:
        if control is not None:
            os.close(control)
        raise
    finally:
        if child_control is not None:
            os.close(child_control)

    async def send_input():
        try:
            if content is not None or action != 'command':
                process.stdin.write(json.dumps({'content': content}).encode())
                await process.stdin.drain()
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            process.stdin.close()

    async def read(stream):
        result = bytearray()
        while chunk := await stream.read(65536):
            result.extend(chunk)
            if len(result) > OUTPUT_LIMIT:
                raise ServiceError('local_command_output_limit')
        return result.decode(errors='replace')

    readers = [asyncio.create_task(read(process.stdout)), asyncio.create_task(read(process.stderr)),
               asyncio.create_task(send_input())]
    try:
        async with asyncio.timeout(timeout):
            stdout, stderr, _ = await asyncio.gather(*readers)
            await process.wait()
    finally:
        original = sys.exception()
        # EOF also reaches the supervisor if the agent dies unexpectedly.
        if control is not None:
            os.close(control)
        elif process.returncode is None:
            process.kill()  # Only used by platform-independent test doubles.
        async def finish():
            try:
                await asyncio.wait_for(process.wait(), 5)
            except TimeoutError:
                if process.returncode is None:
                    process.kill()
                raise ServiceError('task_command_cleanup_timeout') from None
            finally:
                for reader in readers:
                    reader.cancel()
                await asyncio.gather(*readers, return_exceptions=True)

        # A second cancellation must not abandon the supervisor midway through
        # reaping. Cleanup has its own deadline and preserves the original error.
        cleanup = asyncio.create_task(finish())
        while not cleanup.done():
            try:
                await asyncio.shield(cleanup)
            except asyncio.CancelledError as error:
                if original is None:
                    original = error
            except Exception:
                break
        if error := cleanup.exception():
            if original is None:
                raise error
            original.add_note(f'Command cleanup also failed: {error}')
        if original is not None:
            raise original
    if process.returncode == 125 and stderr.startswith('task_write_guard_unavailable:'):
        raise ServiceError(stderr.strip())
    if process.returncode == 125 and 'task_command_supervision_failed:' in stderr:
        raise ServiceError(stderr.strip())
    return {'return_code': process.returncode, 'stdout': stdout, 'stderr': stderr, 'cwd': str(root)}
