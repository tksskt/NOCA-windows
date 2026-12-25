# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Real permission checks of task commands on Windows."""

import asyncio
from io import StringIO
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from pydantic_ai import ModelRetry

from noca_agent.clients import ServiceClients, ServiceError
from noca_agent.config import load_settings
from noca_agent.planner import INSTRUCTIONS
from noca_agent.profiles import profile_instructions, profile_tools
from noca_agent.task_command import prepare_workspace, run_local_command, task_workspace

OPEN_PROCESS = """
import ctypes
kernel32 = ctypes.WinDLL('kernel32'); kernel32.OpenProcess.restype = ctypes.c_void_p
def opens(right, pid): return bool(kernel32.OpenProcess(right, False, pid))
"""


def running(pid: int) -> bool:
    listed = subprocess.run(["tasklist", "/fi", f"PID eq {pid}", "/fo", "csv", "/nh"], capture_output=True, text=True,
                            errors="replace").stdout
    return f'"{pid}"' in listed


@unittest.skipUnless(sys.platform == "win32", "requires Windows access tokens")
class WindowsCommandTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.outside = Path(temporary.name).resolve()
        environment = patch.dict(os.environ, {"NOCA_TASK_FILES": str(self.outside / "files"), "API_TOKEN": "secret"})
        environment.start()
        self.addCleanup(environment.stop)
        self.clients = ServiceClients(load_settings(environ={}))
        await self.clients.__aenter__()
        self.addAsyncCleanup(self.clients.__aexit__, None, None, None)
        self.identity = self.outside / "task"
        self.root = task_workspace(self.identity)
        self.tools = {tool.__name__: tool for tool in profile_tools("terminal_use", self.clients, self.identity)}

    async def run_code(self, code: str, timeout: float = 30) -> dict:
        return await self.tools["task_command"](code, timeout)

    async def test_code_uses_its_own_folder(self):
        result = await self.run_code(
            "import os, pathlib, subprocess, sys, tempfile\n"
            "pathlib.Path('made/deep').mkdir(parents=True)\n"
            "pathlib.Path('made/deep/a.txt').write_text('日本語')\n"
            "with tempfile.TemporaryDirectory() as folder:\n"
            "    pathlib.Path(folder, 'x').write_text('x')\n"
            "open(os.devnull, 'w').write('x')\n"
            "print(subprocess.run([sys.executable, '-c', 'open(\"b.txt\", \"w\").write(\"b\"); print(5)'],"
            " capture_output=True, text=True, check=True).stdout.strip())\n"
            "os.rename('b.txt', 'c.txt'); os.remove('c.txt')\n"
            "print(pathlib.Path('made/deep/a.txt').read_text())\n")
        self.assertEqual((result["return_code"], result["stdout"].split()), (0, ["5", "日本語"]), result)
        self.assertEqual(result["cwd"], str(self.root))
        read = await self.tools["local_file"]("read", "made/deep/a.txt")
        self.assertEqual(read["content"], "日本語")

    async def test_long_code_errors_and_exit_codes(self):
        result = await self.run_code("value = '" + "x" * 100_000 + "'\nprint(len(value))\nraise SystemExit(7)")
        self.assertEqual((result["return_code"], result["stdout"].strip()), (7, "100000"))
        result = await self.run_code("raise ValueError('broken')")
        self.assertEqual(result["return_code"], 1)
        self.assertIn("ValueError: broken", result["stderr"])

    async def test_writes_elsewhere_are_refused(self):
        existing = self.outside / "existing.txt"
        existing.write_text("kept")
        other = prepare_workspace(self.outside / "other")
        (other / "file.txt").write_text("kept")
        code = "\n".join(
            ["import os, subprocess, sys", "def attempt(name, action):", "    try: action(); print('allowed', name)",
             "    except OSError as error: print(error.winerror or error.errno)"]
            + [f"attempt({name!r}, lambda: {action})" for name, action in {
                "create": f"open({str(self.outside / 'new.txt')!r}, 'w')",
                "append": f"open({str(existing)!r}, 'a')",
                "delete": f"os.remove({str(existing)!r})",
                "rename": f"os.rename({str(existing)!r}, 'taken.txt')",
                "folder": f"os.mkdir({str(self.outside / 'new')!r})",
                "other task": f"open({str(other / 'file.txt')!r}, 'a')",
            }.items()])
        result = await self.run_code(code)
        self.assertEqual(result["return_code"], 0, result)
        self.assertNotIn("allowed", result["stdout"])
        result = await self.run_code(
            "import subprocess, sys\n"
            f"print(subprocess.run([sys.executable, '-c', 'import sys; open(sys.argv[1], \"a\")', {str(existing)!r}]).returncode)")
        self.assertEqual(result["stdout"].strip(), "1", result)
        self.assertEqual((existing.read_text(), (other / "file.txt").read_text()), ("kept", "kept"))
        self.assertFalse((self.outside / "new.txt").exists())
        with self.assertRaises(ModelRetry):
            await self.tools["local_file"]("write", str(self.outside / "new.txt"), "x")

    async def test_junctions_do_not_redirect_writes(self):
        prepare_workspace(self.identity)
        target = self.outside / "target"
        target.mkdir()
        import _winapi
        _winapi.CreateJunction(str(target), str(self.root / "link"))
        result = await self.run_code("open('link/file.txt', 'w')")
        self.assertIn("PermissionError", result["stderr"])
        self.assertEqual(list(target.iterdir()), [])

    async def test_agent_process_cannot_be_controlled(self):
        # Writing memory, duplicating handles, creating threads, changing the access list.
        result = await self.run_code(OPEN_PROCESS + f"print([opens(right, {os.getpid()}) for right in (0x28, 0x40, 0x2, 0x40000)])")
        self.assertEqual(result["stdout"].strip(), "[False, False, False, False]", result)

    async def test_environment_has_no_secrets(self):
        result = await self.run_code("import json, os; print(json.dumps(dict(os.environ)))")
        self.assertNotIn("API_TOKEN", result["stdout"])
        self.assertIn("SYSTEMROOT", result["stdout"].upper())

    async def test_output_limit_and_timeout(self):
        with self.assertRaisesRegex(ServiceError, "local_command_output_limit"):
            await self.run_code("print('x' * 1100000)")
        with self.assertRaises(TimeoutError):
            await self.run_code("import time; time.sleep(30)", 1)

    async def spawned(self, code_after: str, finish) -> None:
        """Run code that leaves a child behind, end it, and require the child to end too."""
        code = ("import subprocess, sys, time\n"
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], creationflags=0x200)\n"
                "open('child.pid.part', 'w').write(str(child.pid))\nimport os; os.rename('child.pid.part', 'child.pid')\n")
        task = asyncio.create_task(self.run_code(code + code_after))
        marker = self.root / "child.pid"
        for _ in range(200):
            if marker.exists():
                break
            await asyncio.sleep(0.05)
        await finish(task)
        pid = int(marker.read_text())
        for _ in range(50):
            if not running(pid):
                return
            await asyncio.sleep(0.1)
        self.fail("a program of the command is still running")

    async def test_children_end_with_a_finished_command(self):
        async def finish(task):
            self.assertEqual((await task)["return_code"], 0)
        await self.spawned("", finish)

    async def test_children_end_with_a_cancelled_command(self):
        async def finish(task):
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        await self.spawned("time.sleep(60)", finish)

    async def test_children_end_with_the_agent(self):
        from noca_agent.task_command import command_environment, guarded_argv
        prepare_workspace(self.identity)
        agent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        argv = guarded_argv(self.root, "command", "")
        argv[argv.index(str(os.getpid()))] = str(agent.pid)
        supervisor = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      cwd=self.root, env=command_environment(self.root),
                                      creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            supervisor.stdin.write(b'{"content": "import os, time; print(os.getpid(), flush=True); time.sleep(60)"}')
            supervisor.stdin.close()
            pid = int(supervisor.stdout.readline())
            self.assertTrue(running(pid))
            agent.kill()
            agent.wait()
            supervisor.wait(10)
            self.assertFalse(running(pid))
        finally:
            for process in (agent, supervisor):
                process.kill()
                process.wait()
            supervisor.stdout.close()
            supervisor.stderr.close()

    async def test_unrestricted_process_refuses_to_run_code(self):
        from noca_agent import _windows_command
        with patch("sys.stderr", StringIO()) as errors, patch("sys.stdin", StringIO('{"content": "raise SystemError"}')):
            self.assertEqual(_windows_command.run_restricted(str(self.root), "command", ""), 125)
        self.assertIn("task_write_guard_unavailable", errors.getvalue())

    async def test_folder_that_others_can_write_is_rejected(self):
        self.root.parent.mkdir(parents=True)
        self.root.mkdir()
        subprocess.run(["icacls", str(self.root), "/grant", "*S-1-1-0:(OI)(CI)F"], check=True, capture_output=True)
        with self.assertRaisesRegex(ServiceError, "unsafe_local_workspace"):
            await run_local_command(self.identity, "print(1)", 10)

    async def test_model_is_told_to_write_python(self):
        for text in (INSTRUCTIONS, profile_instructions("terminal_use"), self.tools["task_command"].__doc__):
            self.assertIn("not a shell command" if text is not INSTRUCTIONS else "not shell commands", text)
            self.assertNotIn("Bash", text)
            self.assertNotIn("/dev/shm", text)


if __name__ == "__main__":
    unittest.main()
