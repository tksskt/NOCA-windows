# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""The resident process of a Windows sandbox, with real child processes."""

import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from noca_agent import hostfs, windows_host

FIRST, SECOND = "1" * 32, "2" * 32


class ResidentProcessTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.control, self.work = Path(temporary.name, "control"), Path(temporary.name, "work")
        (self.control / "launch").mkdir(parents=True)
        self.host = windows_host.Host(self.control, self.work)
        self.addCleanup(self.stop)

    def stop(self):
        for process, _ in self.host.running.values():
            process.kill()
            process.wait()

    def request(self, launch, **changes):
        value = {"id": launch, "task_id": "t1", "arguments": ["--help"]} | changes
        (self.control / "launch" / f"{launch}.json").write_text(json.dumps(value), encoding="utf-8")

    def finish(self, launch):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            self.host.step()
            state = windows_host.status(self.work, launch)
            if state["known"] and not state["running"]:
                return state
            time.sleep(0.05)
        self.fail("the agent did not end")

    def test_starts_the_agent_and_reports_its_output(self):
        self.assertEqual(windows_host.status(self.work, FIRST), {"known": False})
        self.request(FIRST)
        state = self.finish(FIRST)
        self.assertGreater(state["pid"], 0)
        self.assertIn("--mcp-registry", state["output"])
        self.assertTrue((self.work / "runs" / "t1" / "agent.log").is_file())

    def test_starts_each_request_once(self):
        self.request(FIRST)
        first = self.finish(FIRST)
        self.host.step()
        self.assertEqual(self.host.running, {})
        self.assertEqual(self.finish(FIRST)["pid"], first["pid"])

    def test_bad_requests_do_not_stop_the_resident_process(self):
        for task in ("", "..", "../escape", "C:escape", "a/b", None):
            with self.subTest(task=task):
                self.host.seen.clear()
                self.request(FIRST, task_id=task)
                state = self.finish(FIRST)
                self.assertEqual(state["pid"], 0)
                self.assertTrue(state["output"])
        (self.control / "launch" / f"{SECOND}.json").write_text("{", encoding="utf-8")
        self.assertEqual(self.finish(SECOND)["pid"], 0)
        self.assertEqual(sorted(path.name for path in self.work.iterdir()), ["launch"])

    def test_ignores_states_of_an_earlier_run(self):
        self.request(FIRST)
        self.finish(FIRST)
        (self.control / "launch" / f"{FIRST}.json").unlink()
        windows_host.Host(self.control, self.work)
        self.assertEqual(windows_host.status(self.work, FIRST), {"known": False})

    def test_status_accepts_only_request_names(self):
        with self.assertRaises(SystemExit):
            windows_host.status(self.work, "../../secret")


class DirectHostsTests(unittest.TestCase):
    def test_sets_the_exception_only_on_windows(self):
        with mock.patch.dict(os.environ, {"NOCA_NO_PROXY": "127.0.0.1", "NO_PROXY": ""}):
            hostfs.apply_direct_hosts()
            self.assertEqual(os.environ["NO_PROXY"], "127.0.0.1" if hostfs.WINDOWS else "")


if __name__ == "__main__":
    unittest.main()
