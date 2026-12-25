# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Real operating-system behaviour behind the Windows port; no mocks."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "noca_agent"))
try:
    import hostfs
finally:
    sys.path.pop(0)

HOLDER = ("import sys; sys.path.insert(0, sys.argv[1]); import hostfs; "
          "handle = open(sys.argv[2], 'a+b'); hostfs.try_lock(handle); "
          "print('held', flush=True); sys.stdin.read()")


def icacls(path, *arguments):
    subprocess.run(["icacls", str(path), *arguments], check=True, capture_output=True, timeout=20)


def junction(link, target):
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True, timeout=20)


class HostFilesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()

    def private(self, path):
        with path.open("rb") as handle:
            return hostfs.private_descriptor(handle.fileno())

    def test_lock_excludes_other_handles_until_closed(self):
        path = self.root / "runner.lock"
        with path.open("a+b") as first, path.open("a+b") as second:
            first.write(b"content moves the append position")
            first.flush()
            hostfs.try_lock(first)
            with self.assertRaises(BlockingIOError):
                hostfs.try_lock(second)
        with path.open("a+b") as third:
            hostfs.try_lock(third)

    def test_killed_process_releases_its_lock(self):
        path = self.root / "runner.lock"
        # A virtual environment starts Python through a launcher; kill the lock holder itself.
        python = getattr(sys, "_base_executable", None) or sys.executable
        process = subprocess.Popen([python, "-I", "-B", "-c", HOLDER, str(Path(hostfs.__file__).parent), str(path)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            self.assertEqual(process.stdout.readline().strip(), b"held")
            with path.open("a+b") as handle:
                with self.assertRaises(BlockingIOError):
                    hostfs.try_lock(handle)
                process.kill()
                process.wait(10)
                hostfs.try_lock(handle)
        finally:
            process.kill()
            process.communicate()

    def test_rename_never_replaces_a_file_or_directory(self):
        for kind in ("file", "directory"):
            with self.subTest(kind=kind):
                source, taken = self.root / f"{kind}-source", self.root / f"{kind}-taken"
                for path in (source, taken):
                    path.mkdir() if kind == "directory" else path.write_text(path.name)
                with self.assertRaises(OSError):
                    hostfs.rename_no_replace(source, taken)
                self.assertTrue(source.exists() and taken.exists())
                hostfs.rename_no_replace(source, self.root / f"{kind}-free")
                self.assertFalse(source.exists())

    def test_open_nofollow_reads_exact_bytes_and_reports_missing_files(self):
        path = self.root / "data"
        path.write_bytes(b"a\r\nb\x1ac")
        with os.fdopen(hostfs.open_nofollow(path), "rb") as handle:
            self.assertEqual(handle.read(), b"a\r\nb\x1ac")
        with self.assertRaises(FileNotFoundError):
            hostfs.open_nofollow(self.root / "absent")

    def test_links_are_detected_and_not_opened(self):
        target = self.root / "target"
        target.write_bytes(b"x")
        link = self.root / "link"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symbolic links need a privilege on this host")
        self.assertTrue(hostfs.is_link(link))
        self.assertFalse(hostfs.is_link(target))
        with self.assertRaises(OSError):
            hostfs.open_nofollow(link)

    def test_reserved_names(self):
        for name in ("nul", "CON.txt", "com1", "LPT9.log", "name.", "name "):
            self.assertTrue(hostfs.reserved_name(name), name)
        for name in ("console", "com", "com10", "a.con", ".hidden", "日本語"):
            self.assertFalse(hostfs.reserved_name(name), name)

    def test_private_mkdir_is_private(self):
        path = self.root / "private"
        path.mkdir(mode=0o700)
        self.assertTrue(hostfs.private_directory(path))

    @unittest.skipUnless(os.name == "nt", "Windows access lists")
    def test_access_list_decides_privacy(self):
        path = self.root / "secret"
        path.write_bytes(b"x")
        icacls(path, "/inheritance:r", "/grant:r", f"*{hostfs._current_user()}:F")
        self.assertTrue(self.private(path))
        icacls(path, "/grant", "*S-1-5-32-545:R")  # Users
        self.assertFalse(self.private(path))
        icacls(path, "/remove", "*S-1-5-32-545")
        self.assertTrue(self.private(path))
        folder = self.root / "folder"
        folder.mkdir(mode=0o700)
        icacls(folder, "/grant", "*S-1-1-0:(OI)(CI)R")  # Everyone
        self.assertFalse(hostfs.private_directory(folder))
        child = folder / "child"
        child.write_bytes(b"x")
        self.assertFalse(self.private(child))

    @unittest.skipUnless(os.name == "nt", "Windows junctions")
    def test_junctions_are_links_even_when_dangling(self):
        target, link = self.root / "target", self.root / "junction"
        target.mkdir(mode=0o700)
        junction(link, target)
        self.assertTrue(hostfs.is_link(link))
        self.assertFalse(hostfs.private_directory(link))
        target.rmdir()
        self.assertTrue(hostfs.is_link(link))
        link.rmdir()


if __name__ == "__main__":
    unittest.main()
