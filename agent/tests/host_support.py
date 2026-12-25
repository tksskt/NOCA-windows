# SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
# SPDX-License-Identifier: Apache-2.0

"""Test helpers for host differences between Windows and POSIX."""

from contextlib import contextmanager
import os
from pathlib import Path
import sqlite3
import subprocess
import unittest

# Windows programs cannot start, or find the home directory, without these.
HOST_ENVIRONMENT = {name: os.environ[name] for name in ("SYSTEMROOT", "USERPROFILE")
                    if os.name == "nt" and name in os.environ}


@contextmanager
def database(path):
    """Commit and close; an open connection blocks deletion on Windows."""
    db = sqlite3.connect(path)
    try:
        with db:
            yield db
    finally:
        db.close()


def symlink(link: Path, target: Path) -> None:
    """Create a file link; Windows allows that only with an extra privilege."""
    try:
        link.symlink_to(target)
    except OSError as error:
        if getattr(error, "winerror", None) != 1314:
            raise
        raise unittest.SkipTest("symbolic links need a privilege on this host") from None


def directory_link(link: Path, target: Path) -> None:
    """Create a directory link: a junction on Windows, which needs no privilege."""
    if os.name == "nt":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)],
                       check=True, capture_output=True, timeout=20)
    else:
        link.symlink_to(target, target_is_directory=True)


def make_private(path: Path) -> None:
    """Leave a file readable by its owner only."""
    if os.name != "nt":
        path.chmod(0o600)
        return
    from noca_agent.hostfs import _current_user
    subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"*{_current_user()}:F"],
                   check=True, capture_output=True, timeout=20)
