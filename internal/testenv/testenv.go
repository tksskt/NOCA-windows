// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

// Package testenv keeps tests independent of the host operating system.
// Only _test.go files may import it.
package testenv

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/NVIDIA/NOCA/internal/hostfs"
)

// SetHome redirects the user's home directory for one test. os.UserHomeDir
// reads USERPROFILE on Windows and HOME elsewhere.
func SetHome(t testing.TB, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}

// SetTemp redirects os.TempDir for one test.
func SetTemp(t testing.TB, dir string) {
	t.Helper()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir) // Windows checks TMP before TEMP.
	t.Setenv("TEMP", dir)
}

// NeedSymlinks skips a test of code that installs symbolic links itself.
func NeedSymlinks(t testing.TB) {
	t.Helper()
	Symlink(t, "target", filepath.Join(t.TempDir(), "link"))
}

// Symlink creates a symbolic link. Windows allows that only with Developer Mode
// or administrator rights, so the test is skipped without them.
func Symlink(t testing.TB, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if err != nil && runtime.GOOS == "windows" {
		t.Skipf("symbolic links are not permitted for this Windows user: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

// HasMode reports whether path has exactly the given mode, or on Windows
// whether a mode without group and other access is enforced by its access list.
func HasMode(path string, info fs.FileInfo, mode fs.FileMode) bool {
	if runtime.GOOS == "windows" {
		return mode&0o077 != 0 || hostfs.Private(path, info)
	}
	return info.Mode().Perm() == mode
}

// Unix skips a test of behaviour that exists only on Unix hosts.
func Unix(t testing.TB, reason string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("not applicable on Windows: " + reason)
	}
}

// Python returns a working Python 3 command. The python3 name on Windows is
// usually a Microsoft Store placeholder that starts but runs nothing.
func Python(t testing.TB) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		path, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		if exec.Command(path, "-c", "import sys; sys.exit(sys.version_info < (3, 9))").Run() == nil {
			return path
		}
	}
	t.Skip("Python 3.9 or newer is required")
	return ""
}
