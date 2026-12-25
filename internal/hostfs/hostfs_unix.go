// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostfs

import (
	"io/fs"
	"os"
)

// Secure applies mode to an existing path.
func Secure(path string, mode fs.FileMode) error { return os.Chmod(path, mode) }

// SecureForSandboxes applies the usual private mode; only Windows sandboxes need more.
func SecureForSandboxes(path string) error { return Secure(path, 0o700) }

// SecureFile applies mode to an open file.
func SecureFile(f *os.File, mode fs.FileMode) error { return f.Chmod(mode) }

// Private reports whether only the owner has access. The info must come from
// the object being checked; path is needed only on Windows.
func Private(_ string, info fs.FileInfo) bool { return info.Mode().Perm()&0o077 == 0 }

// Executable reports whether a regular file can be started.
func Executable(info fs.FileInfo) bool {
	return info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

// SyncDir makes a rename or create inside path durable.
func SyncDir(path string) error {
	dir, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}

// MkdirAll creates path and any missing parents for the current user only.
// Existing directories are left as they are.
func MkdirAll(path string) error { return os.MkdirAll(path, 0o700) }
