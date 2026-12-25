// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package hostfs

import (
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func grant(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func private(t *testing.T, path string) bool {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return Private(path, info)
}

func TestSecureRemovesOtherUsers(t *testing.T) {
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "secret")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Everyone, Users, and every AppContainer (the kind of sandbox OpenShell uses).
	for _, other := range []string{"WD", "BU", "AC"} {
		for path, flags := range map[string]string{dir: "OICI", file: ""} {
			grant(t, path, "D:P(A;"+flags+";FA;;;"+user.String()+")(A;"+flags+";FR;;;"+other+")")
			if private(t, path) {
				t.Fatalf("%s readable by %s reported private", path, other)
			}
			if err := Secure(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if !private(t, path) || !exclusive(path, user, path == dir) {
				t.Fatalf("%s still shared with %s", path, other)
			}
		}
	}
	if data, err := os.ReadFile(file); err != nil || string(data) != "x" {
		t.Fatalf("owner lost access: %q %v", data, err)
	}
}

func TestMissingAccessListIsNotPrivate(t *testing.T) {
	file := filepath.Join(t.TempDir(), "open")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(file, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if private(t, file) {
		t.Fatal("file without an access list reported private")
	}
}

func TestMkdirAllProtectsOnlyNewDirectories(t *testing.T) {
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	existing := t.TempDir()
	grant(t, existing, "D:P(A;OICI;FA;;;"+user.String()+")(A;OICI;FR;;;BU)")
	leaf := filepath.Join(existing, "a", "b")
	if err := MkdirAll(leaf); err != nil {
		t.Fatal(err)
	}
	if err := MkdirAll(leaf); err != nil {
		t.Fatal("second call failed", err)
	}
	if private(t, existing) {
		t.Fatal("existing directory was changed")
	}
	for _, dir := range []string{filepath.Dir(leaf), leaf} {
		if !private(t, dir) {
			t.Fatalf("new directory %s inherited shared access", dir)
		}
	}
}

func TestSharedModeAndSyncDir(t *testing.T) {
	user, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	grant(t, dir, "D:P(A;OICI;FA;;;"+user.String()+")(A;OICI;FR;;;BU)")
	if err := Secure(dir, 0o755); err != nil || private(t, dir) {
		t.Fatal("shared mode changed the access list", err)
	}
	if err := SyncDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := SyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing directory accepted")
	}
}

func TestSecureForSandboxesAllowsOnlyReading(t *testing.T) {
	dir := t.TempDir()
	for range 2 { // The second call finds the list in place.
		if err := SecureForSandboxes(dir); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, file} {
		entries, _, err := accessList(path)
		if err != nil || len(entries) != 2 {
			t.Fatalf("%s: %d entries, %v", path, len(entries), err)
		}
		const writing = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER
		sid := (*windows.SID)(unsafe.Pointer(&entries[1].SidStart))
		if sid.String() != allAppPackages || entries[1].Mask&writing != 0 {
			t.Fatalf("%s: %s may do %#x", path, sid, entries[1].Mask)
		}
	}
	if private(t, dir) {
		t.Fatal("a shared folder counts as private")
	}
}

func TestRenameWaitsForAReader(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "old")
	for _, path := range []string{from, to} {
		if err := os.WriteFile(path, []byte(path), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(from, to); err == nil {
		t.Fatal("Windows replaced an open file; the test needs another obstacle")
	}
	time.AfterFunc(100*time.Millisecond, func() { _ = reader.Close() })
	if err := Rename(from, to); err != nil {
		t.Fatal(err)
	}
	if data, err := os.ReadFile(to); err != nil || string(data) != from {
		t.Fatalf("%q %v", data, err)
	}
	if err := Rename(from, to); !os.IsNotExist(err) {
		t.Fatalf("missing source: %v", err)
	}
}
