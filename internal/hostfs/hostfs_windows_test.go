// SPDX-FileCopyrightText: Copyright (c) 2026 The NOCA Windows port contributors
// SPDX-License-Identifier: Apache-2.0

package hostfs

import (
	"os"
	"path/filepath"
	"testing"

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
